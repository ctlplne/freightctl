package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/tracecontext"
)

// A transfer canary answers "can this server take a file and give it back
// right now?", which /readyz cannot: it sends random bytes through the real
// HTTPS listener, reads them back, checks every byte, then deletes them under
// retention so canaries never pile up. Internal health can be green while
// this is red (a full disk, a broken TLS listener, a stuck database role).
type canaryResult struct {
	Result      string             `json:"result"`
	FailedStage string             `json:"failed_stage,omitempty"`
	Refusal     string             `json:"refusal,omitempty"`
	FileID      string             `json:"file_id,omitempty"`
	Size        int64              `json:"size_bytes"`
	SHA256      string             `json:"sha256"`
	Cleanup     string             `json:"cleanup"`
	Seconds     map[string]float64 `json:"stage_seconds"`
	StartedAt   time.Time          `json:"started_at"`
	TraceID     string             `json:"trace_id"`
}

type canaryOptions struct {
	Base, Tenant, Partner, Token, CA, Metrics string
	OTLP, OTLPCA, LogFormat                   string
	Size                                      int64
	Timeout                                   time.Duration
	Delete                                    bool
}

var errCanaryInput = errors.New("transfer canary needs an https URL, tenant and partner UUIDs, a 64-character token file and a size of 1 byte to 16 MiB")

func runTransferCanary(args []string, stdout io.Writer) error {
	f := flag.NewFlagSet("transfer-canary", flag.ContinueOnError)
	o := canaryOptions{}
	f.StringVar(&o.Base, "url", "", "https origin of the freightctl listener, for example https://files.example.net:8443")
	f.StringVar(&o.Tenant, "tenant", "", "tenant UUID of the dedicated canary partner")
	f.StringVar(&o.Partner, "partner", "", "partner UUID of the dedicated canary partner")
	f.StringVar(&o.Token, "token-file", ".private/canary.token", "protected canary credential reference")
	f.StringVar(&o.CA, "ca-file", "", "PEM CA bundle trusted for the listener, in addition to system roots")
	f.StringVar(&o.Metrics, "metrics-file", "", "Prometheus textfile to replace atomically with the result; empty writes none")
	f.Int64Var(&o.Size, "size-bytes", 65536, "random bytes sent per run, 1 to 16777216")
	f.DurationVar(&o.Timeout, "timeout", time.Minute, "whole-run deadline, 1s to 10m")
	f.BoolVar(&o.Delete, "delete", true, "delete the canary bytes afterwards (needs root admin and manage_paths in the canary partner)")
	f.StringVar(&o.OTLP, "otlp-traces-endpoint", "", "OTLP/HTTP JSON traces URL (https, or http on a loopback IP) that receives the run's CLIENT span; empty disables export")
	f.StringVar(&o.OTLPCA, "otlp-ca-file", "", "PEM CA bundle trusted for an https OTLP endpoint, in addition to system roots")
	f.StringVar(&o.LogFormat, "log-format", "off", "one stderr line for the run's outbound span: json, text or off")
	if err := f.Parse(args); err != nil {
		return err
	}
	client, err := canaryClient(o)
	if err != nil {
		return err
	}
	token, err := secure.ReadSecret(o.Token, 64)
	if err != nil {
		return err
	}
	defer token.Close()
	if len(token.Bytes) != 64 {
		return errCanaryInput
	}
	record, closeTracing, err := workerTracing(o.OTLP, o.OTLPCA, o.LogFormat, os.Stderr)
	if err != nil {
		return err
	}
	defer closeTracing()
	ctx, cancel := context.WithTimeout(context.Background(), o.Timeout)
	defer cancel()
	if record != nil {
		ctx = tracecontext.WithRecorder(ctx, record)
	}
	result := transferCanary(ctx, client, o, token.Bytes)
	if o.Metrics != "" {
		if err := writeCanaryMetrics(o.Metrics, result); err != nil {
			return err
		}
	}
	if err := json.NewEncoder(stdout).Encode(result); err != nil {
		return err
	}
	if result.Result != "passed" {
		return fmt.Errorf("transfer canary failed at %s", result.FailedStage)
	}
	return nil
}

func canaryClient(o canaryOptions) (*http.Client, error) {
	u, err := url.Parse(o.Base)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" ||
		!store.ValidID(o.Tenant) || !store.ValidID(o.Partner) || o.Size < 1 || o.Size > 16<<20 || o.Timeout < time.Second || o.Timeout > 10*time.Minute {
		return nil, errCanaryInput
	}
	tlsConfig := secure.TLSConfig()
	if o.CA != "" {
		pem, err := os.ReadFile(o.CA)
		if err != nil {
			return nil, err
		}
		if tlsConfig, err = secure.TLSConfigWithRoots(pem); err != nil {
			return nil, err
		}
	}
	return &http.Client{
		Transport:     &http.Transport{TLSClientConfig: tlsConfig, Proxy: nil, MaxIdleConns: 1, IdleConnTimeout: 10 * time.Second},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

func transferCanary(ctx context.Context, client *http.Client, o canaryOptions, token []byte) *canaryResult {
	r := &canaryResult{Result: "failed", Size: o.Size, Cleanup: "not_attempted", Seconds: map[string]float64{}, StartedAt: time.Now().UTC()}
	// One run is one outbound span. Every request carries its traceparent,
	// so the server's request log lines for this run share r.TraceID.
	_, span, finish := tracecontext.Outbound(ctx, tracecontext.TransferCanary)
	r.TraceID = span.TraceID
	defer func() { finish(r.Result != "passed" || r.Cleanup == "failed") }()
	prefix := strings.TrimSuffix(o.Base, "/") + "/v1/tenants/" + o.Tenant + "/partners/" + o.Partner
	data := make([]byte, o.Size)
	secure.FillRandom(data)
	r.SHA256 = secure.Digest(data)
	nonce := make([]byte, 16)
	secure.FillRandom(nonce)
	key := fmt.Sprintf("canary-%x", nonce)
	stage := func(name string, work func() (string, error)) bool {
		start := time.Now()
		refusal, err := work()
		r.Seconds[name] = time.Since(start).Seconds()
		if err != nil {
			r.FailedStage, r.Refusal = name, refusal
			return false
		}
		return true
	}
	call := func(method, path string, headers map[string]string, body []byte) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, method, prefix+path, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+string(token))
		req.Header.Set("traceparent", span.Header())
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		return client.Do(req)
	}
	refusal := func(resp *http.Response) string {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&e)
		if e.Error == "" {
			return "http_" + strconv.Itoa(resp.StatusCode)
		}
		return e.Error
	}
	if !stage("upload", func() (string, error) {
		resp, err := call("POST", "/files", map[string]string{"Idempotency-Key": key, "X-File-Size": strconv.FormatInt(o.Size, 10), "X-Content-SHA256": r.SHA256}, data)
		if err != nil {
			return "connection", err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusCreated {
			return refusal(resp), errors.New("upload refused")
		}
		var out struct {
			File store.File `json:"file"`
		}
		if json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&out) != nil || !store.ValidID(out.File.ID) || out.File.SHA256 != r.SHA256 || out.File.Size != o.Size {
			return "acceptance_mismatch", errors.New("acceptance differs")
		}
		r.FileID = out.File.ID
		return "", nil
	}) {
		return r
	}
	if !stage("download", func() (string, error) {
		resp, err := call("GET", "/files/"+r.FileID, nil, nil)
		if err != nil {
			return "connection", err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return refusal(resp), errors.New("download refused")
		}
		h := secure.NewDigest()
		n, err := io.Copy(h, io.LimitReader(resp.Body, o.Size+1))
		if err != nil {
			return "connection", err
		}
		if n != o.Size || fmt.Sprintf("%x", h.Sum(nil)) != r.SHA256 {
			return "integrity_mismatch", errors.New("bytes differ")
		}
		return "", nil
	}) {
		return r
	}
	r.Result = "passed"
	if !o.Delete {
		r.Cleanup = "kept"
		return r
	}
	// The transfer already passed; cleanup is reported separately so a
	// retention minimum on the canary partner is visible but not an outage.
	stage("delete", func() (string, error) {
		resp, err := call("POST", "/files/"+r.FileID+"/deletion", map[string]string{"Idempotency-Key": key + "-delete", "Content-Type": "application/json"}, []byte(`{"reason":"operator"}`))
		if err != nil {
			r.Cleanup = "failed"
			return "connection", err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			code := refusal(resp)
			r.Cleanup = "failed"
			if code == "retention_period_active" || code == "legal_hold_active" {
				r.Cleanup = "deferred"
			}
			return code, errors.New("cleanup refused")
		}
		var out store.RetentionResult
		if json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&out) != nil || out.Deletion == nil || out.Deletion.State != "deleted" {
			r.Cleanup = "failed"
			return "deletion_incomplete", errors.New("deletion not confirmed")
		}
		r.Cleanup = "deleted"
		return "", nil
	})
	if r.FailedStage == "delete" {
		r.FailedStage = ""
		r.Refusal = "cleanup_" + r.Refusal
	}
	return r
}

// writeCanaryMetrics replaces a node_exporter textfile atomically. The last
// success time is carried over from the previous file on failure, so a
// staleness alert keeps counting from the real last good transfer.
func writeCanaryMetrics(path string, r *canaryResult) error {
	last := 0.0
	if old, err := os.ReadFile(path); err == nil && len(old) < 64<<10 {
		for _, line := range strings.Split(string(old), "\n") {
			if v, ok := strings.CutPrefix(line, "freightctl_transfer_canary_last_success_timestamp_seconds "); ok {
				if parsed, err := strconv.ParseFloat(v, 64); err == nil && parsed > 0 {
					last = parsed
				}
			}
		}
	}
	success := 0
	if r.Result == "passed" {
		success = 1
		last = float64(r.StartedAt.Unix())
	}
	cleaned := 0
	if r.Cleanup == "deleted" || r.Cleanup == "kept" {
		cleaned = 1
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# HELP freightctl_transfer_canary_success 1 when the last canary uploaded, downloaded and verified its bytes through the HTTPS listener.\n# TYPE freightctl_transfer_canary_success gauge\nfreightctl_transfer_canary_success %d\n", success)
	fmt.Fprintf(&b, "# HELP freightctl_transfer_canary_last_run_timestamp_seconds Start of the last canary run.\n# TYPE freightctl_transfer_canary_last_run_timestamp_seconds gauge\nfreightctl_transfer_canary_last_run_timestamp_seconds %d\n", r.StartedAt.Unix())
	fmt.Fprintf(&b, "# HELP freightctl_transfer_canary_last_success_timestamp_seconds Start of the last passing canary run; 0 if none is known.\n# TYPE freightctl_transfer_canary_last_success_timestamp_seconds gauge\nfreightctl_transfer_canary_last_success_timestamp_seconds %.0f\n", last)
	fmt.Fprintf(&b, "# HELP freightctl_transfer_canary_cleanup_ok 1 when the last canary's bytes were deleted (or deliberately kept).\n# TYPE freightctl_transfer_canary_cleanup_ok gauge\nfreightctl_transfer_canary_cleanup_ok %d\n", cleaned)
	b.WriteString("# HELP freightctl_transfer_canary_stage_seconds Duration of each canary stage in the last run.\n# TYPE freightctl_transfer_canary_stage_seconds gauge\n")
	for _, name := range []string{"upload", "download", "delete"} {
		if v, ok := r.Seconds[name]; ok {
			fmt.Fprintf(&b, "freightctl_transfer_canary_stage_seconds{stage=%q} %.6f\n", name, v)
		}
	}
	return replaceTextfile(path, ".freightctl-canary-*.prom", b.String())
}

// replaceTextfile writes a node_exporter textfile beside path and renames it
// into place, so the collector never reads half a file.
func replaceTextfile(path, pattern, content string) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), pattern)
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err = tmp.WriteString(content); err == nil {
		err = tmp.Chmod(0o644)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(name, path)
}
