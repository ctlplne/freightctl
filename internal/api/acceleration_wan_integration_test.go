//go:build integration && wanbench && (linux || darwin)

package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/accel"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
)

// The WAN benchmark sends real files from a stock Linux container whose
// only way out is a netem-shaped link (delay, random loss, a rate limit and
// a bounded queue) through a TCP relay to a freightctl listener on the host,
// and measures three
// things a localhost copy cannot show:
//
//   - acceleration: on a long lossy link, does the segmented sender beat one
//     TCP stream (both the stock curl client and freightctl's own sender held
//     to one lane)?
//   - no harm: on a clean link, is it no slower than one stream?
//   - fairness: a stock iperf3 flow sharing the same bottleneck keeps the
//     share it would have had beside one ordinary stream.
//
// Every run must end with the server's verified acceptance of the exact bytes.

// wanPayload is 32 segments of the CLI's default 4 MiB, so every lane has
// several segments of work and the controller has time to grow before the
// work runs out. wanCurlBytes is what one stock HTTPS request can carry at
// 1% loss within the serve command's 90 s request limit.
const wanPayload, wanCurlBytes = 128 << 20, 8 << 20

type wanLink struct {
	DelayMillis int     `json:"delay_ms"`
	LossPercent float64 `json:"loss_percent"`
	RateMbit    int     `json:"rate_mbit"`
	Limit       int     `json:"queue_limit_packets"`
}

type wanRun struct {
	Scenario   string         `json:"scenario"`
	Sender     string         `json:"sender"`
	Link       wanLink        `json:"link"`
	CPUs       string         `json:"client_cpus"`
	Seconds    float64        `json:"seconds"`
	Mbit       float64        `json:"goodput_mbit"`
	PeakLanes  int            `json:"peak_lanes,omitempty"`
	MeanLanes  float64        `json:"mean_lanes,omitempty"`
	BaseRTT    float64        `json:"base_rtt_ms,omitempty"`
	MaxQueue   float64        `json:"max_queue_ms,omitempty"`
	Retries    int            `json:"segment_retries,omitempty"`
	RTTSource  string         `json:"rtt_source,omitempty"`
	Competitor float64        `json:"competitor_mbit,omitempty"`
	Bytes      int            `json:"bytes"`
	FileSHA256 string         `json:"accepted_sha256"`
	Verified   bool           `json:"exact_bytes_accepted"`
	Timeline   []accel.Sample `json:"timeline,omitempty"`
}

type wanReport struct {
	Host          string   `json:"host"`
	DockerKernel  string   `json:"docker_kernel"`
	Congestion    string   `json:"client_congestion_control"`
	Packages      string   `json:"client_packages"`
	PayloadBytes  int      `json:"payload_bytes"`
	PayloadSHA256 string   `json:"payload_sha256"`
	SegmentBytes  int      `json:"segment_bytes"`
	Runs          []wanRun `json:"runs"`
	Verdicts      []string `json:"verdicts"`
}

func wanDocker(ctx context.Context, args ...string) (string, error) {
	out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

var iperfLine = regexp.MustCompile(`\[\s*\d+\]\s+([\d.]+)-([\d.]+)\s+sec\s+[\d.]+\s+\w*Bytes\s+([\d.]+)\s+([KMG]?)bits/sec`)

// competitorMbit averages the stock iperf3 flow over [from, to) seconds of
// its own clock, using its per-second interval lines.
func competitorMbit(log string, from, to float64) (float64, int) {
	var sum float64
	n := 0
	for _, line := range strings.Split(log, "\n") {
		m := iperfLine.FindStringSubmatch(line)
		if m == nil || strings.Contains(line, "sender") || strings.Contains(line, "receiver") {
			continue
		}
		start, _ := strconv.ParseFloat(m[1], 64)
		end, _ := strconv.ParseFloat(m[2], 64)
		if end-start > 1.5 || start < from || end > to {
			continue
		}
		v, _ := strconv.ParseFloat(m[3], 64)
		switch m[4] {
		case "K":
			v /= 1000
		case "G":
			v *= 1000
		case "":
			v /= 1e6
		}
		sum += v
		n++
	}
	if n == 0 {
		return 0, 0
	}
	return sum / float64(n), n
}

// The stock flow is always judged from second wanLead+1 of its own clock on. A
// fresh TCP flow first races ahead until its first losses, so counting those
// seconds would credit it with a speed that it cannot keep. wanAlone is how
// long the flow is judged by itself on the lossy link: about as long as a
// transfer beside it lasts, because random loss makes a short sample a lucky
// or an unlucky one.
const wanLead, wanAlone = 8, 120

// wanCurlRuns is how many such requests the stock baseline makes in a row. One
// takes about 20 seconds at 1% loss, too short to judge by: random loss makes
// it a lucky or an unlucky one, while the accelerated run averages over
// minutes.
const wanCurlRuns = 5

// repeated is the stock baseline over all its requests: the bytes of all of
// them in the time of all of them.
func repeated(request func() wanRun) wanRun {
	r := request()
	for range wanCurlRuns - 1 {
		next := request()
		r.Seconds += next.Seconds
		r.Verified = r.Verified && next.Verified
	}
	r.Mbit = float64(wanCurlRuns*r.Bytes) * 8 / r.Seconds / 1e6
	return r
}

// wanEnv is one benchmark's task-owned world: a freightctl listener on the
// host with the serve command's timeouts, a stock iperf3 sink, a socat relay
// in front of the listener and the shaped client, all on one labelled
// Docker network that is removed afterwards.
type wanEnv struct {
	ctx                                    context.Context
	s                                      *custody.Service
	scope                                  store.Scope
	token                                  *secure.Secret
	id, work, sink, client, relay, relayIP string
	clientIP                               string
	port                                   int
	payload, small                         []byte
	digest, smallDigest                    string
	exe                                    func(args ...string) (string, error)
}

func startWAN(t *testing.T) *wanEnv {
	t.Helper()
	if _, err := exec.LookPath("docker"); err != nil {
		t.Fatal("the WAN benchmark needs Docker for its task-owned shaped client")
	}
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Fatal("the WAN benchmark needs openssl for its listener certificate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Minute)
	t.Cleanup(cancel)
	s, scope, token, _ := browserAPI(t, 600*time.Second)
	s.MaxFile, s.MaxStored = 256<<20, 8<<30
	id := secure.NewID()[:8]
	prefix := "freightctl-wan-" + id
	label := "freightctl.purpose=acceleration-benchmark"
	network := prefix
	if out, err := wanDocker(ctx, "network", "create", "--label", label, network); err != nil {
		t.Fatal(out, err)
	}
	t.Cleanup(func() { wanDocker(context.Background(), "network", "rm", network) })

	// Docker Desktop forwards host-gateway to the host's loopback; on Linux
	// the listener binds this network's own gateway only.
	host, addHost := "127.0.0.1", "freightctl.test:host-gateway"
	if runtime.GOOS == "linux" {
		gw, err := wanDocker(ctx, "network", "inspect", "-f", "{{(index .IPAM.Config 0).Gateway}}", network)
		if err != nil {
			t.Fatal(gw, err)
		}
		host, addHost = gw, "freightctl.test:"+gw
	}
	work := t.TempDir()
	if err := os.Chmod(work, 0o700); err != nil {
		t.Fatal(err)
	}
	cert, key := filepath.Join(work, "ca.pem"), filepath.Join(t.TempDir(), "key.pem")
	if out, err := exec.Command("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "1",
		"-subj", "/CN=freightctl.test", "-addext", "subjectAltName=DNS:freightctl.test", "-keyout", key, "-out", cert).CombinedOutput(); err != nil {
		t.Fatal(string(out), err)
	}
	ln, err := net.Listen("tcp", host+":0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	// The same timeouts as the serve command: a lane must land a segment
	// within 90 seconds.
	srv := &http.Server{Handler: NewWithBrowserLifetime(s, nil, false, 600*time.Second), TLSConfig: secure.TLSConfig(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 90 * time.Second, WriteTimeout: 90 * time.Second, IdleTimeout: 30 * time.Second}
	go srv.ServeTLS(ln, cert, key)
	t.Cleanup(func() { srv.Close() })

	arch, err := wanDocker(ctx, "version", "-f", "{{.Server.Arch}}")
	if err != nil {
		t.Fatal(arch, err)
	}
	build := exec.CommandContext(ctx, "sh", "../../scripts/go.sh", "build", "-trimpath", "-o", filepath.Join(work, "freightctl"), "./cmd/freightctl")
	build.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+arch, "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatal(string(out), err)
	}
	payload := make([]byte, wanPayload)
	secure.FillRandom(payload)
	digest := secure.Digest(payload)
	// One stock HTTPS request must finish within the serve command's 90 s
	// request limit; at 1% loss and 100 ms one stream moves under 3 Mbit/s,
	// so the single-stream baseline sends the first 8 MiB of the payload.
	small := payload[:wanCurlBytes]
	smallDigest := secure.Digest(small)
	for name, data := range map[string][]byte{"payload": payload, "payload-head": small, "token": token.Bytes} {
		if err := os.WriteFile(filepath.Join(work, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	image := "freightctl-wan-client:alpine-3.22.6-socat"
	dockerfile := "FROM alpine:3.22.6\nRUN apk add --no-cache iproute2 iproute2-tc ethtool iperf3 curl socat ca-certificates\n"
	buildImage := exec.CommandContext(ctx, "docker", "build", "-q", "--label", label, "-t", image, "-")
	buildImage.Stdin = strings.NewReader(dockerfile)
	if out, err := buildImage.CombinedOutput(); err != nil {
		t.Fatal(string(out), err)
	}
	sink, client := prefix+"-sink", prefix+"-client"
	if out, err := wanDocker(ctx, "run", "-d", "--rm", "--name", sink, "--label", label, "--network", network, "--memory", "256m", "--cpus", "1", image, "iperf3", "-s", "--idle-timeout", "10"); err != nil {
		t.Fatal(out, err)
	}
	t.Cleanup(func() { wanDocker(context.Background(), "rm", "-f", sink) })
	// The shaped client reaches the listener through a plain TCP relay on the
	// same network. Docker Desktop terminates container-to-host TCP in its
	// own userspace proxy, which hid netem's loss from the sender (one iperf3
	// stream kept 52.9 Mbit/s at 1% loss). Through the relay the client's
	// TCP peer is a kernel socket behind the netem link on every platform,
	// like a WAN client in front of an edge proxy; the relay's own leg to the
	// listener is unshaped and carries over 90 Mbit/s.
	relay := prefix + "-relay"
	if out, err := wanDocker(ctx, "run", "-d", "--rm", "--name", relay, "--label", label, "--network", network, "--add-host", addHost, "--memory", "256m", "--cpus", "1",
		"--cap-add", "NET_ADMIN", image, "socat", fmt.Sprintf("TCP-LISTEN:%d,fork,reuseaddr", port), fmt.Sprintf("TCP:freightctl.test:%d", port)); err != nil {
		t.Fatal(out, err)
	}
	t.Cleanup(func() { wanDocker(context.Background(), "rm", "-f", relay) })
	relayIP, err := wanDocker(ctx, "inspect", "-f", "{{(index .NetworkSettings.Networks \""+network+"\").IPAddress}}", relay)
	if err != nil || net.ParseIP(relayIP) == nil {
		t.Fatal(relayIP, err)
	}
	if out, err := wanDocker(ctx, "run", "-d", "--rm", "--name", client, "--label", label, "--network", network, "--add-host", "freightctl.test:"+relayIP,
		"--cap-add", "NET_ADMIN", "--memory", "512m", "--cpus", "2", "-v", work+":/work:ro", image, "sleep", "7200"); err != nil {
		t.Fatal(out, err)
	}
	t.Cleanup(func() { wanDocker(context.Background(), "rm", "-f", client) })
	exe := func(args ...string) (string, error) {
		return wanDocker(ctx, append([]string{"exec", client}, args...)...)
	}
	clientIP, err := wanDocker(ctx, "inspect", "-f", "{{(index .NetworkSettings.Networks \""+network+"\").IPAddress}}", client)
	if err != nil || net.ParseIP(clientIP) == nil {
		t.Fatal(clientIP, err)
	}
	// netem must see real 1500-byte packets, not 64 KiB offload batches, or
	// "1% loss" would drop whole bursts.
	if out, err := exe("ethtool", "-K", "eth0", "tso", "off", "gso", "off", "gro", "off"); err != nil {
		t.Fatal(out, err)
	}
	return &wanEnv{ctx: ctx, s: s, scope: scope, token: token, id: id, work: work, sink: sink, client: client, relay: relay, relayIP: relayIP, clientIP: clientIP,
		port: port, payload: payload, small: small, digest: digest, smallDigest: smallDigest, exe: exe}
}

func TestAcceleratedUploadWANBenchmarkLossLatencyCPUAndCompetingTraffic(t *testing.T) {
	e := startWAN(t)
	ctx, s, scope, token, id, work, sink, client, port, small, digest, smallDigest, exe := e.ctx, e.s, e.scope, e.token, e.id, e.work, e.sink, e.client, e.port, e.small, e.digest, e.smallDigest, e.exe
	report := wanReport{Host: runtime.GOOS + "/" + runtime.GOARCH, PayloadBytes: wanPayload, PayloadSHA256: digest, SegmentBytes: 4 << 20}
	// The report is written even when a check fails, so a red run still
	// shows what each sender and the controller did.
	defer func() {
		encoded, _ := json.MarshalIndent(report, "", "  ")
		if path := os.Getenv("FREIGHTCTL_WAN_EVIDENCE"); path != "" {
			_ = os.WriteFile(path, append(encoded, '\n'), 0o600)
		}
		for _, v := range report.Verdicts {
			t.Log(v)
		}
		for _, r := range report.Runs {
			t.Logf("%-22s %-26s %6.1f Mbit/s %6.1f s peak lanes %d mean %.1f base %.0f ms max queue %.0f ms competitor %.1f", r.Scenario, r.Sender, r.Mbit, r.Seconds, r.PeakLanes, r.MeanLanes, r.BaseRTT, r.MaxQueue, r.Competitor)
			if len(r.Timeline) > 0 {
				var b strings.Builder
				for _, x := range r.Timeline {
					fmt.Fprintf(&b, " %d:%s:%.0fms/%.0fq/%.1fM", x.Lanes, x.Decision, x.RTTMillis, x.QueueMillis, x.Goodput/1e6)
				}
				t.Logf("  timeline%s", b.String())
			}
		}
	}()
	only := os.Getenv("FREIGHTCTL_WAN_ONLY") // development filter; evidence runs leave it empty
	want := func(name string) bool { return only == "" || strings.Contains(","+only+",", ","+name+",") }
	report.DockerKernel, _ = wanDocker(ctx, "info", "-f", "{{.KernelVersion}}")
	report.Congestion, _ = exe("sysctl", "-n", "net.ipv4.tcp_congestion_control")
	report.Packages, _ = exe("sh", "-c", "apk info -v 2>/dev/null | grep -E '^(iperf3|curl|iproute2|ethtool|socat)-[0-9]' | sort | tr '\\n' ' '")

	shape := func(l wanLink) {
		t.Helper()
		args := []string{"tc", "qdisc", "replace", "dev", "eth0", "root", "netem", "delay", fmt.Sprintf("%dms", l.DelayMillis)}
		if l.LossPercent > 0 {
			args = append(args, "loss", fmt.Sprintf("%g%%", l.LossPercent))
		}
		args = append(args, "rate", fmt.Sprintf("%dmbit", l.RateMbit), "limit", strconv.Itoa(l.Limit))
		if out, err := exe(args...); err != nil {
			t.Fatal(out, err)
		}
	}
	accepted := func(fileID string) string {
		t.Helper()
		_, stream, err := s.Download(ctx, scope, fileID)
		if err != nil {
			t.Fatal(err)
		}
		defer stream.Close()
		h := secure.NewDigest()
		if _, err = io.Copy(h, stream); err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf("%x", h.Sum(nil))
	}
	runs := 0
	send := func(scenario string, l wanLink, lanes int, cpus string) wanRun {
		t.Helper()
		runs++
		out, err := exe("/work/freightctl", "accelerated-upload", "--url", fmt.Sprintf("https://freightctl.test:%d", port), "--tenant", scope.Tenant, "--partner", scope.Partner,
			"--token-file", "/work/token", "--ca-file", "/work/ca.pem", "--file", "/work/payload", "--path", fmt.Sprintf("/wan-%s-%d.bin", id, runs),
			"--max-lanes", strconv.Itoa(lanes), "--segment-size", strconv.Itoa(4<<20), "--timeout", "15m")
		var r accel.Result
		if json.Unmarshal([]byte(out[:max(0, strings.LastIndex(out, "}")+1)]), &r) != nil || err != nil || r.Result != "accepted" {
			t.Fatalf("%s: freightctl sender did not land its file: %v %s", scenario, err, out)
		}
		sender := "freightctl-accelerated"
		if lanes == 1 {
			sender = "freightctl-one-lane"
		}
		return wanRun{Scenario: scenario, Sender: sender, Link: l, CPUs: cpus, Seconds: r.Seconds, Mbit: r.Goodput / 1e6, PeakLanes: r.PeakLanes, MeanLanes: r.MeanLanes,
			BaseRTT: r.BaseMillis, MaxQueue: r.MaxQueue, Retries: r.Retries, RTTSource: r.RTTSource, Bytes: wanPayload, FileSHA256: accepted(r.FileID), Timeline: r.Timeline}
	}
	curl := func(scenario string, l wanLink) wanRun {
		t.Helper()
		runs++
		// A name of its own for each request: Docker Desktop shows a file
		// that was just removed and written again late.
		name := fmt.Sprintf("headers-%d", runs)
		headers := fmt.Sprintf("Authorization: Bearer %s\nIdempotency-Key: wan-curl-%s-%d\nX-File-Size: %d\nX-Content-SHA256: %s\nContent-Type: application/octet-stream\n", token.Bytes, id, runs, len(small), smallDigest)
		if err := os.WriteFile(filepath.Join(work, name), []byte(headers), 0o600); err != nil {
			t.Fatal(err)
		}
		defer os.Remove(filepath.Join(work, name))
		out, err := exe("curl", "-sS", "--http1.1", "--tlsv1.3", "--cacert", "/work/ca.pem", "-H", "@/work/"+name, "--data-binary", "@/work/payload-head",
			"-o", "/tmp/curl.json", "-w", "%{http_code} %{time_total}", fmt.Sprintf("https://freightctl.test:%d/v1/tenants/%s/partners/%s/files", port, scope.Tenant, scope.Partner))
		fields := strings.Fields(out)
		if err != nil || len(fields) != 2 || fields[0] != "201" {
			t.Fatalf("%s: stock curl single stream did not land its file: %v %s", scenario, err, out)
		}
		body, _ := exe("cat", "/tmp/curl.json")
		var landed struct {
			File struct {
				ID string `json:"id"`
			} `json:"file"`
		}
		if json.Unmarshal([]byte(body), &landed) != nil {
			t.Fatal("curl acceptance", body)
		}
		seconds, _ := strconv.ParseFloat(fields[1], 64)
		r := wanRun{Scenario: scenario, Sender: "stock-curl-single-stream", Link: l, CPUs: "2", Seconds: seconds, Mbit: float64(len(small)) * 8 / seconds / 1e6, FileSHA256: accepted(landed.File.ID)}
		if r.FileSHA256 != smallDigest {
			t.Fatalf("%s: stock curl bytes differ", scenario)
		}
		r.Bytes, r.Verified = len(small), true
		return r
	}
	// competing runs a stock iperf3 CUBIC flow through the same bottleneck,
	// starts the transfer once that flow has settled, and returns the flow's
	// mean throughput while the transfer was running.
	competing := func(transfer func() wanRun) wanRun {
		t.Helper()
		// The stock iperf3 server takes one test at a time and can refuse
		// a control connection right after the previous test; retry.
		for attempt := 0; ; attempt++ {
			exe("pkill", "iperf3")
			time.Sleep(2 * time.Second)
			if out, err := exe("sh", "-c", "iperf3 -c "+sink+" -t 900 -i 1 --forceflush > /tmp/iperf.log 2>&1 &"); err != nil {
				t.Fatal(out, err)
			}
			time.Sleep(wanLead * time.Second)
			log, _ := exe("cat", "/tmp/iperf.log")
			if _, n := competitorMbit(log, 1, wanLead); n >= 3 && !strings.Contains(log, "error") {
				break
			}
			if attempt == 4 {
				t.Fatalf("competitor would not start: %s", log)
			}
		}
		r := transfer()
		exe("pkill", "iperf3")
		log, _ := exe("cat", "/tmp/iperf.log")
		mean, n := competitorMbit(log, wanLead+1, wanLead+r.Seconds-1)
		if n < 2 {
			t.Fatalf("competitor measured over too few seconds (%d): %s", n, log)
		}
		r.Competitor = mean
		return r
	}
	alone := func(seconds int) float64 {
		t.Helper()
		var out string
		var err error
		for attempt := 0; attempt < 5; attempt++ {
			exe("pkill", "iperf3")
			time.Sleep(2 * time.Second)
			if out, err = exe("iperf3", "-c", sink, "-t", strconv.Itoa(wanLead+seconds), "-i", "1", "--forceflush"); err == nil {
				break
			}
		}
		if err != nil {
			t.Fatal(out, err)
		}
		mean, n := competitorMbit(out, wanLead+1, float64(wanLead+seconds))
		if n < 2 {
			t.Fatal("competitor alone", out)
		}
		return mean
	}
	check := func(ok bool, verdict string, args ...any) {
		t.Helper()
		line := fmt.Sprintf(verdict, args...)
		report.Verdicts = append(report.Verdicts, map[bool]string{true: "pass: ", false: "FAIL: "}[ok]+line)
		if !ok {
			t.Error(line)
		}
	}

	// netem's limit counts packets still in the delay line: at 100 Mbit/s
	// and 100 ms that is ~833, so 2000 leaves ~140 ms of real queue. The
	// branch uplink is 20 Mbit/s with the same ~140 ms queue, slow enough
	// that a 128 MiB transfer beside a competitor lasts long enough for the
	// controller to have grown if it were going to.
	lossy := wanLink{DelayMillis: 100, LossPercent: 1, RateMbit: 100, Limit: 2000}
	clean := wanLink{DelayMillis: 100, RateMbit: 100, Limit: 2000}
	branch := wanLink{DelayMillis: 100, RateMbit: 20, Limit: 400}

	if only != "" && want("lossy-accel") {
		shape(lossy)
		report.Runs = append(report.Runs, send("long-lossy", lossy, accel.MaxLanes, "2"))
	}
	if want("lossy") {
		shape(lossy)
		lossCurl := repeated(func() wanRun { return curl("long-lossy", lossy) })
		lossOne := send("long-lossy", lossy, 1, "2")
		lossAccel := send("long-lossy", lossy, accel.MaxLanes, "2")
		report.Runs = append(report.Runs, lossCurl, lossOne, lossAccel)
		check(lossAccel.Mbit >= 2*lossCurl.Mbit && lossAccel.Mbit >= 2*lossOne.Mbit,
			"100 ms / 1%% loss / 100 Mbit/s: accelerated %.1f Mbit/s vs stock curl %.1f and one lane %.1f (needs 2x both)", lossAccel.Mbit, lossCurl.Mbit, lossOne.Mbit)
	}

	if want("clean") {
		shape(clean)
		cleanOne := send("long-clean", clean, 1, "2")
		cleanAccel := send("long-clean", clean, accel.MaxLanes, "2")
		report.Runs = append(report.Runs, cleanOne, cleanAccel)
		check(cleanAccel.Mbit >= 0.8*cleanOne.Mbit, "100 ms clean 100 Mbit/s: accelerated %.1f Mbit/s vs one lane %.1f (must not be slower than 0.8x)", cleanAccel.Mbit, cleanOne.Mbit)
	}

	// Fairness on a full link: beside a stock CUBIC flow that was there
	// first, the accelerated sender must leave that flow the share it keeps
	// beside one ordinary stream, and must itself stay near one lane.
	if want("fair") {
		shape(branch)
		branchAlone := alone(15)
		fairOne := competing(func() wanRun { return send("branch-full-competing", branch, 1, "2") })
		fairAccel := competing(func() wanRun { return send("branch-full-competing", branch, accel.MaxLanes, "2") })
		report.Runs = append(report.Runs, fairOne, fairAccel)
		check(fairAccel.Seconds >= 15, "full link: the competing transfer lasted %.0f s, long enough to judge growth (needs 15 s)", fairAccel.Seconds)
		check(fairAccel.Competitor >= 0.8*fairOne.Competitor,
			"full link: competitor keeps %.1f Mbit/s beside the accelerated sender vs %.1f beside one lane (alone %.1f; needs 0.8x)", fairAccel.Competitor, fairOne.Competitor, branchAlone)
		check(fairAccel.MeanLanes <= 2, "full link: the accelerated sender averaged %.2f lanes, peak %d, beside the competitor (needs at most 2 on average)", fairAccel.MeanLanes, fairAccel.PeakLanes)
	}

	// On a lossy link the competitor is held back by loss, not by capacity,
	// so the accelerated sender may use the idle capacity but must not take
	// the competitor's own throughput.
	if want("lossyfair") {
		shape(lossy)
		lossyAlone := alone(wanAlone)
		lossyFair := competing(func() wanRun { return send("long-lossy-competing", lossy, accel.MaxLanes, "2") })
		report.Runs = append(report.Runs, lossyFair)
		check(lossyFair.Competitor >= 0.8*lossyAlone,
			"lossy link: competitor keeps %.1f Mbit/s beside the accelerated sender vs %.1f alone (needs 0.8x)", lossyFair.Competitor, lossyAlone)
	}

	// A small client CPU still lands verified bytes; its speed is recorded.
	if want("cpu") {
		shape(lossy)
		if out, err := wanDocker(ctx, "update", "--cpus", "0.5", client); err != nil {
			t.Fatal(out, err)
		}
		cpuAccel := send("long-lossy-half-cpu", lossy, accel.MaxLanes, "0.5")
		report.Runs = append(report.Runs, cpuAccel)
		check(cpuAccel.FileSHA256 == digest, "half a CPU: accelerated %.1f Mbit/s, bytes verified", cpuAccel.Mbit)
	}

	for i := range report.Runs {
		r := &report.Runs[i]
		if r.Sender != "stock-curl-single-stream" {
			r.Verified = r.FileSHA256 == digest
		}
		check(r.Verified, "%s/%s accepted exactly its %d payload bytes", r.Scenario, r.Sender, r.Bytes)
	}
	if only != "" {
		check(false, "scenario filter %q set: this run is not complete evidence", only)
	}
}
