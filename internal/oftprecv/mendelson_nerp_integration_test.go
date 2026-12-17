//go:build integration && oftppeer && (linux || darwin)

package oftprecv_test

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/checks"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/oftprecv"
)

// TestOFTPReceiveNERPToStockMendelson: freightctl holds two files a stock
// mendelson station sent until their checks decide (no EERP while held);
// the receiving account releases one and the other is rejected. When
// mendelson calls again on its own, it verifies the signed EERP for the
// released file and receives a signed NERP (34, file processing failed)
// for the rejected one.
func TestOFTPReceiveNERPToStockMendelson(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Minute)
	defer cancel()
	if _, err := exec.LookPath("docker"); err != nil {
		t.Fatal("docker is required for the mendelson peer")
	}
	fx := newFixture(t, ctx, 1<<20)
	dir := fx.dir
	ssl := func(args ...string) {
		t.Helper()
		cmd := exec.Command("openssl", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("openssl %v: %v %s", args, err, out)
		}
	}
	ssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc", "-days", "1", "-subj", "/CN=freightctl.test",
		"-addext", "subjectAltName=DNS:freightctl.test", "-addext", "extendedKeyUsage=serverAuth", "-keyout", "tls.key", "-out", "tls.pem")
	ssl("x509", "-in", "tls.pem", "-outform", "DER", "-out", "tls.der")
	for name, mode := range map[string]os.FileMode{"tls.key": 0o600, "tls.pem": 0o644} {
		if err := os.Chmod(filepath.Join(dir, name), mode); err != nil {
			t.Fatal(err)
		}
	}
	// Every file of this tenant is held for a CSV check.
	checking := &checks.Service{Custody: fx.service}
	if _, err := checking.Register(ctx, fx.scope, "oftp-nerp-policy", checks.PolicyRequest{Definition: checks.Policy{Schema: 1, Kind: "csv",
		Columns: []checks.Column{{Name: "account", Type: "text", Required: true}}}}); err != nil {
		t.Fatal(err)
	}
	id := secure.NewID()[:8]
	network := "freightctl-oftp2-nerp-" + id
	if out, err := docker(ctx, nil, "network", "create", network); err != nil {
		t.Fatal(out, err)
	}
	t.Cleanup(func() { docker(context.Background(), nil, "network", "rm", network) })
	host, addHost := "127.0.0.1", "freightctl.test:host-gateway"
	if runtime.GOOS == "linux" {
		gw, err := docker(ctx, nil, "network", "inspect", "-f", "{{(index .IPAM.Config 0).Gateway}}", network)
		if err != nil {
			t.Fatal(gw, err)
		}
		host = strings.TrimSpace(gw)
		addHost = "freightctl.test:" + host
	}
	tcp, err := net.Listen("tcp", host+":0")
	if err != nil {
		t.Fatal(err)
	}
	listener, err := secure.NewOFTPListener(tcp, filepath.Join(dir, "tls.pem"), filepath.Join(dir, "tls.key"))
	if err != nil {
		t.Fatal(err)
	}
	srv, err := oftprecv.New(ctx, fx.service, fx.writerScope, fx.cfg)
	if err != nil {
		t.Fatal(err)
	}
	serving, stop := context.WithCancel(ctx)
	defer stop()
	go srv.Serve(serving, listener)
	port := tcp.Addr().(*net.TCPAddr).Port
	tlsDER, _ := os.ReadFile(filepath.Join(dir, "tls.der"))
	eerpDER, _ := os.ReadFile(fx.eerp.certPath)
	good, bad := []byte("account\nA-1\nA-2\n"), []byte("customer\nX\n")

	// Mendelson sends both and keeps calling every minute for what it is
	// owed, for at most four minutes.
	done := make(chan mendelsonRun, 1)
	go func() {
		done <- runMendelson(t, ctx, network, addHost, port, map[string]string{"FREIGHTCTL_PASSWORD": password, "FREIGHTCTL_CIPHER": "aes256-cbc",
			"FREIGHTCTL_SIGNALG": "sha-256", "FREIGHTCTL_POLL_MINUTES": "1", "FREIGHTCTL_WAIT": "240"},
			map[string][]byte{"tls.der": tlsDER, "eerp.der": eerpDER}, map[string][]byte{"GOOD.CSV": good, "BAD.CSV": bad})
	}()
	// Both arrive and are held; then the account decides.
	files := map[string]string{}
	for deadline := time.Now().Add(4 * time.Minute); len(files) < 2; time.Sleep(time.Second) {
		if time.Now().After(deadline) {
			t.Fatalf("held files: %v", files)
		}
		x, err := fx.db.Begin(ctx, fx.writerScope)
		if err != nil {
			t.Fatal(err)
		}
		rows, err := x.Tx.Query(ctx, `SELECT evidence->'binding'->>'dataset',file_id::text,evidence->>'held' FROM oftp_inbound_files`)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var dataset, fileID, held string
			if rows.Scan(&dataset, &fileID, &held) == nil && held == "true" {
				files[dataset] = fileID
			}
		}
		rows.Close()
		x.Tx.Rollback(ctx)
	}
	t.Logf("both files held: %v", files)
	for dataset, fileID := range files {
		if _, err = checking.Run(ctx, fx.writerScope, fileID, "oftp-nerp-check-"+dataset); err != nil {
			t.Fatal(err)
		}
	}
	view, err := checking.Get(ctx, fx.writerScope, files["GOOD.CSV"])
	if err != nil || view.Check.State != "passed" {
		t.Fatalf("GOOD.CSV check: %+v %v", view, err)
	}
	if _, err = checking.Release(ctx, fx.writerScope, files["GOOD.CSV"], "oftp-nerp-release", checks.ReleaseDecision{SHA256: secure.Digest(good),
		PolicyHash: view.Check.PolicyHash, ReportHash: view.Check.ReportHash, Revision: view.Check.Revision}); err != nil {
		t.Fatal(err)
	}
	if view, err = checking.Get(ctx, fx.writerScope, files["BAD.CSV"]); err != nil || view.Check.State != "rejected" {
		t.Fatalf("BAD.CSV check: %+v %v", view, err)
	}
	t.Logf("checks decided: GOOD.CSV released, BAD.CSV rejected")
	// One more file makes the station call again; in that session the
	// listener hands over what it owes (the EERP and the NERP).
	names, err := docker(ctx, nil, "ps", "--filter", "name=freightctl-oftp2-mendelson-", "--format", "{{.Names}}")
	if err != nil || strings.Count(strings.TrimSpace(names), "\n") != 0 || strings.TrimSpace(names) == "" {
		t.Fatalf("mendelson container: %q %v", names, err)
	}
	if out, err := docker(ctx, nil, "exec", strings.TrimSpace(names), "sh", "-c",
		"cd /opt/oftp2 && cp /work/files/GOOD.CSV messages/freightctl/outbox/GOOD.CSV/.again && mv messages/freightctl/outbox/GOOD.CSV/.again messages/freightctl/outbox/GOOD.CSV/AGAIN.CSV"); err != nil {
		t.Fatal(out, err)
	}
	var r mendelsonRun
	select {
	case r = <-done:
	case <-time.After(8 * time.Minute):
		t.Fatal("mendelson did not finish")
	}
	t.Logf("mendelson transfer log:\n%s", tail(r.transfers, 40))
	var lines []string
	for _, l := range strings.Split(r.transfers, "\n") {
		if strings.Contains(l, "BAD.CSV") && strings.Contains(strings.ToLower(l), "nerp") {
			lines = append(lines, l)
		}
	}
	if len(lines) == 0 || !strings.Contains(r.transfers, "Acknowledgement signature (EERP) verified successfully") {
		t.Fatalf("mendelson did not take the EERP and the NERP:\n%s", tail(r.transfers, 60))
	}
	// freightctl recorded both responses as delivered.
	x, err := fx.db.Begin(ctx, fx.writerScope)
	if err != nil {
		t.Fatal(err)
	}
	var eerps, nerps int
	err = x.Tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE evidence->>'command'='EERP'),count(*) FILTER (WHERE evidence->>'command'='NERP') FROM oftp_inbound_responses`).Scan(&eerps, &nerps)
	x.Tx.Rollback(ctx)
	if err != nil || eerps != 1 || nerps != 1 {
		t.Fatalf("responses delivered: %d EERP, %d NERP %v", eerps, nerps, err)
	}
	t.Logf("mendelson on the NERP:\n%s", strings.Join(lines, "\n"))
}
