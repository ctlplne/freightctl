//go:build integration && pesitpeer && (linux || darwin)

package pesit_test

import (
	"bytes"
	"context"
	"io"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/egress/egresstest"
	"github.com/ctlplne/freightctl/internal/pesit"
)

const waarpPeerImage = "freightctl-pesit-peer:waarp-0.18.0"

func docker(ctx context.Context, stdin []byte, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "docker", args...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// waarpReceiver starts stock Waarp Gateway as a PeSIT-TLS server and
// returns the pinned destination freightctl dials and a reader of the
// files it kept.
func waarpReceiver(t *testing.T, ctx context.Context, login, password string) (secure.PeSITDestination, func(name string) []byte, func(args ...string) string) {
	t.Helper()
	dir := t.TempDir()
	ssl := func(args ...string) {
		t.Helper()
		cmd := exec.Command("openssl", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("openssl %v: %v %s", args, err, out)
		}
	}
	ssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc", "-days", "1", "-subj", "/CN=waarp.test",
		"-addext", "subjectAltName=DNS:waarp.test", "-addext", "extendedKeyUsage=serverAuth", "-keyout", "tls.key", "-out", "tls.pem")
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	id := secure.NewID()[:8]
	network := "freightctl-pesit-" + id
	if out, err := docker(ctx, nil, "network", "create", network); err != nil {
		t.Fatal(out, err)
	}
	t.Cleanup(func() { docker(context.Background(), nil, "network", "rm", network) })
	container := "freightctl-pesit-waarp-rx-" + id
	args := []string{"run", "-d", "--name", container, "--network", network, "--network-alias", "waarp.test", "-e", "FREIGHTCTL_LISTEN_NAME=waarp.test",
		"--memory", "512m", "--cpus", "1", "--pids-limit", "256",
		"--label", "freightctl.purpose=pesit-interoperability", "-e", "FREIGHTCTL_PEER_ROLE=receiver", "-e", "FREIGHTCTL_SERVER_ID=WAARP",
		"-e", "FREIGHTCTL_LOGIN=" + login, "-e", "FREIGHTCTL_PASSWORD=" + password,
		"-e", "FREIGHTCTL_SERVER_CERT_PEM=" + string(read("tls.pem")), "-e", "FREIGHTCTL_SERVER_KEY_PEM=" + string(read("tls.key"))}
	if runtime.GOOS != "linux" {
		args = append(args, "-p", "127.0.0.1::6330")
	}
	if out, err := docker(ctx, nil, append(args, waarpPeerImage)...); err != nil {
		t.Fatal(out, err)
	}
	t.Cleanup(func() {
		if t.Failed() {
			logs, _ := docker(context.Background(), nil, "exec", container, "sh", "-c", "tail -40 log/gatewayd.log")
			t.Log("Waarp log:\n" + logs)
		}
		docker(context.Background(), nil, "rm", "-f", container)
	})
	deadline := time.Now().Add(3 * time.Minute)
	for {
		out, _ := docker(ctx, nil, "exec", container, "sh", "-c", "grep -c 'has started' log/gatewayd.log")
		if strings.TrimSpace(out) == "1" {
			break
		}
		running, _ := docker(ctx, nil, "inspect", "-f", "{{.State.Running}}", container)
		if time.Now().After(deadline) || strings.TrimSpace(running) == "false" {
			logs, _ := docker(ctx, nil, "logs", "--tail", "40", container)
			t.Fatalf("Waarp did not start:\n%s", logs)
		}
		time.Sleep(time.Second)
	}
	address := ""
	if runtime.GOOS == "linux" {
		ip, err := docker(ctx, nil, "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", container)
		if err != nil {
			t.Fatal(ip, err)
		}
		address = strings.TrimSpace(ip) + ":6330"
	} else {
		port, err := docker(ctx, nil, "port", container, "6330/tcp")
		if err != nil {
			t.Fatal(port, err)
		}
		address = strings.TrimSpace(strings.Split(port, "\n")[0])
	}
	caRef := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caRef, read("tls.pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	dest := secure.PeSITDestination{Address: address, ServerName: "waarp.test", CAFile: caRef, CASHA256: secure.Digest(read("tls.pem"))}
	kept := func(name string) []byte {
		out, err := exec.CommandContext(ctx, "docker", "exec", container, "cat", "data/in/"+name).Output()
		if err != nil {
			return nil
		}
		return out
	}
	cli := func(args ...string) string {
		out, _ := docker(ctx, nil, append([]string{"exec", container, "bin/waarp-gateway", "-a", "http://admin:admin_password@127.0.0.1:8080"}, args...)...)
		return out
	}
	return dest, kept, cli
}

// TestPeSITSendToStockWaarp: freightctl's requester writes a file to
// stock Waarp Gateway 0.18.0 acting as a PeSIT-TLS server over TLS 1.3;
// Waarp's ACK(TRANS.END) 0 with the same counts is the confirmation, and
// Waarp keeps exactly the bytes sent.
func TestPeSITSendToStockWaarp(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Minute)
	defer cancel()
	const login, password = "FREIGHTC", "Pw.4711y"
	dest, kept, cli := waarpReceiver(t, ctx, login, password)
	data := make([]byte, 1<<20+4321)
	rand.NewChaCha8([32]byte{9}).Read(data)
	cfg := pesit.InitiatorConfig{RequesterID: login, ServerID: "WAARP", Password: []byte(password), SyncIntervalKB: 64, SyncWindow: 2, Timeout: time.Minute}
	send := func(name string, transfer uint32, restarted bool) (*pesit.SendResult, error) {
		conn, err := secure.DialPeSIT(egresstest.Here(ctx), dest)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		return pesit.Send(ctx, conn, cfg, pesit.OutboundFile{FileName: name, TransferID: transfer, Restarted: restarted, Created: time.Now().UTC().Format("060102150405"),
			ArticleLength: 4096, Size: int64(len(data)), Open: func(o int64) io.Reader { return bytes.NewReader(data[o:]) }})
	}
	res, err := send("in/first.bin", 7001, false)
	if err != nil || res.Stage != pesit.StageConfirm {
		t.Fatalf("send: %+v %v", res, err)
	}
	t.Logf("confirmed: %+v", res)
	if got := kept("first.bin"); !bytes.Equal(got, data) {
		t.Fatalf("Waarp kept %d bytes, want the %d sent", len(got), len(data))
	}
	// The receiver contract's duplicate rule: a resend of the same transfer
	// under the same name, restarted or not, is confirmed and leaves one
	// copy of the same bytes.
	for _, restarted := range []bool{false, true} {
		res, err = send("in/first.bin", 7001, restarted)
		if err != nil || res.Stage != pesit.StageConfirm || res.ResumedAt != 0 {
			t.Fatalf("resend (restarted %v): %+v %v", restarted, res, err)
		}
		if got := kept("first.bin"); !bytes.Equal(got, data) {
			t.Fatalf("after a resend (restarted %v) Waarp keeps %d bytes", restarted, len(got))
		}
	}
	list := cli("transfer", "list")
	if strings.Count(list, "(receive as server) [DONE]") != 3 {
		t.Fatalf("Waarp transfers:\n%s", list)
	}
}
