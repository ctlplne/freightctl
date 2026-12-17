//go:build integration && oftppeer && (linux || darwin)

package oftprecv_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/oftprecv"
	"github.com/ctlplne/freightctl/internal/store"
)

const mendelsonPeerImage = "freightctl-oftp2-peer:mendelson-1.1b53"

func docker(ctx context.Context, stdin []byte, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "docker", args...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// mendelsonRun is one stock mendelson station sending files to freightctl.
type mendelsonRun struct {
	console, runtime, transfers string
	exit                        string
}

func runMendelson(t *testing.T, ctx context.Context, network, addHost string, port int, env map[string]string, inputs map[string][]byte, files map[string][]byte) mendelsonRun {
	t.Helper()
	return runMendelsonSigned(t, ctx, network, addHost, port, env, inputs, files, nil)
}

// runMendelsonSigned runs a station that signs its files: once it has
// published its new signing certificate, pin is called with it before the
// station may send.
func runMendelsonSigned(t *testing.T, ctx context.Context, network, addHost string, port int, env map[string]string, inputs map[string][]byte, files map[string][]byte, pin func(certificate []byte)) mendelsonRun {
	t.Helper()
	if pin != nil {
		env["FREIGHTCTL_SIGN"] = "1"
	}
	container := "freightctl-oftp2-mendelson-" + secure.NewID()[:8]
	args := []string{"run", "-d", "--name", container, "--network", network, "--add-host", addHost,
		"--memory", "1g", "--cpus", "1", "--pids-limit", "512",
		"-e", "FREIGHTCTL_STATION=" + station, "-e", "FREIGHTCTL_PARTNER=" + partner,
		"-e", "FREIGHTCTL_ADDRESS=freightctl.test", "-e", fmt.Sprintf("FREIGHTCTL_PORT=%d", port)}
	for k, v := range env {
		args = append(args, "-e", k+"="+v)
	}
	if out, err := docker(ctx, nil, append(args, mendelsonPeerImage)...); err != nil {
		t.Fatal(out, err)
	}
	t.Cleanup(func() { docker(context.Background(), nil, "rm", "-f", container) })
	put := func(path string, data []byte) {
		t.Helper()
		if out, err := docker(ctx, data, "exec", "-i", container, "sh", "-c", "cat > "+path); err != nil {
			t.Fatal(out, err)
		}
	}
	if out, err := docker(ctx, nil, "exec", container, "mkdir", "/work/files"); err != nil {
		t.Fatal(out, err)
	}
	for name, data := range inputs {
		put("/work/"+name, data)
	}
	for name, data := range files {
		put("/work/files/"+name, data)
	}
	put("/work/ready", nil)
	if pin != nil {
		for i := 0; ; i++ {
			if _, err := docker(ctx, nil, "exec", container, "test", "-f", "/out/signing-ready"); err == nil {
				break
			}
			if i > 600 {
				logs, _ := docker(context.Background(), nil, "logs", "--tail", "40", container)
				t.Fatalf("mendelson never published its signing certificate:\n%s", logs)
			}
			time.Sleep(200 * time.Millisecond)
		}
		certificate, err := exec.CommandContext(ctx, "docker", "exec", container, "cat", "/out/partner-sign.der").Output()
		if err != nil || len(certificate) == 0 {
			t.Fatalf("signing certificate: %v", err)
		}
		pin(certificate)
		put("/work/go", nil)
	}
	wait, cancel := context.WithTimeout(ctx, 6*time.Minute)
	defer cancel()
	exit, err := docker(wait, nil, "wait", container)
	if err != nil {
		logs, _ := docker(context.Background(), nil, "logs", "--tail", "80", container)
		t.Fatalf("mendelson did not finish: %v %s\n%s", err, exit, logs)
	}
	out := filepath.Join(t.TempDir(), "out")
	if msg, err := docker(ctx, nil, "cp", container+":/out", out); err != nil {
		t.Fatal(msg, err)
	}
	read := func(name string) string {
		b, _ := os.ReadFile(filepath.Join(out, name))
		return string(b)
	}
	return mendelsonRun{console: read("mendelson.log"), runtime: read("runtime.txt"), transfers: read("transfers.log"), exit: strings.TrimSpace(exit)}
}

// TestOFTPReceiveFromStockMendelsonWithSignedEERPs: the stock mendelson
// opensource OFTP2 1.1b53 station calls serve-oftp2 over TLS 1.3, sends
// files and asks for signed EERPs; freightctl keeps the exact octets and
// answers with EERPs signed by its pinned key, which mendelson verifies
// with freightctl's certificate (it marks a transfer failed otherwise).
// Run once with suite 04 (AES-256, SHA-256) and once with suite 06
// (AES-256, SHA-512); then a wrong password gets nothing in.
func TestOFTPReceiveFromStockMendelsonWithSignedEERPs(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Minute)
	defer cancel()
	if _, err := exec.LookPath("docker"); err != nil {
		t.Fatal("docker is required for the mendelson peer")
	}
	fx := newFixture(t, ctx, 32<<20)
	dir := fx.dir
	ssl := func(args ...string) {
		t.Helper()
		cmd := exec.Command("openssl", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("openssl %v: %v %s", args, err, out)
		}
	}
	// freightctl's TLS identity for freightctl.test, the name mendelson
	// dials; mendelson trusts exactly this certificate.
	ssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc", "-days", "1", "-subj", "/CN=freightctl.test",
		"-addext", "subjectAltName=DNS:freightctl.test", "-addext", "extendedKeyUsage=serverAuth", "-keyout", "tls.key", "-out", "tls.pem")
	ssl("x509", "-in", "tls.pem", "-outform", "DER", "-out", "tls.der")
	if err := os.Chmod(filepath.Join(dir, "tls.key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(dir, "tls.pem"), 0o644); err != nil {
		t.Fatal(err)
	}
	read := func(path string) []byte {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	id := secure.NewID()[:8]
	network := "freightctl-oftp2-" + id
	if out, err := docker(ctx, nil, "network", "create", network); err != nil {
		t.Fatal(out, err)
	}
	t.Cleanup(func() { docker(context.Background(), nil, "network", "rm", network) })
	// Docker Desktop forwards host-gateway to the host's loopback; on
	// Linux the receiver listens on this network's own gateway only.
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
	// The station certificate also decrypts files encrypted to it.
	mainCfg := fx.cfg
	mainCfg.AcceptEncrypted = true
	srv, err := oftprecv.New(ctx, fx.service, fx.writerScope, mainCfg)
	if err != nil {
		t.Fatal(err)
	}
	serving, stop := context.WithCancel(ctx)
	defer stop()
	go srv.Serve(serving, listener)
	port := tcp.Addr().(*net.TCPAddr).Port

	records := func() []store.OFTPInbound {
		t.Helper()
		x, err := fx.db.Begin(ctx, fx.writerScope)
		if err != nil {
			t.Fatal(err)
		}
		defer x.Tx.Rollback(ctx)
		rows, err := x.Tx.Query(ctx, `SELECT m.evidence FROM oftp_inbound_files m ORDER BY m.request_key`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []store.OFTPInbound
		for rows.Next() {
			var raw []byte
			var r store.OFTPInbound
			if err = rows.Scan(&raw); err != nil {
				t.Fatal(err)
			}
			if err = json.Unmarshal(raw, &r); err != nil {
				t.Fatal(err)
			}
			out = append(out, r)
		}
		return out
	}
	inputs := map[string][]byte{"tls.der": read(filepath.Join(dir, "tls.der")), "eerp.der": read(fx.eerp.certPath)}
	csv := bytes.Repeat([]byte("ORDER;4711;2026-12-04;PART-0815;12;PCS\r\n"), 100000) // 3.9 MB
	edi := []byte("UNA:+.? 'UNB+UNOC:3+PARTNER+FREIGHTCTL+261204:1530+1'UNH+1+DELFOR:D:96A:UN'BGM+241+4711+9'UNT+3+1'UNZ+1+1'")
	runs := []struct {
		name, signalg, compress, encrypt, cipher string
		suite                                    int
		files                                    map[string][]byte
	}{
		{"SHA-256", "sha-256", "0", "0", "aes256-cbc", secure.OFTPSuiteAESSHA256, map[string][]byte{"ORDERS.CSV": csv, "DELFOR.EDI": edi}},
		{"SHA-512", "sha-512", "0", "0", "aes256-cbc", secure.OFTPSuiteAESSHA512, map[string][]byte{"INVOICES.CSV": csv[:1<<20]}},
		// Compressed: mendelson sends a CMS CompressedData envelope; the
		// signed EERP must carry the hash of that envelope as sent.
		{"SHA-256 compressed", "sha-256", "1", "0", "aes256-cbc", secure.OFTPSuiteAESSHA256, map[string][]byte{"PACKED.CSV": csv, "PACKED.EDI": edi}},
		// Encrypted to freightctl's station certificate: AES-256 (suite
		// 04) and 3DES with SHA-512 (suite 05).
		{"AES-256 encrypted", "sha-256", "0", "1", "aes256-cbc", secure.OFTPSuiteAESSHA256, map[string][]byte{"SEALED.CSV": csv, "SEALED.EDI": edi}},
		{"3DES encrypted", "sha-512", "0", "1", "3des", secure.OFTPSuite3DESSHA512, map[string][]byte{"LOCKED.CSV": csv[:1<<20]}},
	}
	accepted := 0
	// FREIGHTCTL_OFTP2_RUNS=name,name runs only those (development only;
	// qualification runs them all).
	only := os.Getenv("FREIGHTCTL_OFTP2_RUNS")
	for _, run := range runs {
		if only != "" && !strings.Contains(","+only+",", ","+run.name+",") {
			continue
		}
		before := accepted
		r := runMendelson(t, ctx, network, addHost, port, map[string]string{"FREIGHTCTL_PASSWORD": password,
			"FREIGHTCTL_CIPHER": run.cipher, "FREIGHTCTL_SIGNALG": run.signalg, "FREIGHTCTL_COMPRESS": run.compress, "FREIGHTCTL_ENCRYPT": run.encrypt}, inputs, run.files)
		t.Logf("%s run: exit %s\nmendelson transmissions:\n%s\nmendelson transfer log:\n%s", run.name, r.exit, r.runtime, r.transfers)
		got := records()
		accepted = len(got)
		if accepted-before != len(run.files) {
			t.Fatalf("%s: freightctl accepted %d files, want %d\nmendelson console tail:\n%s", run.name, accepted-before, len(run.files), tail(r.console, 60))
		}
		for _, rec := range got {
			want, ok := run.files[rec.Binding.Dataset]
			if !ok {
				continue
			}
			if !rec.Binding.SignedEERP || rec.Binding.CipherSuite != run.suite || rec.Binding.PartnerCode != partner {
				t.Fatalf("%s binding %+v", run.name, rec.Binding)
			}
			if encrypted := run.encrypt == "1"; encrypted != (rec.Binding.Profile == store.OFTPReceiveEncryptedProfile) ||
				encrypted && (rec.Binding.Security != store.OFTPSecurityCMSEncrypted || rec.Binding.DecryptionPin != fx.eerp.pin ||
					(run.suite <= 4) != (rec.Binding.FileHash == rec.Binding.TransmittedSHA256) || rec.Binding.TransmittedSize <= int64(len(want)) || rec.Binding.PayloadSHA256 != secure.Digest(want)) {
				t.Fatalf("%s encryption binding %+v", run.name, rec.Binding)
			}
			if compressed := run.compress == "1"; compressed != (rec.Binding.Profile == store.OFTPReceiveCompressedProfile) ||
				compressed != (rec.Binding.TransmittedSize > 0 && run.encrypt == "0") || (compressed && (rec.Binding.TransmittedSize >= int64(len(want)) && len(want) > 4096 ||
				rec.Binding.FileHash != rec.Binding.TransmittedSHA256 || rec.Binding.PayloadSHA256 != secure.Digest(want))) {
				t.Fatalf("%s compression binding %+v", run.name, rec.Binding)
			}
			if stored := fx.stored(t, rec.Binding.Key()); !bytes.Equal(stored, want) {
				t.Fatalf("%s: %s stored %d octets, want %d", run.name, rec.Binding.Dataset, len(stored), len(want))
			}
		}
		if r := fx.count(t, "oftp_inbound_responses"); r != accepted {
			t.Fatalf("%s: %d EERPs acknowledged for %d files", run.name, r, accepted)
		}
		// mendelson's own verdicts: the EERP signature verified with
		// freightctl's certificate, and the hash in it is the hash of
		// what mendelson sent, once per file.
		for _, verdict := range []string{"Acknowledgement signature (EERP) verified successfully",
			"The computed hash value of the transmitted data matches the received hash value", "Outbound transfer file deleted"} {
			if n := strings.Count(r.transfers, verdict); n != len(run.files) {
				t.Fatalf("%s: mendelson logged %q %d times for %d files", run.name, verdict, n, len(run.files))
			}
		}
		if !strings.Contains(r.transfers, "(TLSv1.3)") || strings.Contains(strings.ToLower(r.transfers), "error") {
			t.Fatalf("%s: mendelson transfer log:\n%s", run.name, r.transfers)
		}
	}

	// Record files from stock mendelson: F with 40-octet records and V.
	fixedFile := bytes.Repeat([]byte("ORDER;4711;PART-0815;12;PCS;2026-12-04\r\n"), 2000) // 40-octet records
	variableFile := []byte("UNA:+.? '\nUNB+UNOC:3+PARTNER+FREIGHTCTL+261204:1530+1'\nUNH+1+DELFOR:D:96A:UN'\nBGM+241+4711+9'\nUNT+3+1'\nUNZ+1+1'\n")
	for _, rf := range []struct {
		format, length, name string
		data                 []byte
		compress             string
	}{{"F", "40", "FIXED.DAT", fixedFile, "0"}, {"V", "200", "VARIABLE.EDI", variableFile, "0"},
		{"F", "40", "PACKFIX.DAT", fixedFile, "1"}, {"V", "200", "PACKVAR.EDI", variableFile, "1"}} {
		if only := os.Getenv("FREIGHTCTL_OFTP2_RECORDS"); only != "" && only != rf.format {
			continue
		}
		before := len(records())
		r := runMendelson(t, ctx, network, addHost, port, map[string]string{"FREIGHTCTL_PASSWORD": password, "FREIGHTCTL_CIPHER": "aes256-cbc",
			"FREIGHTCTL_SIGNALG": "sha-256", "FREIGHTCTL_RECORD_FORMAT": rf.format, "FREIGHTCTL_RECORD_LENGTH": rf.length, "FREIGHTCTL_COMPRESS": rf.compress}, inputs, map[string][]byte{rf.name: rf.data})
		got := records()
		if rf.format == "V" && rf.compress == "0" {
			// Stock mendelson 1.1b53 frames a V file as one record and
			// announces 0 records in EFID; RFC 5024 §5.3.8 requires the
			// exact record count, so freightctl refuses it (EFNA 10).
			if len(got) != before || !strings.Contains(r.transfers, `[EFNA "Invalid record count"]`) {
				t.Fatalf("V run: %d files accepted\n%s", len(got)-before, tail(r.transfers, 30))
			}
			continue
		}
		if len(got)-before != 1 {
			t.Fatalf("%s run: %d files accepted\n%s", rf.format, len(got)-before, tail(r.transfers, 30))
		}
		for _, rec := range got {
			if rec.Binding.Dataset != rf.name {
				continue
			}
			stored := fx.stored(t, rec.Binding.Key())
			t.Logf("%s file (compressed %s) from mendelson: binding format %s record length %d; stored %d octets (sent %d); first octets %q", rf.format, rf.compress, rec.Binding.Format,
				rec.Binding.RecordLength, len(stored), len(rf.data), stored[:min(len(stored), 80)])
			// Mendelson announces a compressed record file as format U
			// (the transmitted file is treated as U, RFC 5024 §6.1).
			want := rf.format
			if rf.compress == "1" {
				want = "U"
			}
			if rec.Binding.Format != want {
				t.Fatalf("%s binding %+v", rf.format, rec.Binding)
			}
			if (rf.format == "F" || rf.compress == "1") && !bytes.Equal(stored, rf.data) {
				t.Fatalf("%s (compressed %s) stored octets differ", rf.format, rf.compress)
			}
		}
		for _, verdict := range []string{"Acknowledgement signature (EERP) verified successfully", "Outbound transfer file deleted"} {
			if !strings.Contains(r.transfers, verdict) {
				t.Fatalf("%s run: mendelson did not log %q\n%s", rf.format, verdict, tail(r.transfers, 30))
			}
		}
	}
	accepted = len(records())

	// Signed files (SFIDSEC 02): a second listener whose agreement pins the
	// station's new signing certificate. freightctl verifies the signature
	// after the last octet, before publishing, and keeps the signed content.
	signedListener := func() (int, func(cfg oftprecv.Config)) {
		tcp, err := net.Listen("tcp", host+":0")
		if err != nil {
			t.Fatal(err)
		}
		listener, err := secure.NewOFTPListener(tcp, filepath.Join(dir, "tls.pem"), filepath.Join(dir, "tls.key"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { listener.Close() })
		return tcp.Addr().(*net.TCPAddr).Port, func(cfg oftprecv.Config) {
			srv, err := oftprecv.New(ctx, fx.service, fx.writerScope, cfg)
			if err != nil {
				t.Fatal(err)
			}
			go srv.Serve(serving, listener)
		}
	}
	pinned := func(certificate []byte) oftprecv.Config {
		path := filepath.Join(dir, "partner-sign-"+secure.NewID()[:8]+".der")
		if err := os.WriteFile(path, certificate, 0o600); err != nil {
			t.Fatal(err)
		}
		cfg := fx.cfg
		cfg.PartnerSigningCert, cfg.PartnerSigningPin = path, secure.Digest(certificate)
		return cfg
	}
	signedPort, serveSigned := signedListener()
	signedFiles := map[string][]byte{"SIGNED.CSV": csv, "SIGNED.EDI": edi}
	before := accepted
	r := runMendelsonSigned(t, ctx, network, addHost, signedPort, map[string]string{"FREIGHTCTL_PASSWORD": password, "FREIGHTCTL_CIPHER": "aes256-cbc",
		"FREIGHTCTL_SIGNALG": "sha-256"}, inputs, signedFiles, func(certificate []byte) { serveSigned(pinned(certificate)) })
	t.Logf("signed run: exit %s\nmendelson transfer log:\n%s", r.exit, tail(r.transfers, 40))
	got := records()
	accepted = len(got)
	if accepted-before != len(signedFiles) {
		t.Fatalf("signed run: freightctl accepted %d files, want %d\n%s", accepted-before, len(signedFiles), tail(r.console, 60))
	}
	for _, rec := range got {
		want, ok := signedFiles[rec.Binding.Dataset]
		if !ok {
			continue
		}
		if rec.Binding.Profile != store.OFTPReceiveSignedProfile || rec.Binding.Security != store.OFTPSecurityCMSSigned || rec.Binding.SignerPin == "" ||
			rec.Binding.FileHash != rec.Binding.TransmittedSHA256 || rec.Binding.PayloadSHA256 != secure.Digest(want) || rec.Binding.TransmittedSize <= int64(len(want)) {
			t.Fatalf("signed binding %+v", rec.Binding)
		}
		if stored := fx.stored(t, rec.Binding.Key()); !bytes.Equal(stored, want) {
			t.Fatalf("signed: %s stored %d octets, want %d", rec.Binding.Dataset, len(stored), len(want))
		}
	}
	for _, verdict := range []string{"Acknowledgement signature (EERP) verified successfully",
		"The computed hash value of the transmitted data matches the received hash value", "Outbound transfer file deleted"} {
		if n := strings.Count(r.transfers, verdict); n != len(signedFiles) {
			t.Fatalf("signed run: mendelson logged %q %d times for %d files\n%s", verdict, n, len(signedFiles), r.transfers)
		}
	}
	// The same station signing with a key the agreement does not pin gets
	// nothing in: the signature is checked against the pinned certificate,
	// never one the envelope brings along.
	wrongPort, serveWrong := signedListener()
	eerpCertificate, _ := os.ReadFile(fx.eerp.certPath)
	r = runMendelsonSigned(t, ctx, network, addHost, wrongPort, map[string]string{"FREIGHTCTL_PASSWORD": password, "FREIGHTCTL_CIPHER": "aes256-cbc",
		"FREIGHTCTL_SIGNALG": "sha-256", "FREIGHTCTL_WAIT": "60"}, inputs, map[string][]byte{"FORGED.CSV": edi}, func([]byte) { serveWrong(pinned(eerpCertificate)) })
	if len(records()) != accepted || strings.Contains(r.transfers, "Outbound transfer file deleted") {
		t.Fatalf("a file signed by an unpinned key got in:\n%s", r.transfers)
	}
	t.Logf("unpinned signer run, mendelson transfer log:\n%s", tail(r.transfers, 30))

	// Layered file services (RFC 5024 §6.1: sign, compress, encrypt):
	// mendelson nests the CMS envelopes; freightctl opens them outermost
	// first and keeps the original octets.
	layeredFiles := map[string][]byte{"LAYERED.CSV": csv}
	for _, layered := range []struct {
		name, compress, encrypt string
		sign                    bool
		security                string
	}{{"signed+compressed", "1", "0", true, store.OFTPSecurityCMSSigned},
		{"signed+encrypted", "0", "1", true, store.OFTPSecurityCMSSignedEncrypted},
		{"signed+compressed+encrypted", "1", "1", true, store.OFTPSecurityCMSSignedEncrypted},
		{"compressed+encrypted", "1", "1", false, store.OFTPSecurityCMSEncrypted}} {
		if only := os.Getenv("FREIGHTCTL_OFTP2_LAYERS"); only != "" && only != layered.name {
			continue
		}
		seen := map[string]bool{}
		for _, rec := range records() {
			seen[rec.Binding.Key()] = true
		}
		env := map[string]string{"FREIGHTCTL_PASSWORD": password, "FREIGHTCTL_CIPHER": "aes256-cbc", "FREIGHTCTL_SIGNALG": "sha-256",
			"FREIGHTCTL_COMPRESS": layered.compress, "FREIGHTCTL_ENCRYPT": layered.encrypt}
		if layered.sign {
			layeredPort, serveLayered := signedListener()
			r = runMendelsonSigned(t, ctx, network, addHost, layeredPort, env, inputs, layeredFiles, func(certificate []byte) {
				cfg := pinned(certificate)
				cfg.AcceptEncrypted = true
				serveLayered(cfg)
			})
		} else {
			r = runMendelson(t, ctx, network, addHost, port, env, inputs, layeredFiles)
		}
		var fresh []store.OFTPInbound
		for _, rec := range records() {
			if !seen[rec.Binding.Key()] {
				fresh = append(fresh, rec)
			}
		}
		if len(fresh) != 1 {
			t.Fatalf("%s run: freightctl accepted %d files\n%s\n%s", layered.name, len(fresh), tail(r.transfers, 30), tail(r.console, 40))
		}
		for _, rec := range fresh {
			b := rec.Binding
			if b.Dataset != "LAYERED.CSV" || b.Security != layered.security || (b.Compression != "") != (layered.compress == "1") ||
				b.Profile != store.OFTPReceiveLayeredProfile || (b.SignerPin != "") != layered.sign || (b.DecryptionPin != "") != (layered.encrypt == "1") ||
				b.FileHash != b.TransmittedSHA256 || b.PayloadSHA256 != secure.Digest(csv) {
				t.Fatalf("%s binding %+v", layered.name, b)
			}
			if stored := fx.stored(t, b.Key()); !bytes.Equal(stored, csv) {
				t.Fatalf("%s: stored %d octets, want %d", layered.name, len(stored), len(csv))
			}
			t.Logf("%s file from mendelson: profile %s security %q compression %q; %d octets transmitted, %d kept", layered.name, b.Profile, b.Security,
				b.Compression, b.TransmittedSize, len(csv))
		}
		for _, verdict := range []string{"Acknowledgement signature (EERP) verified successfully", "Outbound transfer file deleted"} {
			if !strings.Contains(r.transfers, verdict) {
				t.Fatalf("%s run: mendelson did not log %q\n%s", layered.name, verdict, tail(r.transfers, 30))
			}
		}
	}
	accepted = len(records())

	// Routed through a clearing centre: mendelson sends a file under a
	// local identity (SFIDORIG O0013ORIGIN) over its own session; the
	// listener lists that originator for the partner, records the file as
	// routed and addresses the EERP to the originator through the partner.
	if os.Getenv("FREIGHTCTL_OFTP2_ROUTED") != "skip" {
		const origin = "O0013ORIGIN"
		routedCfg := fx.cfg
		routedCfg.RoutedOriginators = []string{origin}
		routedPort, serveRouted := signedListener()
		serveRouted(routedCfg)
		seen := map[string]bool{}
		for _, rec := range records() {
			seen[rec.Binding.Key()] = true
		}
		r = runMendelson(t, ctx, network, addHost, routedPort, map[string]string{"FREIGHTCTL_PASSWORD": password, "FREIGHTCTL_CIPHER": "aes256-cbc",
			"FREIGHTCTL_SIGNALG": "sha-256", "FREIGHTCTL_SENDER_IDENTITY": origin}, inputs, map[string][]byte{"ROUTED.CSV": edi})
		var routed *store.OFTPInboundBinding
		for _, rec := range records() {
			if !seen[rec.Binding.Key()] {
				b := rec.Binding
				routed = &b
			}
		}
		if routed == nil || !routed.Routed || routed.Originator != origin || routed.PartnerCode != partner || routed.Dataset != "ROUTED.CSV" {
			t.Fatalf("routed record %+v\n%s\n%s", routed, tail(r.transfers, 30), tail(r.console, 30))
		}
		if !strings.Contains(r.transfers, "Acknowledgement signature (EERP) verified successfully") || !strings.Contains(r.transfers, "Outbound transfer file deleted") {
			t.Fatalf("routed run: mendelson did not complete:\n%s", tail(r.transfers, 30))
		}
		t.Logf("routed file from %s through %s: kept as routed; mendelson log:\n%s", routed.Originator, routed.PartnerCode, tail(r.transfers, 12))
	}
	accepted = len(records())

	// Two partner stations on one listener: two stock mendelson stations,
	// each with its own code and password, call the same port; each file
	// lands in its own partner's folder under its own code, and each
	// station gets its own signed EERP.
	if os.Getenv("FREIGHTCTL_OFTP2_PARTNERS") != "skip" {
		if _, err := fx.service.PathCommand(ctx, fx.writerScope, "mkdir-second-partner", store.PathCommand{Operation: "mkdir", Path: "/second-partner"}); err != nil {
			t.Fatal(err)
		}
		const second, secondPW = "O0013SECOND", "SECOND1"
		shared := fx.cfg
		shared.PartnerCode, shared.PartnerPassword, shared.Directory = "", "", ""
		shared.Partners = []oftprecv.Partner{
			{Code: partner, Password: secure.Digest([]byte(password)), Directory: fx.cfg.Directory},
			{Code: second, Password: secure.Digest([]byte(secondPW)), Directory: "/second-partner"},
		}
		sharedPort, serveShared := signedListener()
		serveShared(shared)
		seen := map[string]bool{}
		for _, rec := range records() {
			seen[rec.Binding.Key()] = true
		}
		for _, station := range []struct{ code, pw, file string }{{partner, password, "FIRSTPARTNER.CSV"}, {second, secondPW, "SECONDPARTNER.CSV"}} {
			r = runMendelson(t, ctx, network, addHost, sharedPort, map[string]string{"FREIGHTCTL_PARTNER": station.code, "FREIGHTCTL_PASSWORD": station.pw,
				"FREIGHTCTL_CIPHER": "aes256-cbc", "FREIGHTCTL_SIGNALG": "sha-256"}, inputs, map[string][]byte{station.file: edi})
			if !strings.Contains(r.transfers, "Acknowledgement signature (EERP) verified successfully") || !strings.Contains(r.transfers, "Outbound transfer file deleted") {
				t.Fatalf("%s through the shared listener:\n%s", station.code, tail(r.transfers, 30))
			}
		}
		fresh := map[string]store.OFTPInboundBinding{}
		for _, rec := range records() {
			if !seen[rec.Binding.Key()] {
				fresh[rec.Binding.PartnerCode] = rec.Binding
			}
		}
		a, b := fresh[partner], fresh[second]
		if len(fresh) != 2 || a.Dataset != "FIRSTPARTNER.CSV" || !strings.HasPrefix(a.Target, fx.cfg.Directory+"/") ||
			b.Dataset != "SECONDPARTNER.CSV" || b.Originator != second || !strings.HasPrefix(b.Target, "/second-partner/") {
			t.Fatalf("shared listener records: %+v", fresh)
		}
		t.Logf("shared listener: %s -> %s, %s -> %s", a.PartnerCode, a.Target, b.PartnerCode, b.Target)
	}
	accepted = len(records())

	// Secure authentication (SSIDAUTH Y, RFC 5024 §4.2.4): mendelson and
	// freightctl each open a random challenge sealed to their own
	// certificate. Then a mendelson that does not require it is turned
	// away (ESID 12) before any file.
	if os.Getenv("FREIGHTCTL_OFTP2_AUTH") != "skip" {
		before := len(records())
		authPort, serveAuth := signedListener()
		var authCfg oftprecv.Config
		r = runMendelsonSigned(t, ctx, network, addHost, authPort, map[string]string{"FREIGHTCTL_PASSWORD": password, "FREIGHTCTL_CIPHER": "aes256-cbc",
			"FREIGHTCTL_SIGNALG": "sha-256", "FREIGHTCTL_SESSION_AUTH": "1"}, inputs, map[string][]byte{"AUTHENTICATED.CSV": edi}, func(certificate []byte) {
			authCfg = pinned(certificate)
			authCfg.SecureAuthentication = true
			serveAuth(authCfg)
		})
		t.Logf("secure authentication run, mendelson transfer log:\n%s", tail(r.transfers, 30))
		if len(records())-before != 1 || !strings.Contains(r.transfers, "Outbound transfer file deleted") {
			t.Fatalf("secure authentication run: %d files accepted\n%s\n%s", len(records())-before, tail(r.transfers, 40), tail(r.console, 40))
		}
		plainPort, servePlain := signedListener()
		r = runMendelsonSigned(t, ctx, network, addHost, plainPort, map[string]string{"FREIGHTCTL_PASSWORD": password, "FREIGHTCTL_CIPHER": "aes256-cbc",
			"FREIGHTCTL_SIGNALG": "sha-256", "FREIGHTCTL_WAIT": "60"}, inputs, map[string][]byte{"UNAUTHENTICATED.CSV": edi}, func(certificate []byte) {
			cfg := pinned(certificate)
			cfg.SecureAuthentication = true
			servePlain(cfg)
		})
		t.Logf("without secure authentication, mendelson transfer log:\n%s", tail(r.transfers, 20))
		if len(records())-before != 1 || strings.Contains(r.transfers, "Outbound transfer file deleted") {
			t.Fatalf("a session without secure authentication got a file in:\n%s", r.transfers)
		}
	}
	accepted = len(records())

	// A file encrypted to another certificate cannot be decrypted: refused
	// after full receipt, nothing published.
	stranger := newIdentity(t, dir, "stranger-station")
	strangerDER, _ := os.ReadFile(stranger.certPath)
	r = runMendelson(t, ctx, network, addHost, port, map[string]string{"FREIGHTCTL_PASSWORD": password, "FREIGHTCTL_CIPHER": "aes256-cbc",
		"FREIGHTCTL_SIGNALG": "sha-256", "FREIGHTCTL_ENCRYPT": "1", "FREIGHTCTL_WAIT": "60"},
		map[string][]byte{"tls.der": inputs["tls.der"], "eerp.der": strangerDER}, map[string][]byte{"MISADDRESSED.CSV": edi})
	if len(records()) != accepted || strings.Contains(r.transfers, "Outbound transfer file deleted") || !strings.Contains(r.transfers, "rejected after full receipt") {
		t.Fatalf("a file encrypted to another certificate got in:\n%s", r.transfers)
	}
	t.Logf("encrypted to another certificate, mendelson transfer log:\n%s", tail(r.transfers, 20))

	// A station that sends the wrong password gets nothing in.
	r = runMendelson(t, ctx, network, addHost, port, map[string]string{"FREIGHTCTL_PASSWORD": "WRONGPW", "FREIGHTCTL_WAIT": "60"},
		inputs, map[string][]byte{"REFUSED.CSV": edi})
	if len(records()) != accepted {
		t.Fatalf("a wrong password got a file in:\n%s", r.transfers)
	}
	// freightctl answers ESID 04 before any file; mendelson records the
	// reason and keeps the file to retry.
	if strings.Contains(r.transfers, "Outbound transfer file deleted") || !strings.Contains(r.transfers, `("Invalid password", internal code 4)`) {
		t.Fatalf("wrong password run:\n%s", r.transfers)
	}
	t.Logf("wrong password run, mendelson transfer log:\n%s", tail(r.transfers, 30))
}

func tail(s string, n int) string {
	lines := strings.Split(s, "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}
