//go:build integration && icappeer && (linux || darwin)

package checks

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/egress/egresstest"
	"github.com/ctlplne/freightctl/internal/scanner"
	"github.com/ctlplne/freightctl/internal/store"
)

// S-ICAP against independent software: stock c-icap 0.6.5 with the
// c-icap-modules virus_scan service, which hands each body to a stock ClamAV
// clamd. freightctl reaches c-icap only over ICAP inside TLS 1.3, trusting
// one pinned CA. The signature database is one harmless test signature for
// the industry-standard EICAR file, so this proves the protocol path and
// verdict handling, not general malware coverage.

// eicar is built at runtime so the test binary never holds the contiguous
// string that endpoint antivirus would quarantine.
func eicar() string {
	r := []rune(`*H+H$!ELIF-TSET-SURIVITNA-DRADNATS-RACIE$}7)CC7)^P(45XZP\4[PA@%P!O5X`)
	for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
		r[i], r[j] = r[j], r[i]
	}
	return string(r)
}

type icapPeer struct {
	dir, ca, stranger, address, tag string
	clamd                           *exec.Cmd
	cicap                           *exec.Cmd
}

func icapTool(t *testing.T, name string) string {
	t.Helper()
	if name == "c-icap" {
		prefix := os.Getenv("FREIGHTCTL_TEST_CICAP_PREFIX")
		if prefix == "" {
			t.Fatal("FREIGHTCTL_TEST_CICAP_PREFIX must name the stock c-icap build (scripts/install-cicap-nonroot.sh)")
		}
		return filepath.Join(prefix, "bin", "c-icap")
	}
	path, err := exec.LookPath(name)
	if err != nil {
		t.Fatalf("stock %s is required: %v", name, err)
	}
	return path
}

func icapRun(t *testing.T, dir string, name string, args ...string) {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s %v: %v\n%s", name, args, err, out)
	}
}

// icapCA makes a CA and, when server is set, a certificate for it, with
// stock OpenSSL.
func icapCA(t *testing.T, dir, name, server string) {
	t.Helper()
	openssl := icapTool(t, "openssl")
	icapRun(t, dir, openssl, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", name+"-ca.key", "-out", name+"-ca.pem", "-days", "2", "-subj", "/CN=freightctl "+name+" ICAP CA",
		"-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign", "-addext", "subjectKeyIdentifier=hash")
	if server == "" {
		return
	}
	icapRun(t, dir, openssl, "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", "server.key", "-out", "server.csr", "-subj", "/CN="+server)
	if err := os.WriteFile(filepath.Join(dir, "server.ext"), []byte("subjectAltName=DNS:"+server+"\nauthorityKeyIdentifier=keyid\nextendedKeyUsage=serverAuth\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	icapRun(t, dir, openssl, "x509", "-req", "-in", "server.csr", "-CA", name+"-ca.pem", "-CAkey", name+"-ca.key", "-CAcreateserial", "-out", "server.pem", "-days", "2", "-extfile", "server.ext")
}

func icapFreePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func (p *icapPeer) startClamd(t *testing.T) {
	t.Helper()
	socket := filepath.Join(p.dir, "run", "clamd.sock")
	_ = os.Remove(socket)
	p.clamd = exec.Command(icapTool(t, "clamd"), "-c", filepath.Join(p.dir, "clamd.conf"))
	log, err := os.Create(filepath.Join(p.dir, "log", "clamd.out"))
	if err != nil {
		t.Fatal(err)
	}
	p.clamd.Stdout, p.clamd.Stderr = log, log
	p.clamd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err = p.clamd.Start(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 600; i++ {
		if c, err := net.Dial("unix", socket); err == nil {
			c.Close()
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	out, _ := os.ReadFile(filepath.Join(p.dir, "log", "clamd.out"))
	t.Fatalf("clamd did not start:\n%s", out)
}

func (p *icapPeer) stopClamd(t *testing.T) {
	t.Helper()
	if p.clamd == nil {
		return
	}
	_ = syscall.Kill(-p.clamd.Process.Pid, syscall.SIGKILL)
	_ = p.clamd.Wait()
	p.clamd = nil
}

// options asks the service for its ISTag the way an operator would before
// enrollment, over the same pinned TLS.
func (p *icapPeer) options(t *testing.T) (string, error) {
	t.Helper()
	pem, err := os.ReadFile(p.ca)
	if err != nil {
		t.Fatal(err)
	}
	// The same TLS 1.3-only, pinned-CA dial the adapter uses.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	c, err := secure.DialICAPS(egresstest.Here(ctx), p.address, "icap.freightctl.test", pem)
	if err != nil {
		return "", err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(c, "OPTIONS icap://icap.freightctl.test/virus_scan ICAP/1.0\r\nHost: icap.freightctl.test\r\nEncapsulated: null-body=0\r\n\r\n")
	r := bufio.NewReader(c)
	status, err := r.ReadString('\n')
	if err != nil || !strings.HasPrefix(status, "ICAP/1.0 200") {
		return "", fmt.Errorf("OPTIONS: %q %v", status, err)
	}
	for {
		line, err := r.ReadString('\n')
		if err != nil || line == "\r\n" {
			return "", errors.New("no ISTag")
		}
		if v, ok := strings.CutPrefix(line, "ISTag: "); ok {
			return strings.Trim(strings.TrimSpace(v), `"`), nil
		}
	}
}

func (p *icapPeer) accessLines(t *testing.T) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(p.dir, "log", "access.log"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return strings.FieldsFunc(string(data), func(r rune) bool { return r == '\n' })
}

// diagnose reports what the independent peers said, for a failed case.
func (p *icapPeer) diagnose() string {
	var out []string
	for _, name := range []string{"access.log", "server.log", "clamd.out"} {
		data, _ := os.ReadFile(filepath.Join(p.dir, "log", name))
		lines := strings.Split(strings.TrimSpace(string(data)), "\n")
		out = append(out, name+":\n  "+strings.Join(lines[max(0, len(lines)-4):], "\n  "))
	}
	return strings.Join(out, "\n")
}

func startICAPPeer(t *testing.T) *icapPeer {
	t.Helper()
	dir, err := os.MkdirTemp("", "fc-icap-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	for _, sub := range []string{"db", "tmp", "run", "ctmp", "log", "tls"} {
		if err = os.MkdirAll(filepath.Join(dir, sub), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err = os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	p := &icapPeer{dir: dir}
	signature := "Freightctl.Test.EICAR:0:*:" + hex.EncodeToString([]byte(eicar())) + "\n"
	if err = os.WriteFile(filepath.Join(dir, "db", "freightctl-test.ndb"), []byte(signature), 0o600); err != nil {
		t.Fatal(err)
	}
	clamd := fmt.Sprintf("Foreground yes\nLocalSocket %s\nLocalSocketMode 600\nDatabaseDirectory %s\nTemporaryDirectory %s\nMaxThreads 2\nMaxQueue 4\nStreamMaxLength 64M\nMaxFileSize 64M\nMaxScanSize 128M\nSelfCheck 0\n",
		filepath.Join(dir, "run", "clamd.sock"), filepath.Join(dir, "db"), filepath.Join(dir, "tmp"))
	if err = os.WriteFile(filepath.Join(dir, "clamd.conf"), []byte(clamd), 0o600); err != nil {
		t.Fatal(err)
	}
	tlsDir := filepath.Join(dir, "tls")
	icapCA(t, tlsDir, "service", "icap.freightctl.test")
	icapCA(t, tlsDir, "stranger", "")
	p.ca, p.stranger = filepath.Join(tlsDir, "service-ca.pem"), filepath.Join(tlsDir, "stranger-ca.pem")
	for _, name := range []string{p.ca, p.stranger, filepath.Join(tlsDir, "server.key")} {
		if err = os.Chmod(name, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	p.startClamd(t)
	t.Cleanup(func() { p.stopClamd(t) })
	prefix := filepath.Dir(filepath.Dir(icapTool(t, "c-icap")))
	p.address = fmt.Sprintf("127.0.0.1:%d", icapFreePort(t))
	conf := strings.Join([]string{
		"PidFile " + filepath.Join(dir, "run", "c-icap.pid"),
		"CommandsSocket " + filepath.Join(dir, "run", "c-icap.ctl"),
		"Timeout 30", "StartServers 1", "MaxServers 1", "MinSpareThreads 2", "MaxSpareThreads 4", "ThreadsPerChild 4",
		// Only the TLS listener; TLS 1.0-1.2 are switched off.
		"TlsPort " + p.address + " cert=" + filepath.Join(tlsDir, "server.pem") + " key=" + filepath.Join(tlsDir, "server.key") + " tls-options=SSL_OP_NO_TLSv1|SSL_OP_NO_TLSv1_1|SSL_OP_NO_TLSv1_2",
		"ServerName freightctl-icap", "TmpDir " + filepath.Join(dir, "ctmp"), "MaxMemObject 131072", "DebugLevel 1",
		"ModulesDir " + filepath.Join(prefix, "lib", "c_icap"), "ServicesDir " + filepath.Join(prefix, "lib", "c_icap"),
		"TemplateDir " + filepath.Join(prefix, "share", "c_icap", "templates") + "/", "LoadMagicFile " + filepath.Join(prefix, "etc", "c-icap.magic"),
		"ServerLog " + filepath.Join(dir, "log", "server.log"), "AccessLog " + filepath.Join(dir, "log", "access.log"),
		"Module common clamd_mod.so", "clamd_mod.ClamdSocket " + filepath.Join(dir, "run", "clamd.sock"),
		"Service antivirus_module virus_scan.so",
		"virus_scan.ScanFileTypes TEXT DATA EXECUTABLE ARCHIVE GIF JPEG JPEG2000 BMP PNG TIFF SWF MSOFFICE PDF BINARY",
		"virus_scan.MaxObjectSize 64M", "",
	}, "\n")
	if err = os.WriteFile(filepath.Join(dir, "c-icap.conf"), []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	p.cicap = exec.Command(icapTool(t, "c-icap"), "-N", "-f", filepath.Join(dir, "c-icap.conf"))
	out, err := os.Create(filepath.Join(dir, "log", "c-icap.out"))
	if err != nil {
		t.Fatal(err)
	}
	p.cicap.Stdout, p.cicap.Stderr = out, out
	p.cicap.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err = p.cicap.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Kill(-p.cicap.Process.Pid, syscall.SIGKILL); _ = p.cicap.Wait() })
	for i := 0; i < 100; i++ {
		if p.tag, err = p.options(t); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if p.tag == "" {
		log, _ := os.ReadFile(filepath.Join(dir, "log", "c-icap.out"))
		t.Fatalf("c-icap did not answer OPTIONS: %v\n%s", err, log)
	}
	t.Log("c-icap ISTag:", p.tag)
	return p
}

// The service arguments make c-icap scan every file type (force), at any
// size (sizelimit=off), and only answer after the whole file was scanned
// (mode=simple). Without mode=simple, c-icap streams a reply for bodies over
// 2 MiB before the engine finishes; freightctl refuses that (see below).
const icapService = "/virus_scan?allow204=on&force=on&sizelimit=off&mode=simple"

func (p *icapPeer) definition(ca string) scanner.Definition {
	now := time.Now().UTC()
	pem, _ := os.ReadFile(ca)
	return scanner.Definition{Schema: 1, Kind: scanner.ICAPBackend,
		ICAP:          &scanner.ICAPService{Address: p.address, ServerName: "icap.freightctl.test", Service: icapService},
		Configuration: ca, ConfigurationSHA256: secure.Digest(pem), ExpectedVersion: p.tag,
		ValidUntil: now.Add(time.Hour), MaxBytes: 16 << 20, TimeoutSeconds: 60, MaxResultAgeSeconds: 600}
}

// icapIntake enrolls the profile, selects it in a CSV intake policy and
// accepts body into held custody, as an operator and a sender would.
func icapIntake(t *testing.T, definition scanner.Definition, body string) (*fixture, *Service, *ScannerView, *store.File) {
	t.Helper()
	f := setup(t)
	s := &Service{Custody: f.wf.Custody}
	registered, err := s.RegisterScanner(f.ctx, f.scope, "icap-scanner", ScannerRequest{Definition: definition})
	if err != nil {
		t.Fatal(err)
	}
	var view ScannerView
	if json.Unmarshal(registered.Resource, &view) != nil || view.Kind != scanner.ICAPBackend || view.Engine.ServiceTag != definition.ExpectedVersion {
		t.Fatal("ICAP scanner view", string(registered.Resource))
	}
	policy := testPolicy(t)
	// The check deadline covers the scan and the parse. The scan rechecks
	// authority in PostgreSQL between 32 KiB chunks; on a heavily shared
	// host under -race, 5.4 MB took longer than the 30-second default, and the
	// cancelled scan correctly failed as unavailable. 60 is the policy maximum.
	policy.TimeoutSeconds = 60
	policy.Scanner = &store.ScannerReference{ID: view.ID, Version: view.Version, Hash: view.Hash}
	if _, err = s.Register(f.ctx, f.scope, "icap-policy", PolicyRequest{Definition: policy}); err != nil {
		t.Fatal(err)
	}
	file, _, err := f.wf.Custody.AcceptAt(f.ctx, f.scope, "held", int64(len(body)), secure.Digest([]byte(body)), strings.NewReader(body), custody.UploadTarget{Path: "/scanned.csv"})
	if err != nil {
		t.Fatal(err)
	}
	return f, s, &view, file
}

func icapCheck(t *testing.T, s *Service, f *fixture, file *store.File) (*store.FileCheck, Report) {
	t.Helper()
	if _, err := s.Run(f.ctx, f.scope, file.ID, "icap-scan"); err != nil {
		t.Fatal(err)
	}
	c := getCheck(t, s, f, file.ID)
	var report Report
	if len(c.Report) > 0 && json.Unmarshal(c.Report, &report) != nil {
		t.Fatal("report")
	}
	return c, report
}

func requireHeld(t *testing.T, s *Service, f *fixture, file *store.File) {
	t.Helper()
	if _, _, err := s.Custody.Download(f.ctx, f.scope, file.ID); !errors.Is(err, store.ErrState) {
		t.Fatal("bytes left held custody without a clean scan and release", err)
	}
}

func largeCSV(rows int, tail string) string {
	var b strings.Builder
	b.WriteString("account,amount,day\n")
	for i := 0; i < rows; i++ {
		// Wide rows keep the file large while the CSV parse stays small.
		fmt.Fprintf(&b, "%08d%s,100.01,2026-10-28\n", i, strings.Repeat("a", 2000))
	}
	b.WriteString(tail)
	return b.String()
}

func TestICAPScannerStockCICAPClamdVerdictsIdentityAndOutage(t *testing.T) {
	p := startICAPPeer(t)

	// Clean bytes: two RESPMODs reach c-icap (the EICAR canary, then the
	// file); the check passes with the exact proof, and the bytes still wait
	// for a separate release.
	t.Run("clean", func(t *testing.T) {
		f, s, _, file := icapIntake(t, p.definition(p.ca), goodCSV)
		before := len(p.accessLines(t))
		c, report := icapCheck(t, s, f, file)
		if c.State != "passed" || report.Scanner == nil || report.Scanner.Result.Verdict != "clean" {
			t.Fatal("clean ICAP scan", c.State, c.Code)
		}
		r := report.Scanner.Result
		if r.Backend != scanner.ICAPBackend || r.Version != (scanner.Version{ServiceTag: p.tag}) || r.SHA256 != file.SHA256 || r.Bytes != file.Size || r.DetectionSHA256 != "" {
			t.Fatal("proof does not bind the exact bytes and service", r)
		}
		lines := p.accessLines(t)[before:]
		if len(lines) != 2 || !strings.HasSuffix(lines[0], " 200") || !strings.HasSuffix(lines[1], " 204") || !strings.Contains(lines[1], "RESPMOD "+icapService[1:]+" ") {
			t.Fatal("c-icap did not see canary then file", lines)
		}
		requireHeld(t, s, f, file)
		if _, err := s.Release(f.ctx, f.scope, file.ID, "icap-release", releaseDecision(c)); err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.Custody.Download(f.ctx, f.scope, file.ID); err != nil {
			t.Fatal("released clean file", err)
		}
	})

	t.Run("detected", func(t *testing.T) {
		f, s, _, file := icapIntake(t, p.definition(p.ca), eicar())
		c, _ := icapCheck(t, s, f, file)
		if c.State != "rejected" || c.Code != "scanner_detected" {
			t.Fatal("EICAR", c.State, c.Code)
		}
		requireHeld(t, s, f, file)
	})

	// The whole body is sent (no preview), so a finding in the last bytes
	// of a multi-megabyte file is still seen; the same size clean passes.
	t.Run("large", func(t *testing.T) {
		f, s, _, file := icapIntake(t, p.definition(p.ca), largeCSV(2700, eicar()))
		if file.Size <= 5<<20 {
			t.Fatal("fixture too small", file.Size)
		}
		c, _ := icapCheck(t, s, f, file)
		if c.State != "rejected" || c.Code != "scanner_detected" {
			t.Fatal("EICAR at the end", c.State, c.Code, "\n"+p.diagnose())
		}
		requireHeld(t, s, f, file)
		f, s, _, file = icapIntake(t, p.definition(p.ca), largeCSV(2700, ""))
		c, report := icapCheck(t, s, f, file)
		if c.State != "passed" || report.Scanner.Result.Bytes != file.Size {
			t.Fatal("large clean", c.State, c.Code, "\n"+p.diagnose())
		}
	})

	// Without mode=simple c-icap answers large bodies before the scan ends
	// (a 200 with no finding header, even for EICAR). freightctl accepts no
	// reply that arrives before its last chunk, so neither file is clean.
	t.Run("streaming-reply-refused", func(t *testing.T) {
		for _, body := range []string{largeCSV(2700, ""), largeCSV(2700, eicar())} {
			d := p.definition(p.ca)
			d.ICAP.Service = "/virus_scan?allow204=on&force=on&sizelimit=off"
			f, s, _, file := icapIntake(t, d, body)
			c, _ := icapCheck(t, s, f, file)
			if c.State != "failed" || c.Code != "scanner_unavailable" || c.ReportHash != "" {
				t.Fatal("early streamed reply", c.State, c.Code)
			}
			requireHeld(t, s, f, file)
		}
	})

	// A CA the service's certificate does not chain to: the TLS handshake
	// fails before any ICAP request, so c-icap logs nothing.
	t.Run("unpinned-service", func(t *testing.T) {
		f, s, _, file := icapIntake(t, p.definition(p.stranger), goodCSV)
		before := len(p.accessLines(t))
		c, _ := icapCheck(t, s, f, file)
		if c.State != "failed" || c.Code != "scanner_unavailable" || c.ReportHash != "" {
			t.Fatal("stranger CA", c.State, c.Code)
		}
		if len(p.accessLines(t)) != before {
			t.Fatal("an unauthenticated service received bytes")
		}
		requireHeld(t, s, f, file)
	})

	// The service answers with another ISTag (other engine or signatures):
	// the canary already fails, so the file itself is never sent.
	t.Run("other-istag", func(t *testing.T) {
		d := p.definition(p.ca)
		d.ExpectedVersion = "CI0001-not-this-engine"
		f, s, _, file := icapIntake(t, d, goodCSV)
		before := len(p.accessLines(t))
		c, _ := icapCheck(t, s, f, file)
		if c.State != "failed" || c.Code != "scanner_unavailable" {
			t.Fatal("ISTag drift", c.State, c.Code)
		}
		if lines := p.accessLines(t)[before:]; len(lines) != 1 || !strings.HasSuffix(lines[0], " 200") {
			t.Fatal("more than the canary was sent", lines)
		}
		requireHeld(t, s, f, file)
	})

	// PostgreSQL ties a passing proof's backend and version to the enrolled
	// profile's kind: a clamd-shaped proof cannot pass an ICAP-selected file.
	t.Run("proof-kind-bound-in-sql", func(t *testing.T) {
		f, s, view, file := icapIntake(t, p.definition(p.ca), goodCSV)
		c, b, policy, _, _, err := s.start(f.ctx, f.scope, file.ID, "icap-start")
		if err != nil {
			t.Fatal(err)
		}
		report, err := Validate(f.ctx, policy, b.File, c.PolicyHash, strings.NewReader(goodCSV))
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC()
		pem, _ := os.ReadFile(p.ca)
		proof := func(backend string, version scanner.Version) *store.FileCheck {
			report.Scanner = &ScanProof{Profile: store.ScannerReference{ID: view.ID, Version: view.Version, Hash: view.Hash}, StartedAt: now, CompletedAt: now, ValidUntil: now.Add(5 * time.Minute),
				Result: &scanner.Result{Backend: backend, Version: version, VersionSHA256: secure.Digest([]byte(p.tag)), ConfigurationSHA256: secure.Digest(pem), Verdict: "clean", ResponseSHA256: strings.Repeat("a", 64), Bytes: file.Size, SHA256: file.SHA256}}
			next := *c
			next.Report, next.ReportHash, err = canonical(report)
			if err != nil {
				t.Fatal(err)
			}
			next.Revision, next.State, next.Code, next.WorkerID, next.LeaseUntil = c.Revision+1, "passed", "valid_csv", "", nil
			return &next
		}
		for _, forged := range []struct {
			name    string
			backend string
			version scanner.Version
			ok      bool
		}{
			{"clamd backend", scanner.Backend, scanner.Version{ServiceTag: p.tag}, false},
			{"other tag", scanner.ICAPBackend, scanner.Version{ServiceTag: "CI0001-other"}, false},
			{"clamd version", scanner.ICAPBackend, scanner.Version{Engine: "1.5.5", Database: 1, DatabaseDate: "Fri Dec  4 00:00:00 2026"}, false},
			{"exact ICAP proof", scanner.ICAPBackend, scanner.Version{ServiceTag: p.tag}, true},
		} {
			tx, err := s.Custody.DB.Begin(f.ctx, f.scope)
			if err != nil {
				t.Fatal(err)
			}
			err = tx.SaveFileCheck(f.ctx, proof(forged.backend, forged.version), c.Revision)
			_ = tx.Tx.Rollback(f.ctx)
			if forged.ok != (err == nil) || (!forged.ok && !strings.Contains(err.Error(), "passing scan verdict requires")) {
				t.Fatal(forged.name, err)
			}
		}
	})

	// The engine behind c-icap stops. c-icap reports a server error, which
	// is never clean; once the engine is back, a new check passes.
	t.Run("engine-outage", func(t *testing.T) {
		p.stopClamd(t)
		f, s, _, file := icapIntake(t, p.definition(p.ca), goodCSV)
		c, _ := icapCheck(t, s, f, file)
		if c.State != "failed" || c.Code != "scanner_unavailable" || c.ReportHash != "" {
			t.Fatal("engine outage", c.State, c.Code)
		}
		requireHeld(t, s, f, file)
		lines := p.accessLines(t)
		t.Log("outage reply:", lines[len(lines)-1])
		p.startClamd(t)
		f, s, _, file = icapIntake(t, p.definition(p.ca), goodCSV)
		if c, _ = icapCheck(t, s, f, file); c.State != "passed" {
			t.Fatal("after the engine returned", c.State, c.Code)
		}
	})
}
