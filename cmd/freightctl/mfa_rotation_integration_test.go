//go:build integration

package main

import (
	"context"
	"encoding/base32"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestMFAKeyRotationKeepsSignInWorkingAcrossServerRestarts is the operator's
// rotation, with the real binary, real PostgreSQL and stock curl: a person
// enrolls with the old key; the server restarts with the new key and the
// old one as its previous key and still signs them in with the same
// authenticator app; mfa-rekey moves the enrollment (a rerun replays); a
// server with only the new key signs them in with the app and a recovery
// code, while one with only the old key fails closed with mfa_unavailable.
func TestMFAKeyRotationKeepsSignInWorkingAcrossServerRestarts(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("real PostgreSQL references required")
	}
	if _, err := exec.LookPath("curl"); err != nil {
		t.Fatal("stock curl is required")
	}
	dir := privateCLIDirectory(t)
	path := func(name string) string { return filepath.Join(dir, name) }
	root, _ := filepath.Abs("../..")
	binary := path("freightctl")
	build := exec.CommandContext(ctx, "sh", "scripts/go.sh", "build", "-o", binary, "./cmd/freightctl")
	build.Dir = root
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v %s", err, out)
	}
	for _, name := range []string{"admin.token", "person.token", "old.key", "new.key"} {
		if err := secure.WriteToken(path(name)); err != nil {
			t.Fatal(err)
		}
	}
	scope := store.Scope{Tenant: secure.NewID(), Partner: secure.NewID()}
	if err := store.Provision(ctx, adminRef, scope.Tenant, scope.Partner, path("admin.token")); err != nil {
		t.Fatal(err)
	}
	read := func(name string) []byte {
		t.Helper()
		s, err := secure.ReadSecret(path(name), 64)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		return append([]byte(nil), s.Bytes...)
	}
	scope.TokenHash = secure.Digest(read("admin.token"))
	db, err := store.Open(ctx, runtimeRef)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Pool.Close)
	personID := secure.NewID()
	if _, err = db.ChangeAccount(ctx, scope, "rotation-person", store.AccountCommand{Operation: "create", ID: personID, CredentialHash: secure.Digest(read("person.token")),
		Policy: &store.AccountPolicy{Label: "rotation person", Root: "/", Permissions: []string{"read", "list"}}}); err != nil {
		t.Fatal(err)
	}
	keyID := func(name string) string {
		k, err := secure.LoadMFAKey(path(name))
		if err != nil {
			t.Fatal(err)
		}
		defer k.Close()
		return k.ID()
	}
	oldID, newID := keyID("old.key"), keyID("new.key")
	cli := func(token string, args ...string) ([]byte, error) {
		t.Helper()
		c := exec.CommandContext(ctx, binary, append([]string{args[0], "-dsn-file", runtimeRef, "-token-file", path(token), "-tenant", scope.Tenant, "-partner", scope.Partner}, args[1:]...)...)
		return c.Output()
	}
	codeFile := func(code string) string {
		p := filepath.Join(t.TempDir(), "code")
		if err := os.WriteFile(p, []byte(code+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	// Enrol with the old key.
	if out, err := cli("person.token", "mfa-enroll", "-mfa-key-file", path("old.key"), "-idempotency-key", "rotation-enroll", "-output", path("enrollment.json")); err != nil {
		t.Fatalf("enroll: %v %s", err, out)
	}
	raw, err := os.ReadFile(path("enrollment.json"))
	if err != nil {
		t.Fatal(err)
	}
	var enrollment store.MFAEnrollment
	if err = json.Unmarshal(raw, &enrollment); err != nil {
		t.Fatal(err)
	}
	seed, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(enrollment.Secret)
	if err != nil || len(seed) != 20 {
		t.Fatal("enrollment secret", err)
	}
	// Each code works once and only after every code already used, so the
	// next one is the earliest step after the last that the server accepts
	// now (one step either side of the current one).
	var last int64
	next := func() string {
		for {
			now := secure.TOTPStep(time.Now())
			s := max(last+1, now-1)
			if s <= now+1 {
				last = s
				return secure.TOTPCodeForTest(seed, s)
			}
			time.Sleep(500 * time.Millisecond)
		}
	}
	if out, err := cli("person.token", "mfa-confirm", "-mfa-key-file", path("old.key"), "-idempotency-key", "rotation-confirm", "-mfa-code-file", codeFile(next())); err != nil {
		t.Fatalf("confirm: %v %s", err, out)
	}

	cert, key := path("tls.crt"), path("tls.key")
	if err = secure.DevCertificate(cert, key); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	listener.Close()
	origin := "https://" + address
	if err = os.WriteFile(path("person.header"), []byte("Authorization: Bearer "+string(read("person.token"))+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var daemon *exec.Cmd
	stop := func() {
		if daemon != nil {
			daemon.Process.Signal(os.Interrupt)
			daemon.Wait()
			daemon = nil
		}
	}
	t.Cleanup(stop)
	serve := func(keys ...string) {
		t.Helper()
		stop()
		log, err := os.CreateTemp(dir, "serve-*.log")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { log.Close() })
		args := append([]string{"serve", "--dsn-file", runtimeRef, "--storage", path("custody"), "--listen", address, "--cert", cert, "--key", key}, keys...)
		daemon = exec.CommandContext(ctx, binary, args...)
		daemon.Stdout, daemon.Stderr = log, log
		if err = daemon.Start(); err != nil {
			t.Fatal(err)
		}
		for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(50 * time.Millisecond) {
			if c, err := net.Dial("tcp", address); err == nil {
				c.Close()
				return
			}
			if time.Now().After(deadline) {
				t.Fatal("serve did not listen")
			}
		}
	}
	// signIn opens a browser session with stock curl and returns the HTTP
	// status and body; the credential stays in a private header file.
	signIn := func(code string) (string, string) {
		t.Helper()
		out, err := exec.CommandContext(ctx, "curl", "--silent", "--show-error", "--max-time", "10", "--cacert", cert, "--noproxy", "*",
			"--header", "@"+path("person.header"), "--header", "Origin: "+origin, "--header", "Idempotency-Key: "+secure.NewID(),
			"--header", "X-Freightctl-MFA-Code: "+code, "--request", "POST", "--write-out", "\n%{http_code}",
			origin+"/v1/tenants/"+scope.Tenant+"/partners/"+scope.Partner+"/browser-session").Output()
		if err != nil {
			t.Fatal("curl", err)
		}
		i := strings.LastIndexByte(string(out), '\n')
		return string(out[i+1:]), string(out[:i])
	}
	status := func() store.MFAStatus {
		t.Helper()
		out, err := cli("admin.token", "mfa-status", "-account-id", personID)
		var s store.MFAStatus
		if err != nil || json.Unmarshal(out, &s) != nil {
			t.Fatalf("status: %v %s", err, out)
		}
		return s
	}
	if s := status(); s.State != "active" || s.KeyID != oldID {
		t.Fatal("enrolled under the old key", s)
	}

	// A previous key alone is not a configuration.
	if out, err := exec.CommandContext(ctx, binary, "serve", "--dsn-file", runtimeRef, "--storage", path("custody"), "--listen", address, "--cert", cert, "--key", key,
		"-mfa-previous-key-file", path("old.key")).CombinedOutput(); err == nil || !strings.Contains(string(out), "-mfa-key-file") {
		t.Fatalf("serve started with only a previous key: %v %s", err, out)
	}

	// Overlap: the new key is current and the old one still opens.
	serve("-mfa-key-file", path("new.key"), "-mfa-previous-key-file", path("old.key"))
	if code, body := signIn(next()); code != "200" {
		t.Fatalf("overlap sign-in before the move: %s %s", code, body)
	}
	if out, err := cli("admin.token", "mfa-rekey", "-mfa-key-file", path("new.key"), "-idempotency-key", "rotation-rekey"); err == nil {
		t.Fatalf("mfa-rekey ran without the previous key: %s", out)
	}
	if out, err := cli("person.token", "mfa-rekey", "-mfa-key-file", path("new.key"), "-mfa-previous-key-file", path("old.key"), "-idempotency-key", "rotation-rekey-person"); err == nil {
		t.Fatalf("an ordinary account ran mfa-rekey: %s", out)
	}
	var moved map[string]any
	out, err := cli("admin.token", "mfa-rekey", "-mfa-key-file", path("new.key"), "-mfa-previous-key-file", path("old.key"), "-idempotency-key", "rotation-rekey")
	if err != nil || json.Unmarshal(out, &moved) != nil || moved["rekeyed"] != 1.0 || moved["remaining"] != 0.0 || moved["replayed_passes"] != 0.0 || moved["to_key_id"] != newID {
		t.Fatalf("mfa-rekey: %v %s", err, out)
	}
	if out, err = cli("admin.token", "mfa-rekey", "-mfa-key-file", path("new.key"), "-mfa-previous-key-file", path("old.key"), "-idempotency-key", "rotation-rekey"); err != nil ||
		json.Unmarshal(out, &moved) != nil || moved["replayed_passes"] != 1.0 || moved["rekeyed"] != 1.0 || moved["remaining"] != 0.0 {
		t.Fatalf("mfa-rekey rerun: %v %s", err, out)
	}
	if s := status(); s.State != "active" || s.KeyID != newID || s.LastOperation != "rekey" || s.RecoveryCodesRemaining != 10 {
		t.Fatal("after the move", s)
	}
	if code, body := signIn(next()); code != "200" {
		t.Fatalf("overlap sign-in after the move: %s %s", code, body)
	}

	// The new key alone: the same app and a recovery code still work.
	serve("-mfa-key-file", path("new.key"))
	if code, body := signIn(next()); code != "200" {
		t.Fatalf("new-key sign-in: %s %s", code, body)
	}
	// The old key alone fails closed, without spending the recovery code.
	serve("-mfa-key-file", path("old.key"))
	if code, body := signIn(enrollment.RecoveryCodes[0]); code != "503" || !strings.Contains(body, "mfa_unavailable") {
		t.Fatalf("old-key sign-in after the move: %s %s", code, body)
	}
	serve("-mfa-key-file", path("new.key"))
	if code, body := signIn(enrollment.RecoveryCodes[0]); code != "200" {
		t.Fatalf("recovery-code sign-in with the new key: %s %s", code, body)
	}
	if s := status(); s.RecoveryCodesRemaining != 9 {
		t.Fatal("the recovery code", s)
	}
}
