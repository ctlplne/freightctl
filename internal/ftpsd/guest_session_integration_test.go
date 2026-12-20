//go:build integration

package ftpsd_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/ftpsd"
	"github.com/ctlplne/freightctl/internal/store"
)

// A guest's FTPS session that is already open stops when the guest stops
// being live, like a visitor badge that is switched off while its holder
// is still in the building: the next door they try stays shut. Stock curl
// downloads a large file slowly as the guest; the manager withdraws the
// inviter's delegation part way, which suspends the guest, and the
// download stops short of the end because every bounded read rechecks the
// guest in PostgreSQL. A new sign-in is refused while suspended and works
// again once the delegation is granted again. Then the guest is revoked in
// the middle of a slow upload: the upload fails and nothing is published,
// and the guest cannot sign in again.
func TestGuestFTPSSessionStopsWhenTheGuestIsSuspendedOrRevoked(t *testing.T) {
	f := plainSetup(t)
	// FTPS here reuses the control session's TLS 1.3 session on each data
	// connection; stock curl does that when built on OpenSSL (Linux, or
	// Homebrew's on macOS), while macOS's own curl does not.
	if version, err := exec.Command("curl", "--version").Output(); err != nil || !bytes.Contains(bytes.SplitN(version, []byte("\n"), 2)[0], []byte("OpenSSL/")) {
		t.Fatal("stock curl built on OpenSSL must be first on PATH for FTPS data connections", err)
	}
	const size = 24 << 20
	f.service.MaxFile, f.service.MaxStored = 64<<20, 256<<20
	ctx := f.ctx
	db := f.service.DB

	mode := uint32(0o777)
	for i, dir := range []string{"/clients", "/clients/acme"} {
		if _, err := f.service.PathCommand(ctx, f.root, "guest-mkdir-"+string(rune('a'+i)), store.PathCommand{Operation: "mkdir", Path: dir, Mode: &mode}); err != nil {
			t.Fatal(dir, err)
		}
	}
	payload := make([]byte, size)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	w, err := f.service.OpenRevisionWriter(ctx, f.root, "/clients/acme/big.bin", custody.WriteOptions{Create: true, Truncate: true})
	if err != nil {
		t.Fatal(err)
	}
	for off := 0; off < size; off += 256 << 10 {
		if _, err = w.WriteAt(payload[off:off+256<<10], int64(off)); err != nil {
			t.Fatal(err)
		}
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}

	// An inviter, a delegation of the folder, and a redeemed guest.
	inviterToken := filepath.Join(f.dir, "inviter.token")
	if err = secure.WriteToken(inviterToken); err != nil {
		t.Fatal(err)
	}
	inviter := store.Scope{Tenant: f.root.Tenant, Partner: f.root.Partner, TokenHash: secure.Digest([]byte(f.readToken(t, inviterToken)))}
	inviterID := secure.NewID()
	if _, err = db.ChangeAccount(ctx, f.root, "guest-inviter", store.AccountCommand{Operation: "create", ID: inviterID, CredentialHash: inviter.TokenHash,
		Policy: &store.AccountPolicy{Label: "inviter", Root: "/", Permissions: []string{"read", "write", "list"}}}); err != nil {
		t.Fatal(err)
	}
	grant := store.GuestDelegationInput{InviterID: inviterID, Folders: []string{"/clients/acme"}, Permissions: []string{"read", "write", "list"}, MaxDays: 7, MaxGuests: 2}
	if _, err = db.SetGuestDelegation(ctx, f.root, "guest-delegate-1", grant); err != nil {
		t.Fatal(err)
	}
	issue, err := db.InviteGuest(ctx, inviter, "guest-invite-1", store.GuestInput{Label: "Acme auditor", Root: "/clients/acme",
		Permissions: []string{"read", "write", "list"}, ExpiresInSeconds: 86400, InvitationSeconds: 3600})
	if err != nil {
		t.Fatal(err)
	}
	digest, ok := secure.ShareSecretDigest(issue.Secret)
	if !ok {
		t.Fatal("the invitation secret is not a link secret")
	}
	_, credential, err := db.RedeemGuestInvitation(ctx, f.root.Tenant, f.root.Partner, issue.Invitation.ID, digest, issue.Passcode)
	if err != nil {
		t.Fatal(err)
	}
	guest := string(credential.Bytes)
	credential.Close()

	addr := guestServe(t, f)
	config := filepath.Join(t.TempDir(), "guest.curl")
	if err = os.WriteFile(config, []byte("user = \""+f.root.Tenant+"/"+f.root.Partner+":"+guest+"\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	curl := func(args ...string) *exec.Cmd {
		return exec.CommandContext(ctx, "curl", append([]string{"--disable", "--config", config, "--silent", "--show-error", "--ssl-reqd",
			"--cacert", f.cert, "--disable-eprt", "--max-time", "60"}, args...)...)
	}
	exit := func(cmd *exec.Cmd) (int, []byte) {
		out, err := cmd.CombinedOutput()
		var e *exec.ExitError
		if errors.As(err, &e) {
			return e.ExitCode(), out
		}
		if err != nil {
			t.Fatal(err)
		}
		return 0, out
	}
	if code, out := exit(curl("--list-only", "ftp://"+addr+"/")); code != 0 || !bytes.Contains(out, []byte("big.bin")) {
		t.Fatalf("the live guest cannot list its folder: %d %s", code, out)
	}

	// Suspension in the middle of a download.
	got := filepath.Join(t.TempDir(), "got.bin")
	download := curl("--limit-rate", "2M", "--output", got, "ftp://"+addr+"/big.bin")
	var stderr bytes.Buffer
	download.Stderr = &stderr
	if err = download.Start(); err != nil {
		t.Fatal(err)
	}
	received := func() int64 {
		st, err := os.Stat(got)
		if err != nil {
			return 0
		}
		return st.Size()
	}
	for deadline := time.Now().Add(15 * time.Second); received() < 1<<20; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the guest's download never got going", received())
		}
	}
	atSuspension := received()
	if _, err = db.WithdrawGuestDelegation(ctx, f.root, "guest-withdraw-1", inviterID); err != nil {
		t.Fatal(err)
	}
	finished := make(chan error, 1)
	go func() { finished <- download.Wait() }()
	select {
	case err = <-finished:
	case <-time.After(30 * time.Second):
		t.Fatal("the suspended guest's download did not stop")
	}
	partial, _ := os.ReadFile(got)
	if err == nil || len(partial) >= size || !bytes.Equal(partial, payload[:len(partial)]) {
		t.Fatalf("the suspended guest's download: %v, %d of %d bytes (%d at suspension) %s", err, len(partial), size, atSuspension, stderr.String())
	}
	t.Logf("suspended at %d bytes; the download stopped at %d of %d bytes: %v", atSuspension, len(partial), size, err)
	if code, out := exit(curl("--list-only", "ftp://"+addr+"/")); code != 67 {
		t.Fatalf("a suspended guest signed in: %d %s", code, out)
	}

	// The delegation again: the same guest resumes.
	if _, err = db.SetGuestDelegation(ctx, f.root, "guest-delegate-2", grant); err != nil {
		t.Fatal(err)
	}
	if code, out := exit(curl("--list-only", "ftp://"+addr+"/")); code != 0 || !bytes.Contains(out, []byte("big.bin")) {
		t.Fatalf("the guest did not resume with its delegation: %d %s", code, out)
	}

	// Revocation in the middle of an upload.
	local := filepath.Join(t.TempDir(), "upload.bin")
	if err = os.WriteFile(local, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	upload := curl("--limit-rate", "2M", "-T", local, "ftp://"+addr+"/upload.bin")
	stderr.Reset()
	upload.Stderr = &stderr
	if err = upload.Start(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1500 * time.Millisecond)
	if _, err = db.RevokeGuest(ctx, inviter, "guest-revoke-1", issue.Guest.ID); err != nil {
		t.Fatal(err)
	}
	go func() { finished <- upload.Wait() }()
	select {
	case err = <-finished:
	case <-time.After(45 * time.Second):
		t.Fatal("the revoked guest's upload did not end")
	}
	if err == nil {
		t.Fatal("the revoked guest's upload succeeded", stderr.String())
	}
	if _, err = f.service.StatPath(ctx, f.root, "/clients/acme/upload.bin"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("the revoked guest's upload was published", err)
	}
	t.Logf("the upload ended without publishing: %s", bytes.TrimSpace(stderr.Bytes()))
	if code, out := exit(curl("--list-only", "ftp://"+addr+"/")); code != 67 {
		t.Fatalf("a revoked guest signed in: %d %s", code, out)
	}
}

// guestServe runs FTPS with session and idle limits long enough for a slow
// transfer, so only the guest's state can end it.
func guestServe(t *testing.T, f *plainFixture) string {
	t.Helper()
	identity, err := secure.LoadFTPSIdentity(f.cert, f.key)
	if err != nil {
		t.Fatal(err)
	}
	server, err := ftpsd.New(f.service, ftpsd.Options{Identity: identity, MaxConnections: 4, MaxWriters: 1, ListLimit: 100, SessionLimit: 90 * time.Second, IdleLimit: 60 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(f.ctx)
	done := make(chan error, 1)
	go func() { done <- server.Serve(ctx, listener) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("the FTPS server did not join its sockets")
		}
	})
	return listener.Addr().String()
}
