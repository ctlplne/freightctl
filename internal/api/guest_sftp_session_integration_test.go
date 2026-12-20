//go:build integration

package api

import (
	"context"
	"crypto/rand"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/sftpd"
	"github.com/ctlplne/freightctl/internal/store"
)

// The SFTP half of an open guest session meeting a suspension or a
// revocation, with stock OpenSSH sftp and an SSH key enrolled for the
// guest: a slow download stops short of the end once the inviter's
// delegation is withdrawn, because every bounded read rechecks the guest's
// key and liveness in PostgreSQL; a new sign-in is refused until the
// delegation is granted again; and a slow upload cut by revocation is never
// published, after which the key cannot sign in.
func TestGuestSFTPSessionStopsWhenTheGuestIsSuspendedOrRevoked(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	for _, program := range []string{"sftp", "ssh-keygen"} {
		if _, err := exec.LookPath(program); err != nil {
			t.Fatal("stock OpenSSH is required:", program)
		}
	}
	private := t.TempDir()
	service, root, _, _ := browserAPI(t, 10*time.Minute)
	adminReference := browserAdminReference(t, service)
	const size = 24 << 20
	if service.MaxFile < 64<<20 {
		service.MaxFile = 64 << 20
	}
	if service.MaxStored < 256<<20 {
		service.MaxStored = 256 << 20
	}
	db := service.DB

	mode := uint32(0o777)
	for i, dir := range []string{"/clients", "/clients/acme"} {
		if _, err := service.PathCommand(ctx, root, "guest-sftp-mkdir-"+string(rune('a'+i)), store.PathCommand{Operation: "mkdir", Path: dir, Mode: &mode}); err != nil {
			t.Fatal(dir, err)
		}
	}
	payload := make([]byte, size)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	w, err := service.OpenRevisionWriter(ctx, root, "/clients/acme/big.bin", custody.WriteOptions{Create: true, Truncate: true})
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

	// An inviter, a delegation, a redeemed guest and the guest's SSH key.
	inviterToken := filepath.Join(private, "inviter.token")
	if err = secure.WriteToken(inviterToken); err != nil {
		t.Fatal(err)
	}
	read := func(path string) *secure.Secret {
		s, err := secure.ReadSecret(path, 64)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	secret := read(inviterToken)
	inviter := store.Scope{Tenant: root.Tenant, Partner: root.Partner, TokenHash: secure.Digest(secret.Bytes)}
	secret.Close()
	inviterID := secure.NewID()
	if _, err = db.ChangeAccount(ctx, root, "guest-sftp-inviter", store.AccountCommand{Operation: "create", ID: inviterID, CredentialHash: inviter.TokenHash,
		Policy: &store.AccountPolicy{Label: "inviter", Root: "/", Permissions: []string{"read", "write", "list"}}}); err != nil {
		t.Fatal(err)
	}
	grant := store.GuestDelegationInput{InviterID: inviterID, Folders: []string{"/clients/acme"}, Permissions: []string{"read", "write", "list"}, MaxDays: 7, MaxGuests: 2}
	if _, err = db.SetGuestDelegation(ctx, root, "guest-sftp-delegate-1", grant); err != nil {
		t.Fatal(err)
	}
	issue, err := db.InviteGuest(ctx, inviter, "guest-sftp-invite-1", store.GuestInput{Label: "Acme auditor", Root: "/clients/acme",
		Permissions: []string{"read", "write", "list"}, ExpiresInSeconds: 86400, InvitationSeconds: 3600})
	if err != nil {
		t.Fatal(err)
	}
	digest, ok := secure.ShareSecretDigest(issue.Secret)
	if !ok {
		t.Fatal("the invitation secret is not a link secret")
	}
	_, credential, err := db.RedeemGuestInvitation(ctx, root.Tenant, root.Partner, issue.Invitation.ID, digest, issue.Passcode)
	if err != nil {
		t.Fatal(err)
	}
	guestToken := filepath.Join(private, "guest.token")
	err = os.WriteFile(guestToken, credential.Bytes, 0o600)
	guest := store.Scope{Tenant: root.Tenant, Partner: root.Partner, TokenHash: secure.Digest(credential.Bytes)}
	credential.Close()
	if err != nil {
		t.Fatal(err)
	}
	identity, err := db.Identity(ctx, guest)
	if err != nil {
		t.Fatal(err)
	}
	clientKey := filepath.Join(private, "guest.key")
	if out, err := exec.CommandContext(ctx, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", clientKey).CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	public, err := secure.ReadSSHPublic(clientKey + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.ManageSSHKey(ctx, adminReference, guestToken, root.Tenant, root.Partner, public, ""); err != nil {
		t.Fatal("enroll the guest's key", err)
	}

	hostKey, hostPublic := filepath.Join(private, "host.key"), filepath.Join(private, "host.pub")
	if err = secure.GenerateSSHHostIdentity(hostKey, hostPublic); err != nil {
		t.Fatal(err)
	}
	hostWire, err := os.ReadFile(hostPublic)
	if err != nil {
		t.Fatal(err)
	}
	transport, err := sftpd.New(service, 2)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	sshCtx, stopSSH := context.WithCancel(ctx)
	sshDone := make(chan error, 1)
	go func() {
		sshDone <- secure.ServeSFTP(sshCtx, listener, secure.SSHOptions{HostKeyFile: hostKey, MaxConnections: 4, SessionLimit: 2 * time.Minute, IdleLimit: time.Minute},
			db.AllowSSHKey, transport.Session)
	}()
	t.Cleanup(func() { stopSSH(); listener.Close(); <-sshDone })
	_, port, _ := net.SplitHostPort(listener.Addr().String())
	known := filepath.Join(private, "known_hosts")
	if err = os.WriteFile(known, append([]byte("[127.0.0.1]:"+port+" "), hostWire...), 0o600); err != nil {
		t.Fatal(err)
	}
	// sftp runs one batch of commands as the guest; -l limits the rate in
	// Kbit/s, so 16000 is 2 MB/s.
	sftp := func(batch string, extra ...string) *exec.Cmd {
		file := filepath.Join(t.TempDir(), "batch")
		if err := os.WriteFile(file, []byte(batch), 0o600); err != nil {
			t.Fatal(err)
		}
		args := append([]string{"-q", "-b", file, "-P", port, "-F", "/dev/null", "-oBatchMode=yes", "-oStrictHostKeyChecking=yes", "-oUserKnownHostsFile=" + known,
			"-oGlobalKnownHostsFile=/dev/null", "-oIdentitiesOnly=yes", "-oIdentityAgent=none", "-oProxyCommand=none", "-oConnectTimeout=5", "-i", clientKey}, extra...)
		cmd := exec.CommandContext(ctx, "sftp", append(args, identity.SSHUsername+"@127.0.0.1")...)
		cmd.Env = append(os.Environ(), "SSH_AUTH_SOCK=")
		return cmd
	}
	signsIn := func() bool {
		out, err := sftp("ls /\n").CombinedOutput()
		if err == nil && !containsLine(out, "big.bin") {
			t.Fatalf("the guest's folder listing lacks big.bin: %s", out)
		}
		return err == nil
	}
	if !signsIn() {
		t.Fatal("the live guest cannot sign in over SFTP")
	}

	// Suspension in the middle of a download.
	got := filepath.Join(private, "got.bin")
	download := sftp("get /big.bin "+got+"\n", "-l", "16000")
	if err = download.Start(); err != nil {
		t.Fatal(err)
	}
	received := func(path string) int64 {
		st, err := os.Stat(path)
		if err != nil {
			return 0
		}
		return st.Size()
	}
	for deadline := time.Now().Add(15 * time.Second); received(got) < 1<<20; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the guest's download never got going", received(got))
		}
	}
	atSuspension := received(got)
	if _, err = db.WithdrawGuestDelegation(ctx, root, "guest-sftp-withdraw-1", inviterID); err != nil {
		t.Fatal(err)
	}
	finished := make(chan error, 1)
	go func() { finished <- download.Wait() }()
	select {
	case err = <-finished:
	case <-time.After(30 * time.Second):
		t.Fatal("the suspended guest's download did not stop")
	}
	if err == nil || received(got) >= size {
		t.Fatalf("the suspended guest's download: %v, %d of %d bytes (%d at suspension)", err, received(got), size, atSuspension)
	}
	t.Logf("suspended at %d bytes; the download stopped at %d of %d bytes: %v", atSuspension, received(got), size, err)
	if signsIn() {
		t.Fatal("a suspended guest signed in over SFTP")
	}

	// The delegation again: the same guest and key resume.
	if _, err = db.SetGuestDelegation(ctx, root, "guest-sftp-delegate-2", grant); err != nil {
		t.Fatal(err)
	}
	if !signsIn() {
		t.Fatal("the guest did not resume with its delegation")
	}

	// Revocation in the middle of an upload.
	local := filepath.Join(private, "upload.bin")
	if err = os.WriteFile(local, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	upload := sftp("put "+local+" /upload.bin\n", "-l", "16000")
	if err = upload.Start(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1500 * time.Millisecond)
	if _, err = db.RevokeGuest(ctx, inviter, "guest-sftp-revoke-1", issue.Guest.ID); err != nil {
		t.Fatal(err)
	}
	go func() { finished <- upload.Wait() }()
	select {
	case err = <-finished:
	case <-time.After(45 * time.Second):
		t.Fatal("the revoked guest's upload did not end")
	}
	if err == nil {
		t.Fatal("the revoked guest's upload succeeded")
	}
	if _, err = service.StatPath(ctx, root, "/clients/acme/upload.bin"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("the revoked guest's upload was published", err)
	}
	if signsIn() {
		t.Fatal("a revoked guest signed in over SFTP")
	}
}

func containsLine(out []byte, name string) bool {
	for _, line := range strings.Split(string(out), "\n") {
		if line = strings.TrimSpace(line); line == name || line == "/"+name {
			return true
		}
	}
	return false
}
