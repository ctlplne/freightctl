//go:build integration

package api

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/admission/admissiontest"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/sftpd"
	"github.com/ctlplne/freightctl/internal/store"
)

// A partner makes a key pair with stock ssh-keygen and adds the public half over
// HTTPS. Stock sftp signs in with it a moment later. A manager adds a second one for
// the partner. Once a key is removed, it opens nothing any more. Nobody touched the
// server for any of this.
func TestAKeyAddedOverHTTPSOpensStockSFTP(t *testing.T) {
	service, scope, admin, server := browserAPI(t, 5*time.Minute)
	dir := t.TempDir()
	hostKey := filepath.Join(dir, "host")
	if err := secure.GenerateSSHHostIdentity(hostKey, hostKey+".pub"); err != nil {
		t.Fatal(err)
	}
	host, err := os.ReadFile(hostKey + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	transport, err := sftpd.New(service, sftpd.Limits{Connections: 16, Writers: 4})
	if err != nil {
		t.Fatal(err)
	}
	listener := admissiontest.Listen(t)
	ctx, stop := context.WithCancel(t.Context())
	served := make(chan error, 1)
	go func() {
		served <- secure.ServeSFTP(ctx, listener, secure.SSHOptions{HostKeyFile: hostKey, Admit: transport.Admit, SessionLimit: time.Minute, IdleLimit: time.Minute}, service.DB.AllowSSHKey, transport.Session)
	}()
	t.Cleanup(func() { stop(); listener.Close(); <-served })
	_, port, _ := net.SplitHostPort(listener.First.Addr().String())
	known := filepath.Join(dir, "known_hosts")
	if err = os.WriteFile(known, []byte("[127.0.0.1]:"+port+" "+string(host)), 0o600); err != nil {
		t.Fatal(err)
	}
	pair := func(name string, arguments ...string) string {
		t.Helper()
		file := filepath.Join(dir, name)
		if out, err := exec.Command("ssh-keygen", append([]string{"-q", "-N", "", "-C", name + "@example", "-f", file}, arguments...)...).CombinedOutput(); err != nil {
			t.Fatal(err, string(out))
		}
		return file
	}
	line := func(file string) string {
		t.Helper()
		text, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		return string(text)
	}
	token := []byte(secure.Digest([]byte("partner " + secure.NewID())))
	partner := secure.NewID()
	if _, err = service.DB.ChangeAccount(t.Context(), scope, "partner", store.AccountCommand{Operation: "create", ID: partner, CredentialHash: secure.Digest(token),
		Policy: &store.AccountPolicy{Label: "Partner", Root: "/", Permissions: []string{"list", "read", "write"}}}); err != nil {
		t.Fatal(err)
	}
	base := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner + "/ssh-keys"
	operation := "add-laptop"
	call := func(token []byte, method, path string, body any, want int, out any) {
		t.Helper()
		var raw []byte
		if body != nil {
			raw, _ = json.Marshal(body)
		}
		_, answer := exchangeAPIRequest(t, server, method, base+path, nil, map[string]string{"Idempotency-Key": operation, "Authorization": "Bearer " + string(token), "Content-Type": "application/json"}, raw, want)
		if json.Unmarshal(answer, out) != nil {
			t.Fatalf("%s %s: %s", method, path, answer)
		}
	}
	refused := func(token []byte, body map[string]string, want int, code string) {
		t.Helper()
		var out map[string]any
		if call(token, http.MethodPost, "", body, want, &out); out["error"] != code {
			t.Errorf("%v instead of %s", out, code)
		}
	}
	signsIn := func(username, key string) error {
		t.Helper()
		batch := filepath.Join(dir, "batch")
		if err := os.WriteFile(batch, []byte("ls /\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		command := exec.CommandContext(t.Context(), "sftp", "-F", "/dev/null", "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile="+known,
			"-o", "BatchMode=yes", "-i", key, "-P", port, "-b", batch, username+"@127.0.0.1")
		return command.Run()
	}

	laptop := pair("laptop", "-t", "ed25519")
	var added store.SSHKeyResult
	call(token, http.MethodPost, "", map[string]string{"label": "My laptop", "public_key": line(laptop + ".pub")}, http.StatusCreated, &added)
	if added.Key.AccountID != partner || added.Key.Label != "My laptop" {
		t.Fatalf("%+v", added)
	}
	var again store.SSHKeyResult
	if call(token, http.MethodPost, "", map[string]string{"label": "My laptop", "public_key": line(laptop + ".pub")}, http.StatusOK, &again); !again.Replayed || again.Key.ID != added.Key.ID {
		t.Fatalf("%+v", again)
	}
	// A retry must identify the same change even if the first answer was lost.
	refused(token, map[string]string{"label": "Different", "public_key": line(laptop + ".pub")}, 409, "idempotency_conflict")
	refused(token, map[string]string{"label": "My laptop", "public_key": line(pair("other", "-t", "ed25519") + ".pub")}, 409, "idempotency_conflict")
	operation = ""
	refused(token, map[string]string{"label": "Laptop", "public_key": line(laptop + ".pub")}, 400, "invalid_idempotency_key")
	operation = "invalid"
	var access store.SSHAccess
	call(token, http.MethodGet, "", nil, http.StatusOK, &access)
	if len(access.Keys) != 1 || access.Username != scope.Tenant+"."+scope.Partner+"."+partner {
		t.Fatalf("%+v", access)
	}
	if err = signsIn(access.Username, laptop); err != nil {
		t.Fatal("stock sftp with the new key:", err)
	}
	if call(token, http.MethodGet, "", nil, http.StatusOK, &access); access.Keys[0].LastUsedAt == nil {
		t.Error("the key was used, and the list does not say so")
	}

	// What people get wrong has a name of its own, and leaves nothing behind.
	weak, curve := pair("weak", "-t", "rsa", "-b", "2048"), pair("curve", "-t", "ecdsa", "-b", "384")
	refused(token, map[string]string{"label": "Oops", "public_key": line(laptop)}, 400, "ssh_private_key")
	refused(token, map[string]string{"label": "Weak", "public_key": line(weak + ".pub")}, 400, "unsupported_ssh_key")
	refused(token, map[string]string{"label": "Curve", "public_key": line(curve + ".pub")}, 400, "unsupported_ssh_key")
	refused(token, map[string]string{"label": "Words", "public_key": "my key"}, 400, "invalid_ssh_key")
	refused(token, map[string]string{"label": "With a rule", "public_key": `command="rm" ` + line(laptop+".pub")}, 400, "invalid_ssh_key")
	refused(token, map[string]string{"public_key": line(pair("unnamed", "-t", "ed25519") + ".pub")}, 400, "invalid_ssh_key_label")
	refused(token, map[string]string{"label": "For the boss", "account_id": identityOf(t, service.DB, scope), "public_key": line(filepath.Join(dir, "unnamed.pub"))}, 403, "permission_denied")
	refused(admin.Bytes, map[string]string{"label": "Mine", "public_key": line(laptop + ".pub")}, 409, "ssh_key_taken")

	// The manager adds one for the partner, and later ends the first.
	old := pair("server", "-t", "rsa", "-b", "3072")
	call(admin.Bytes, http.MethodPost, "", map[string]string{"label": "Their server", "account_id": partner, "public_key": line(old + ".pub")}, http.StatusCreated, &added)
	if err = signsIn(access.Username, old); err != nil {
		t.Fatal("stock sftp with the manager's key:", err)
	}
	operation = "remove-laptop"
	var removed store.SSHKeyResult
	if call(admin.Bytes, http.MethodPost, "/"+again.Key.ID+"/remove", nil, http.StatusOK, &removed); !removed.Key.Removed {
		t.Fatalf("%+v", removed)
	}
	var replay store.SSHKeyResult
	call(admin.Bytes, http.MethodPost, "/"+again.Key.ID+"/remove", nil, http.StatusOK, &replay)
	if !replay.Replayed || replay.Key.EventID != removed.Key.EventID {
		t.Fatal("removal did not replay", replay)
	}
	var conflict map[string]string
	call(admin.Bytes, http.MethodPost, "/"+added.Key.ID+"/remove", nil, http.StatusConflict, &conflict)
	if conflict["error"] != "idempotency_conflict" {
		t.Fatal(conflict)
	}
	operation = "add-laptop"
	call(token, http.MethodPost, "", map[string]string{"label": "My laptop", "public_key": line(laptop + ".pub")}, http.StatusOK, &replay)
	if !replay.Replayed || replay.Key.EventID != again.Key.EventID || replay.Key.LastUsedAt != nil || replay.Key.Removed {
		t.Fatal("the original enrollment receipt changed", replay)
	}
	operation = "new-attempt"
	if err = signsIn(access.Username, laptop); err == nil {
		t.Fatal("a removed key signs in")
	}
	refused(token, map[string]string{"label": "Once more", "public_key": line(laptop + ".pub")}, 409, "ssh_key_taken")
	call(admin.Bytes, http.MethodGet, "?account_id="+partner, nil, http.StatusOK, &access)
	if len(access.Keys) != 1 || access.Keys[0].Label != "Their server" || access.Keys[0].Algorithm != "ssh-rsa" {
		t.Fatalf("%+v", access)
	}
}

func identityOf(t *testing.T, db *store.Store, scope store.Scope) string {
	t.Helper()
	identity, err := db.Identity(t.Context(), scope)
	if err != nil {
		t.Fatal(err)
	}
	return identity.Actor
}
