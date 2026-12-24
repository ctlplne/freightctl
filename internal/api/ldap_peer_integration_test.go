//go:build integration && ldappeer

package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/ldap"
	"github.com/ctlplne/freightctl/internal/store"
)

// startNginxTLS puts stock nginx (stream module) in front of slapd as the
// LDAPS endpoint: one listener with TLS 1.3 only and one with TLS 1.2 only,
// so freightctl's TLS floor is tested against an independent server.
func startNginxTLS(t *testing.T, dir string, upstream int) (tls13, tls12 int, cert []byte) {
	t.Helper()
	nginx, err := exec.LookPath("nginx")
	if err != nil {
		t.Fatal("stock nginx with the stream module is required")
	}
	if err = os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	certPath, keyPath := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	if err = secure.DevCertificate(certPath, keyPath); err != nil {
		t.Fatal(err)
	}
	tls13, tls12 = freePort(t), freePort(t)
	conf := filepath.Join(dir, "nginx.conf")
	writeFile(t, conf, fmt.Sprintf(`%[7]sworker_processes 1;
pid %[1]s/nginx.pid;
error_log %[1]s/error.log info;
events { worker_connections 64; }
stream {
  server {
    listen 127.0.0.1:%[2]d ssl;
    ssl_certificate %[4]s;
    ssl_certificate_key %[5]s;
    ssl_protocols TLSv1.3;
    proxy_pass 127.0.0.1:%[6]d;
  }
  server {
    listen 127.0.0.1:%[3]d ssl;
    ssl_certificate %[4]s;
    ssl_certificate_key %[5]s;
    ssl_protocols TLSv1.2;
    proxy_pass 127.0.0.1:%[6]d;
  }
}
`, dir, tls13, tls12, certPath, keyPath, upstream, nginxModules(nginx)))
	cmd := exec.Command(nginx, "-p", dir, "-e", filepath.Join(dir, "error.log"), "-c", conf, "-g", "daemon off;")
	log, err := os.Create(filepath.Join(dir, "nginx.out"))
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stdout, cmd.Stderr = log, log
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		log.Close()
		if t.Failed() {
			b, _ := os.ReadFile(filepath.Join(dir, "error.log"))
			t.Logf("nginx error log:\n%.4000s", b)
		}
	})
	for i := 0; ; i++ {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", tls13), time.Second)
		if err == nil {
			c.Close()
			break
		}
		if i > 50 {
			t.Fatal("nginx did not listen")
		}
		time.Sleep(100 * time.Millisecond)
	}
	cert, err = os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	return tls13, tls12, cert
}

type ldapAttempt struct {
	status int
	code   string
	cookie *http.Cookie
	body   map[string]any
}

func ldapSignIn(t *testing.T, server *httptest.Server, origin, username, password string) ldapAttempt {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"username": username, "password": password})
	r, _ := http.NewRequest(http.MethodPost, server.URL+ldap.SignInPath, strings.NewReader(string(body)))
	r.Header.Set("Content-Type", "application/json")
	if origin != "" {
		r.Header.Set("Origin", origin)
	}
	resp, err := server.Client().Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	a := ldapAttempt{status: resp.StatusCode, cookie: sessionCookie(resp), body: map[string]any{}}
	_ = json.Unmarshal(raw, &a.body)
	if e, ok := a.body["error"].(string); ok {
		a.code = e
	}
	return a
}

func TestLDAPSignInAgainstStockOpenLDAPOverTLS13(t *testing.T) {
	ctx := context.Background()
	service, adminScope, _, _ := browserAPI(t, time.Minute)
	dir := t.TempDir()
	rootPW, readerPW := secure.NewID(), secure.NewID()
	pw := map[string]string{"ana": secure.NewID(), "ben": secure.NewID(), "dave": secure.NewID(), "erin": secure.NewID()}
	reader := fmt.Sprintf("dn: cn=reader,dc=freightctl,dc=test\nobjectClass: inetOrgPerson\ncn: reader\nsn: reader\nuserPassword: %s\n\n", ssha(t, readerPW))
	ldapPort := startSlapd(t, filepath.Join(dir, "ldap"), rootPW, pw,
		map[string][]string{"freightctl-operators": {"ana", "erin"}, "freightctl-auditors": {"ben"}}, reader)
	tls13, tls12, ca := startNginxTLS(t, filepath.Join(dir, "nginx"), ldapPort)

	// The TLS floor and trust are enforced against the independent server.
	if c, err := ldap.Dial(ctx, fmt.Sprintf("ldaps://127.0.0.1:%d", tls12), ca); err == nil {
		c.Close()
		t.Fatal("a TLS 1.2-only directory endpoint was accepted")
	}
	if c, err := ldap.Dial(ctx, fmt.Sprintf("ldaps://127.0.0.1:%d", tls13), nil); err == nil {
		c.Close()
		t.Fatal("an untrusted directory certificate was accepted")
	}
	if _, err := ldap.Dial(ctx, fmt.Sprintf("ldap://127.0.0.1:%d", ldapPort), ca); err == nil {
		t.Fatal("plaintext ldap:// was accepted")
	}

	managerPath := filepath.Join(dir, "manager")
	if err := secure.WriteToken(managerPath); err != nil {
		t.Fatal(err)
	}
	manager, err := secure.ReadSecret(managerPath, 64)
	if err != nil {
		t.Fatal(err)
	}
	managerHash := secure.Digest(manager.Bytes)
	manager.Close()
	if _, err = service.DB.ChangeAccount(ctx, adminScope, "create-ldap-manager", store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: managerHash,
		Policy: &store.AccountPolicy{Label: "ldap manager", Root: "/", Permissions: []string{"accounts_manage", "admin", "list", "read", "write"}}}); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "reader-password"), readerPW)
	writeFile(t, filepath.Join(dir, "ca.pem"), string(ca))
	const lifetime = 20
	config := fmt.Sprintf(`{"schema_version":1,"tenant":%q,"partner":%q,"url":"ldaps://127.0.0.1:%d","ca_file":%q,
"bind_dn":"cn=reader,dc=freightctl,dc=test","bind_password_reference":%q,
"user_base_dn":"ou=people,dc=freightctl,dc=test","group_base_dn":"ou=groups,dc=freightctl,dc=test",
"manager_token_reference":%q,"account_lifetime_seconds":%d,
"roles":[{"group":"freightctl-operators","permissions":["list","read","write"],"namespace_root":"/"},
{"group":"freightctl-auditors","permissions":["audit_read","read"],"namespace_root":"/"}]}`,
		adminScope.Tenant, adminScope.Partner, tls13, filepath.Join(dir, "ca.pem"), filepath.Join(dir, "reader-password"), managerPath, lifetime)
	cfg, err := ldap.ParseConfig(strings.NewReader(config))
	if err != nil {
		t.Fatal(err)
	}
	authenticator, err := ldap.New(cfg, service.DB)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(NewWithOptions(service, &audit.Service{DB: service.DB}, Options{BrowserSessionLifetime: time.Minute, LDAP: authenticator}))
	t.Cleanup(server.Close)
	server.Client().Timeout = 30 * time.Second
	origin := "https://" + strings.TrimPrefix(server.URL, "https://")

	// 1. Ana signs in with her directory password: a Strict session whose
	// identity carries exactly the delegated permissions.
	ana := ldapSignIn(t, server, origin, "ana", pw["ana"])
	if ana.status != 200 || ana.cookie == nil || !ana.cookie.Secure || !ana.cookie.HttpOnly || ana.cookie.SameSite != http.SameSiteStrictMode || ana.body["csrf_token"] == "" {
		t.Fatalf("ana: %d %s %v", ana.status, ana.code, ana.body)
	}
	status, identity := currentIdentity(t, server.Client(), server.URL, ana.cookie)
	if status != 200 || !slices.Equal(identity.Permissions, []string{"list", "read", "write"}) {
		t.Fatalf("ana identity: %d %+v", status, identity)
	}
	anaActor := identity.Actor
	erin := ldapSignIn(t, server, origin, "erin", pw["erin"])
	erinSignedIn := time.Now()
	if erin.status != 200 || erin.cookie == nil {
		t.Fatal("erin:", erin.status, erin.code)
	}

	// 2. Wrong password and unknown user answer alike; malformed names and
	// cross-origin or originless posts never reach the directory.
	for name, a := range map[string]ldapAttempt{
		"wrong password": ldapSignIn(t, server, origin, "ana", pw["ana"]+"x"),
		"unknown user":   ldapSignIn(t, server, origin, "nobody", "x"),
		"other user's":   ldapSignIn(t, server, origin, "ana", pw["ben"]),
	} {
		if a.status != 401 || a.code != "ldap_credentials_invalid" || a.cookie != nil {
			t.Fatal(name, a.status, a.code)
		}
	}
	for name, a := range map[string]ldapAttempt{
		"filter characters": ldapSignIn(t, server, origin, "*", "x"),
		"empty password":    ldapSignIn(t, server, origin, "ana", ""),
	} {
		if a.status != 400 || a.code != "invalid_ldap_sign_in_request" {
			t.Fatal(name, a.status, a.code)
		}
	}
	for name, o := range map[string]string{"no origin": "", "other origin": "https://evil.example"} {
		if a := ldapSignIn(t, server, o, "ana", pw["ana"]); a.status != 403 || a.code != "browser_origin_denied" {
			t.Fatal(name, a.status, a.code)
		}
	}

	// 3. Repeated wrong passwords lock that username, even for the right
	// password, without locking anyone else.
	for i := 0; i < 5; i++ {
		if a := ldapSignIn(t, server, origin, "dave", "wrong"); a.status != 401 {
			t.Fatal("dave guess", i, a.status, a.code)
		}
	}
	if a := ldapSignIn(t, server, origin, "dave", pw["dave"]); a.status != 429 || a.code != "ldap_sign_in_throttled" {
		t.Fatal("dave after guesses:", a.status, a.code)
	}

	// 4. Ben's group delegates audit_read, which the manager lacks.
	if a := ldapSignIn(t, server, origin, "ben", pw["ben"]); a.status != 403 || a.code != "permission_denied" || a.cookie != nil {
		t.Fatal("ben over-delegation:", a.status, a.code)
	}

	// 5. Signing in again with the same groups renews: the session of the
	// replaced credential ends, but ana keeps her authority revision, so
	// records bound to it still apply.
	again := ldapSignIn(t, server, origin, "ana", pw["ana"])
	if again.status != 200 || again.cookie == nil {
		t.Fatal("ana's second sign-in:", again.status, again.code)
	}
	if status, renewed := currentIdentity(t, server.Client(), server.URL, again.cookie); status != 200 || renewed.Actor != anaActor || renewed.AuthorityRevision != identity.AuthorityRevision {
		t.Fatalf("a sign-in with unchanged groups moved her authority: %d %+v (was %d)", status, renewed, identity.AuthorityRevision)
	}
	if status, _ := currentIdentity(t, server.Client(), server.URL, ana.cookie); status != 401 {
		t.Fatal("the session of the replaced credential survived:", status)
	}
	ana = again

	// 6. Group removal refuses the next sign-in and ends the open session.
	ldapModify(t, ldapPort, rootPW, "dn: cn=freightctl-operators,ou=groups,dc=freightctl,dc=test\nchangetype: modify\ndelete: member\nmember: uid=ana,ou=people,dc=freightctl,dc=test\n-\n")
	if a := ldapSignIn(t, server, origin, "ana", pw["ana"]); a.status != 403 || a.code != "ldap_no_delegated_role" {
		t.Fatal("ana after removal:", a.status, a.code)
	}
	if status, _ := currentIdentity(t, server.Client(), server.URL, ana.cookie); status != 401 {
		t.Fatal("ana's session survived group removal:", status)
	}

	// 7. An operator revokes ana's account: re-adding the group does not
	// bring her back.
	account, err := service.DB.Account(ctx, adminScope, anaActor)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = service.DB.ChangeAccount(ctx, adminScope, "revoke-ana", store.AccountCommand{Operation: "revoke", ID: anaActor, ExpectedRevision: account.Revision}); err != nil {
		t.Fatal(err)
	}
	ldapModify(t, ldapPort, rootPW, "dn: cn=freightctl-operators,ou=groups,dc=freightctl,dc=test\nchangetype: modify\nadd: member\nmember: uid=ana,ou=people,dc=freightctl,dc=test\n-\n")
	if a := ldapSignIn(t, server, origin, "ana", pw["ana"]); a.status != 403 || a.code != "account_revoked" || a.cookie != nil {
		t.Fatal("revoked ana:", a.status, a.code)
	}

	// 8. Erin's account expires on its own after the configured lifetime.
	if status, _ := currentIdentity(t, server.Client(), server.URL, erin.cookie); status != 200 {
		t.Fatal("erin before expiry:", status)
	}
	time.Sleep(time.Until(erinSignedIn.Add((lifetime + 2) * time.Second)))
	if status, _ := currentIdentity(t, server.Client(), server.URL, erin.cookie); status != 401 {
		t.Fatal("erin outlived her lifetime:", status)
	}
}
