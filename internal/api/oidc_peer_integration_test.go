//go:build integration && oidcpeer

package api

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/oidc"
	"github.com/ctlplne/freightctl/internal/store"
)

// The independent parties: a stock OpenLDAP slapd holds people and groups,
// and the stock Dex OIDC provider (pinned by digest) authenticates against it
// through its LDAP connector. freightctl only ever talks to Dex over HTTPS;
// group changes are made with the stock ldapmodify client.
const dexImage = "ghcr.io/dexidp/dex@sha256:8499afd690c437f52301efd2b05b2455da5bd2dfc20332cd697dc9937f808462"

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func ssha(t *testing.T, password string) string {
	t.Helper()
	out, err := exec.Command("/usr/sbin/slappasswd", "-h", "{SSHA}", "-s", password).Output()
	if err != nil {
		t.Fatal("slappasswd:", err)
	}
	return strings.TrimSpace(string(out))
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func startSlapd(t *testing.T, dir, rootPW string, people map[string]string, groups map[string][]string) int {
	t.Helper()
	port := freePort(t)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	conf := filepath.Join(dir, "slapd.conf")
	writeFile(t, conf, fmt.Sprintf(`include /etc/openldap/schema/core.schema
include /etc/openldap/schema/cosine.schema
include /etc/openldap/schema/inetorgperson.schema
pidfile %[1]s/slapd.pid
argsfile %[1]s/slapd.args
database ldif
directory %[1]s/db
suffix "dc=freightctl,dc=test"
rootdn "cn=admin,dc=freightctl,dc=test"
rootpw %[2]s
access to attrs=userPassword by anonymous auth by * none
access to * by * read
`, dir, ssha(t, rootPW)))
	if err := os.Mkdir(filepath.Join(dir, "db"), 0o700); err != nil {
		t.Fatal(err)
	}
	var seed strings.Builder
	seed.WriteString("dn: dc=freightctl,dc=test\nobjectClass: dcObject\nobjectClass: organization\no: freightctl test\ndc: freightctl\n\n")
	seed.WriteString("dn: ou=people,dc=freightctl,dc=test\nobjectClass: organizationalUnit\nou: people\n\n")
	seed.WriteString("dn: ou=groups,dc=freightctl,dc=test\nobjectClass: organizationalUnit\nou: groups\n\n")
	for _, uid := range slices.Sorted(func(yield func(string) bool) {
		for k := range people {
			if !yield(k) {
				return
			}
		}
	}) {
		fmt.Fprintf(&seed, "dn: uid=%[1]s,ou=people,dc=freightctl,dc=test\nobjectClass: inetOrgPerson\nuid: %[1]s\ncn: %[1]s person\nsn: person\nmail: %[1]s@freightctl.test\nuserPassword: %[2]s\n\n", uid, ssha(t, people[uid]))
	}
	for name, members := range groups {
		fmt.Fprintf(&seed, "dn: cn=%s,ou=groups,dc=freightctl,dc=test\nobjectClass: groupOfNames\ncn: %s\n", name, name)
		for _, m := range members {
			fmt.Fprintf(&seed, "member: uid=%s,ou=people,dc=freightctl,dc=test\n", m)
		}
		seed.WriteString("\n")
	}
	writeFile(t, filepath.Join(dir, "seed.ldif"), seed.String())
	if out, err := exec.Command("/usr/sbin/slapadd", "-f", conf, "-l", filepath.Join(dir, "seed.ldif")).CombinedOutput(); err != nil {
		t.Fatalf("slapadd: %v %s", err, out)
	}
	log, err := os.Create(filepath.Join(dir, "slapd.log"))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("/usr/libexec/slapd", "-d", "0", "-f", conf, "-h", fmt.Sprintf("ldap://127.0.0.1:%d", port))
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		log.Close()
	})
	for i := 0; ; i++ {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
		if err == nil {
			c.Close()
			return port
		}
		if i > 50 {
			t.Fatal("slapd did not listen")
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func ldapModify(t *testing.T, port int, rootPW, ldif string) {
	t.Helper()
	cmd := exec.Command("/usr/bin/ldapmodify", "-x", "-H", fmt.Sprintf("ldap://127.0.0.1:%d", port), "-D", "cn=admin,dc=freightctl,dc=test", "-w", rootPW)
	cmd.Stdin = strings.NewReader(ldif)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("ldapmodify: %v %s", err, out)
	}
}

var formAction = regexp.MustCompile(`(?is)<form[^>]*method="post"[^>]*action="([^"]*)"|<form[^>]*action="([^"]*)"[^>]*method="post"`)

// signIn plays the person's browser: freightctl start, Dex's login form, and
// the redirect back. It returns the callback response and the callback URL.
func signIn(t *testing.T, browser *http.Client, api, user, password string) (*http.Response, string) {
	t.Helper()
	resp, err := browser.Get(api + oidc.StartPath)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatal("start:", resp.StatusCode)
	}
	next := resp.Header.Get("Location")
	for hops := 0; hops < 12; hops++ {
		if strings.HasPrefix(next, api+oidc.CallbackPath) {
			resp, err := browser.Get(next)
			if err != nil {
				t.Fatal(err)
			}
			return resp, next
		}
		resp, err := browser.Get(next)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		base, _ := url.Parse(next)
		switch {
		case resp.StatusCode == http.StatusFound || resp.StatusCode == http.StatusSeeOther:
			loc, err := base.Parse(resp.Header.Get("Location"))
			if err != nil {
				t.Fatal(err)
			}
			next = loc.String()
		case resp.StatusCode == http.StatusOK:
			m := formAction.FindSubmatch(body)
			if m == nil {
				t.Fatalf("no login form at %s: %.400s", next, body)
			}
			action := html.UnescapeString(string(m[1]) + string(m[2]))
			target, err := base.Parse(action)
			if err != nil {
				t.Fatal(err)
			}
			post, err := browser.PostForm(target.String(), url.Values{"login": {user}, "password": {password}})
			if err != nil {
				t.Fatal(err)
			}
			pb, _ := io.ReadAll(io.LimitReader(post.Body, 1<<20))
			post.Body.Close()
			if post.StatusCode != http.StatusSeeOther && post.StatusCode != http.StatusFound {
				t.Fatalf("Dex login refused %s: %d %.400s", user, post.StatusCode, pb)
			}
			loc, err := target.Parse(post.Header.Get("Location"))
			if err != nil {
				t.Fatal(err)
			}
			next = loc.String()
		default:
			t.Fatalf("unexpected %d at %s: %.400s", resp.StatusCode, next, body)
		}
	}
	t.Fatal("too many redirects")
	return nil, ""
}

func errorCode(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer resp.Body.Close()
	var e struct {
		Error string `json:"error"`
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if json.Unmarshal(b, &e) != nil {
		t.Fatalf("not a JSON refusal: %d %.200s", resp.StatusCode, b)
	}
	return e.Error
}

func sessionCookie(resp *http.Response) *http.Cookie {
	for _, c := range resp.Cookies() {
		if c.Name == browserCookieName && c.MaxAge > 0 {
			return c
		}
	}
	return nil
}

func currentIdentity(t *testing.T, client *http.Client, api string, cookie *http.Cookie) (int, *store.Identity) {
	t.Helper()
	r, _ := http.NewRequest(http.MethodGet, api+"/v1/browser/session", nil)
	r.AddCookie(cookie)
	resp, err := client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var body struct {
		Identity *store.Identity `json:"identity"`
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	_ = json.Unmarshal(b, &body)
	return resp.StatusCode, body.Identity
}

func TestOIDCSignInThroughStockDexAndOpenLDAP(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Fatal("docker is required for the Dex peer")
	}
	ctx := context.Background()
	service, adminScope, _, _ := browserAPI(t, time.Minute)
	dir := t.TempDir()
	rootPW, anaPW, benPW := secure.NewID(), secure.NewID(), secure.NewID()
	ldapPort := startSlapd(t, filepath.Join(dir, "ldap-"+secure.NewID()[:8]), rootPW,
		map[string]string{"ana": anaPW, "ben": benPW},
		map[string][]string{"freightctl-operators": {"ana"}, "freightctl-auditors": {"ben"}})

	// A limited manager: an account administrator at / (the store's rule for
	// managing accounts) holding read, list and write, but not audit_read. It
	// can delegate only what it holds.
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
	if _, err = service.DB.ChangeAccount(ctx, adminScope, "create-oidc-manager", store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: managerHash,
		Policy: &store.AccountPolicy{Label: "oidc manager", Root: "/", Permissions: []string{"accounts_manage", "admin", "list", "read", "write"}}}); err != nil {
		t.Fatal(err)
	}
	cookieKey := filepath.Join(dir, "cookie-key")
	if err = secure.WriteToken(cookieKey); err != nil {
		t.Fatal(err)
	}
	clientSecret := secure.NewID() + secure.NewID()
	writeFile(t, filepath.Join(dir, "client-secret"), clientSecret)

	// freightctl's HTTPS listener comes first: Dex must know its callback.
	var handler http.Handler = http.NotFoundHandler()
	api := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handler.ServeHTTP(w, r) }))
	api.StartTLS()
	t.Cleanup(api.Close)
	apiCA := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: api.Certificate().Raw})

	// Dex over HTTPS with a task-owned loopback certificate.
	dexDir := filepath.Join(dir, "dex")
	if err = os.Mkdir(dexDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err = secure.DevCertificate(filepath.Join(dexDir, "tls.crt"), filepath.Join(dexDir, "tls.key")); err != nil {
		t.Fatal(err)
	}
	dexPort := freePort(t)
	issuer := fmt.Sprintf("https://127.0.0.1:%d/dex", dexPort)
	callback := api.URL + oidc.CallbackPath
	writeFile(t, filepath.Join(dexDir, "config.yaml"), fmt.Sprintf(`issuer: %s
storage:
  type: memory
web:
  https: 0.0.0.0:5556
  tlsCert: /etc/freightctl-dex/tls.crt
  tlsKey: /etc/freightctl-dex/tls.key
logger:
  level: info
oauth2:
  skipApprovalScreen: true
  responseTypes: ["code"]
expiry:
  idTokens: 5m
staticClients:
- id: freightctl
  name: freightctl
  secret: %q
  redirectURIs: [%q]
connectors:
- type: ldap
  id: ldap
  name: OpenLDAP
  config:
    host: host.docker.internal:%d
    insecureNoSSL: true
    bindDN: cn=admin,dc=freightctl,dc=test
    bindPW: %q
    usernamePrompt: Username
    userSearch:
      baseDN: ou=people,dc=freightctl,dc=test
      filter: "(objectClass=inetOrgPerson)"
      username: uid
      idAttr: uid
      emailAttr: mail
      nameAttr: cn
    groupSearch:
      baseDN: ou=groups,dc=freightctl,dc=test
      filter: "(objectClass=groupOfNames)"
      userMatchers:
      - userAttr: DN
        groupAttr: member
      nameAttr: cn
`, issuer, clientSecret, callback, ldapPort, rootPW))
	for _, f := range []string{"config.yaml", "tls.crt", "tls.key"} {
		if err = os.Chmod(filepath.Join(dexDir, f), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	name := "freightctl-oidc-dex-" + secure.NewID()[:8]
	dexLog, err := os.Create(filepath.Join(dir, "dex.log"))
	if err != nil {
		t.Fatal(err)
	}
	dex := exec.Command("docker", "run", "--rm", "--name", name, "--memory", "128m", "--cpus", "0.5", "--read-only",
		"-p", fmt.Sprintf("127.0.0.1:%d:5556", dexPort), "-v", dexDir+":/etc/freightctl-dex:ro",
		"--entrypoint", "dex", dexImage, "serve", "/etc/freightctl-dex/config.yaml")
	dex.Stdout, dex.Stderr = dexLog, dexLog
	if err = dex.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = exec.Command("docker", "stop", "--time", "5", name).Run()
		_ = dex.Wait()
		dexLog.Close()
		if t.Failed() {
			b, _ := os.ReadFile(filepath.Join(dir, "dex.log"))
			t.Logf("dex log:\n%.6000s", b)
		}
	})
	dexCA, err := os.ReadFile(filepath.Join(dexDir, "tls.crt"))
	if err != nil {
		t.Fatal(err)
	}
	trust, err := secure.TLSConfigWithRoots(append(append([]byte{}, apiCA...), dexCA...))
	if err != nil {
		t.Fatal(err)
	}
	probe := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: trust}}
	for i := 0; ; i++ {
		resp, err := probe.Get(issuer + "/.well-known/openid-configuration")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				break
			}
		}
		if i > 120 {
			t.Fatal("Dex did not become ready")
		}
		time.Sleep(250 * time.Millisecond)
	}

	writeFile(t, filepath.Join(dir, "issuer-ca.pem"), string(dexCA))
	const lifetime = 20
	config := fmt.Sprintf(`{"schema_version":1,"tenant":%q,"partner":%q,"issuer":%q,"client_id":"freightctl",
"client_secret_reference":%q,"redirect_url":%q,"issuer_ca_file":%q,"manager_token_reference":%q,"cookie_key_reference":%q,
"extra_scopes":["email","groups","profile"],"account_lifetime_seconds":%d,
"roles":[{"group":"freightctl-operators","permissions":["list","read","write"],"namespace_root":"/"},
{"group":"freightctl-auditors","permissions":["audit_read","read"],"namespace_root":"/"}]}`,
		adminScope.Tenant, adminScope.Partner, issuer, filepath.Join(dir, "client-secret"), callback, filepath.Join(dir, "issuer-ca.pem"), managerPath, cookieKey, lifetime)
	cfg, err := oidc.ParseConfig(strings.NewReader(config))
	if err != nil {
		t.Fatal(err)
	}
	signer, err := oidc.New(cfg, service.DB)
	if err != nil {
		t.Fatal(err)
	}
	handler = NewWithOptions(service, &audit.Service{DB: service.DB}, Options{BrowserSessionLifetime: time.Minute, OIDC: signer})

	newBrowser := func() *http.Client {
		jar, _ := cookiejar.New(nil)
		return &http.Client{Jar: jar, Timeout: 15 * time.Second, Transport: &http.Transport{TLSClientConfig: trust},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	plain := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: trust}}

	// 1. Ana is in freightctl-operators: she gets a browser session whose
	// identity carries exactly the delegated permissions.
	browser := newBrowser()
	resp, callbackURL := signIn(t, browser, api.URL, "ana", anaPW)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatal("ana sign-in refused:", resp.StatusCode, errorCode(t, resp))
	}
	resp.Body.Close()
	anaCookie := sessionCookie(resp)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/" || anaCookie == nil || !anaCookie.Secure || !anaCookie.HttpOnly || anaCookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("ana sign-in: %d %v", resp.StatusCode, resp.Header)
	}
	status, identity := currentIdentity(t, plain, api.URL, anaCookie)
	if status != 200 || identity == nil || !slices.Equal(identity.Permissions, []string{"list", "read", "write"}) || identity.Actor == "" {
		t.Fatalf("ana identity: %d %+v", status, identity)
	}
	anaActor := identity.Actor

	// 2. Replaying the callback URL finds no attempt cookie (it was cleared);
	// replaying it with a captured attempt cookie reaches Dex, which refuses
	// a code that was already redeemed.
	resp, err = browser.Get(callbackURL)
	if err != nil {
		t.Fatal(err)
	}
	if code := errorCode(t, resp); resp.StatusCode != 400 || code != "oidc_state_invalid" {
		t.Fatal("replay without attempt:", resp.StatusCode, code)
	}
	attacker := newBrowser()
	start, err := attacker.Get(api.URL + oidc.StartPath)
	if err != nil {
		t.Fatal(err)
	}
	start.Body.Close()
	var attempt *http.Cookie
	for _, c := range start.Cookies() {
		if c.Name == oidc.LoginCookie {
			attempt = c
		}
	}
	if attempt == nil || !attempt.Secure || !attempt.HttpOnly || attempt.SameSite != http.SameSiteLaxMode || attempt.Path != "/" {
		t.Fatal("attempt cookie attributes:", attempt)
	}
	// Someone else's attempt cookie does not match ana's state.
	r, _ := http.NewRequest(http.MethodGet, callbackURL, nil)
	r.AddCookie(attempt)
	resp, err = plain.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	if code := errorCode(t, resp); resp.StatusCode != 400 || code != "oidc_state_invalid" || sessionCookie(resp) != nil {
		t.Fatal("cross-attempt replay:", resp.StatusCode, code)
	}

	// 3. A tampered state is refused before any code is redeemed.
	tamper := newBrowser()
	resp, err = tamper.Get(api.URL + oidc.StartPath)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	u, _ := url.Parse(callbackURL)
	q := u.Query()
	q.Set("state", q.Get("state")+"x")
	u.RawQuery = q.Encode()
	resp, err = tamper.Get(u.String())
	if err != nil {
		t.Fatal(err)
	}
	if code := errorCode(t, resp); resp.StatusCode != 400 || code != "oidc_state_invalid" {
		t.Fatal("tampered state:", resp.StatusCode, code)
	}

	// 4. Ben's group delegates audit_read, which the manager does not hold:
	// the account command is refused, so no account and no session exist.
	resp, _ = signIn(t, newBrowser(), api.URL, "ben", benPW)
	if code := errorCode(t, resp); resp.StatusCode != 403 || sessionCookie(resp) != nil {
		t.Fatal("ben over-delegation:", resp.StatusCode, code)
	}

	// 5. Removing ana from the directory group refuses her next sign-in and
	// ends the session she already has.
	ldapModify(t, ldapPort, rootPW, "dn: cn=freightctl-operators,ou=groups,dc=freightctl,dc=test\nchangetype: modify\nadd: member\nmember: uid=ben,ou=people,dc=freightctl,dc=test\n-\ndelete: member\nmember: uid=ana,ou=people,dc=freightctl,dc=test\n-\n")
	resp, _ = signIn(t, newBrowser(), api.URL, "ana", anaPW)
	if code := errorCode(t, resp); resp.StatusCode != 403 || code != "oidc_no_delegated_role" {
		t.Fatal("ana after removal:", resp.StatusCode, code)
	}
	if status, _ := currentIdentity(t, plain, api.URL, anaCookie); status != 401 {
		t.Fatal("ana's earlier session survived group removal:", status)
	}
	// Ben is now an operator and an auditor: still more than the manager holds.
	resp, _ = signIn(t, newBrowser(), api.URL, "ben", benPW)
	if code := errorCode(t, resp); resp.StatusCode != 403 {
		t.Fatal("ben union over-delegation:", resp.StatusCode, code)
	}

	// 6. Re-adding ana restores access to the same account, and the account
	// expires on its own after the configured lifetime.
	ldapModify(t, ldapPort, rootPW, "dn: cn=freightctl-operators,ou=groups,dc=freightctl,dc=test\nchangetype: modify\nadd: member\nmember: uid=ana,ou=people,dc=freightctl,dc=test\n-\n")
	resp, _ = signIn(t, newBrowser(), api.URL, "ana", anaPW)
	resp.Body.Close()
	restored := sessionCookie(resp)
	signedIn := time.Now()
	if resp.StatusCode != http.StatusSeeOther || restored == nil {
		t.Fatal("ana restore:", resp.StatusCode)
	}
	status, identity = currentIdentity(t, plain, api.URL, restored)
	if status != 200 || identity.Actor != anaActor {
		t.Fatalf("restored identity: %d %+v (want actor %s)", status, identity, anaActor)
	}
	time.Sleep(time.Until(signedIn.Add((lifetime + 2) * time.Second)))
	if status, _ := currentIdentity(t, plain, api.URL, restored); status != 401 {
		t.Fatal("account outlived its lifetime:", status)
	}
}
