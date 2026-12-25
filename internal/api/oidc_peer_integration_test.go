//go:build integration && oidcpeer

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/oidc"
	"github.com/ctlplne/freightctl/internal/store"
)

// The independent parties: a stock OpenLDAP slapd holds people and groups,
// and the stock Dex OIDC provider (pinned by digest) authenticates against it
// through its LDAP connector. freightctl only ever talks to Dex over HTTPS;
// group changes are made with the stock ldapmodify client.
const dexImage = "ghcr.io/dexidp/dex@sha256:8499afd690c437f52301efd2b05b2455da5bd2dfc20332cd697dc9937f808462"

// startDex runs the pinned stock Dex image as a task-owned container:
// read-only, 128 MiB and half a CPU, published only on loopback HTTPS with a
// task-owned certificate, with an LDAP connector to the given slapd. It waits
// until discovery answers and returns the issuer, Dex's certificate (PEM) and
// a transport that trusts both freightctl (apiCA) and Dex.
func startDex(t *testing.T, dir string, apiCA []byte, callback, clientSecret string, ldapPort int, rootPW string) (string, []byte, *http.Transport) {
	t.Helper()
	var err error
	dexDir := filepath.Join(dir, "dex")
	if err = os.Mkdir(dexDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err = secure.DevCertificate(filepath.Join(dexDir, "tls.crt"), filepath.Join(dexDir, "tls.key")); err != nil {
		t.Fatal(err)
	}
	dexPort := freePort(t)
	issuer := fmt.Sprintf("https://127.0.0.1:%d/dex", dexPort)
	// Dex asks slapd on this machine's loopback. Docker on a Mac runs in a
	// machine of its own and has a name for this one; on Linux Dex shares the
	// network of the machine and listens on loopback itself. There a mounted
	// file also keeps its owner, so Dex runs as whoever may read them.
	listen, directory := "0.0.0.0:5556", "host.docker.internal"
	network := []string{"-p", fmt.Sprintf("127.0.0.1:%d:5556", dexPort)}
	if runtime.GOOS == "linux" {
		listen, directory = fmt.Sprintf("127.0.0.1:%d", dexPort), "127.0.0.1"
		network = []string{"--network", "host", "--user", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid())}
	}
	writeFile(t, filepath.Join(dexDir, "config.yaml"), fmt.Sprintf(`issuer: %s
storage:
  type: memory
web:
  https: %s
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
    host: %s:%d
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
`, issuer, listen, clientSecret, callback, directory, ldapPort, rootPW))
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
	arguments := append([]string{"run", "--rm", "--name", name, "--memory", "128m", "--cpus", "0.5", "--read-only", "-v", dexDir + ":/etc/freightctl-dex:ro"}, network...)
	dex := exec.Command("docker", append(arguments, "--entrypoint", "dex", dexImage, "serve", "/etc/freightctl-dex/config.yaml")...)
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
	trusting := &http.Transport{TLSClientConfig: trust}
	probe := &http.Client{Timeout: 5 * time.Second, Transport: trusting.Clone()}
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
	return issuer, dexCA, trusting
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

func TestOIDCSignInThroughStockDexAndOpenLDAP(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Fatal("docker is required for the Dex peer")
	}
	ctx := context.Background()
	service, adminScope, adminCredential, _ := browserAPI(t, time.Minute, custody.ExchangeSettings{MaxLifetime: time.Hour, MaxSenders: 16, MaxOpenViews: 128, MaxEndpoints: 16})
	dir := t.TempDir()
	rootPW, anaPW, benPW := secure.NewID(), secure.NewID(), secure.NewID()
	ldapPort := startSlapd(t, filepath.Join(dir, "ldap-"+secure.NewID()[:8]), rootPW,
		map[string]string{"ana": anaPW, "ben": benPW},
		map[string][]string{"freightctl-operators": {"ana"}, "freightctl-auditors": {"ben"}}, "")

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
		Policy: &store.AccountPolicy{Label: "oidc manager", Root: "/", Permissions: []string{"accounts_manage", "admin", "deliver", "list", "read", "write"}}}); err != nil {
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
	callback := api.URL + oidc.CallbackPath
	issuer, dexCA, trusting := startDex(t, dir, apiCA, callback, clientSecret, ldapPort, rootPW)

	writeFile(t, filepath.Join(dir, "issuer-ca.pem"), string(dexCA))
	const lifetime = 20
	config := fmt.Sprintf(`{"schema_version":1,"tenant":%q,"partner":%q,"issuer":%q,"client_id":"freightctl",
"client_secret_reference":%q,"redirect_url":%q,"issuer_ca_file":%q,"manager_token_reference":%q,"cookie_key_reference":%q,
"extra_scopes":["email","groups","profile"],"account_lifetime_seconds":%d,
"roles":[{"group":"freightctl-operators","permissions":["deliver","list","read","write"],"namespace_root":"/"},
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
		return &http.Client{Jar: jar, Timeout: 15 * time.Second, Transport: trusting.Clone(),
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	plain := &http.Client{Timeout: 10 * time.Second, Transport: trusting.Clone()}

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
	if status != 200 || identity == nil || !slices.Equal(identity.Permissions, []string{"deliver", "list", "read", "write"}) || identity.Actor == "" {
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

	// 5. Signing in again with the same groups renews instead of rotating.
	// The credential behind her browser session is replaced, so the earlier
	// session ends at once, but her authority revision stays: an exchange
	// endpoint registered for her before the sign-in, and an offer waiting
	// there, still apply, and she retrieves the exact bytes from her new
	// session. The database records each renewed-away session as ended, so
	// more sign-ins than the eight-session bound inside one session lifetime
	// all succeed.
	prefix := api.URL + "/v1/tenants/" + adminScope.Tenant + "/partners/" + adminScope.Partner
	asAdmin := func(method, target, key string, body []byte, contentType string) (int, []byte) {
		t.Helper()
		r, _ := http.NewRequest(method, target, bytes.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+string(adminCredential.Bytes))
		if key != "" {
			r.Header.Set("Idempotency-Key", key)
		}
		if contentType != "" {
			r.Header.Set("Content-Type", contentType)
		}
		if contentType == "application/octet-stream" {
			r.Header.Set("X-File-Size", strconv.Itoa(len(body)))
			r.Header.Set("X-Content-SHA256", secure.Digest(body))
		}
		resp, err := plain.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		return resp.StatusCode, b
	}
	asPerson := func(cookie *http.Cookie, path string) (int, []byte) {
		t.Helper()
		r, _ := http.NewRequest(http.MethodGet, prefix+path, nil)
		r.AddCookie(cookie)
		resp, err := plain.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		return resp.StatusCode, b
	}
	participant := func(id *store.Identity) store.ExchangeParticipant {
		return store.ExchangeParticipant{Tenant: id.Tenant, Partner: id.Partner, Actor: id.Actor, AuthorityRevision: id.AuthorityRevision, RootPolicyDigest: id.RootPolicyDigest}
	}
	status, before := currentIdentity(t, plain, api.URL, anaCookie)
	if status != 200 || before == nil || before.Actor != anaActor {
		t.Fatal("ana's first session before her second sign-in:", status)
	}
	sender, err := service.DB.Identity(ctx, adminScope)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(store.ExchangeEndpointCommand{Operation: "create", ID: secure.NewID(),
		Definition: &store.ExchangeEndpointDefinition{Schema: 1, Profile: "custody-https-poll-v1", Recipient: participant(before), Senders: []store.ExchangeParticipant{participant(sender)}}})
	status, b := asAdmin(http.MethodPost, prefix+"/exchange-endpoints/commands", "endpoint-for-ana", raw, "application/json")
	var endpoint store.ExchangeEndpointResult
	if status != 200 || json.Unmarshal(b, &endpoint) != nil {
		t.Fatalf("endpoint registration for ana: %d %.200s", status, b)
	}
	statement := []byte("statement 7 for ana\n")
	status, b = asAdmin(http.MethodPut, prefix+"/namespace/file?path="+url.QueryEscape("/statement-7.txt"), "upload-statement-7", statement, "application/octet-stream")
	var accepted struct {
		File store.File `json:"file"`
	}
	if status/100 != 2 || json.Unmarshal(b, &accepted) != nil {
		t.Fatalf("statement upload: %d %.200s", status, b)
	}
	status, b = asAdmin(http.MethodGet, prefix+"/exchange-sources/"+accepted.File.ID, "", nil, "")
	var source store.ExchangeArtifact
	if status != 200 || json.Unmarshal(b, &source) != nil || source.SHA256 != secure.Digest(statement) {
		t.Fatalf("source review: %d %.200s", status, b)
	}
	raw, _ = json.Marshal(store.ExchangeRequest{Schema: 1, Artifact: source, Endpoint: store.ExchangeEndpointReference{ID: endpoint.Endpoint.ID, Revision: endpoint.Endpoint.Revision, Hash: endpoint.Endpoint.Hash},
		ExpiresAt: time.Now().UTC().Add(10 * time.Minute).Truncate(time.Microsecond), Receipt: "availability-only-v1"})
	status, b = asAdmin(http.MethodPost, prefix+"/exchanges", "offer-statement-7", raw, "application/json")
	var offer store.ArtifactExchangeResult
	if status != 201 || json.Unmarshal(b, &offer) != nil {
		t.Fatalf("offer to ana: %d %.200s", status, b)
	}
	resp, _ = signIn(t, newBrowser(), api.URL, "ana", anaPW)
	resp.Body.Close()
	renewed := sessionCookie(resp)
	if resp.StatusCode != http.StatusSeeOther || renewed == nil {
		t.Fatal("ana's second sign-in:", resp.StatusCode)
	}
	status, after := currentIdentity(t, plain, api.URL, renewed)
	if status != 200 || after == nil || after.Actor != anaActor || after.AuthorityRevision != before.AuthorityRevision {
		t.Fatalf("a sign-in with unchanged groups moved her authority: %d %+v (was %d)", status, after, before.AuthorityRevision)
	}
	if status, _ := currentIdentity(t, plain, api.URL, anaCookie); status != 401 {
		t.Fatal("the session of the replaced credential survived:", status)
	}
	if account, err := service.DB.Account(ctx, adminScope, anaActor); err != nil || !account.Renewable || account.AuthorityRevision != before.AuthorityRevision {
		t.Fatal("ana's account after renewal", err, account)
	}
	var incoming store.ArtifactExchangePage
	status, b = asPerson(renewed, "/exchange-endpoints/"+endpoint.Endpoint.ID+"/incoming")
	if status != 200 || json.Unmarshal(b, &incoming) != nil || len(incoming.Exchanges) != 1 || incoming.Exchanges[0].ID != offer.Exchange.ID {
		t.Fatalf("the offer waiting for her did not survive her sign-in: %d %.200s", status, b)
	}
	if status, got := asPerson(renewed, "/exchanges/"+offer.Exchange.ID+"/file"); status != 200 || !bytes.Equal(got, statement) {
		t.Fatalf("her retrieval of the exact bytes after renewal: %d", status)
	}
	latest := renewed
	for i := 3; i <= 11; i++ {
		resp, _ = signIn(t, newBrowser(), api.URL, "ana", anaPW)
		resp.Body.Close()
		next := sessionCookie(resp)
		if resp.StatusCode != http.StatusSeeOther || next == nil {
			t.Fatalf("sign-in %d inside one session lifetime refused: %d", i, resp.StatusCode)
		}
		if status, _ := currentIdentity(t, plain, api.URL, latest); status != 401 {
			t.Fatalf("the session before sign-in %d survived: %d", i, status)
		}
		latest = next
	}
	if status, last := currentIdentity(t, plain, api.URL, latest); status != 200 || last.AuthorityRevision != before.AuthorityRevision {
		t.Fatal("ana after eleven sign-ins:", status)
	}
	anaCookie = latest

	// 6. Removing ana from the directory group refuses her next sign-in and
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

	// 7. Re-adding ana restores access to the same account under a new
	// authority revision: the removal moved it, so the endpoint registered
	// for her earlier authority no longer applies and discovery gives the
	// ordinary opaque refusal. The account expires on its own after the
	// configured lifetime.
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
	if identity.AuthorityRevision <= before.AuthorityRevision {
		t.Fatal("removal and re-adding kept her earlier authority:", identity.AuthorityRevision)
	}
	resp, err = func() (*http.Response, error) {
		r, _ := http.NewRequest(http.MethodGet, prefix+"/exchange-endpoints/"+endpoint.Endpoint.ID+"/incoming", nil)
		r.AddCookie(restored)
		return plain.Do(r)
	}()
	if err != nil {
		t.Fatal(err)
	}
	if code := errorCode(t, resp); resp.StatusCode != 404 || code != "not_found" {
		t.Fatal("an endpoint for her earlier authority still applies:", resp.StatusCode, code)
	}
	time.Sleep(time.Until(signedIn.Add((lifetime + 2) * time.Second)))
	if status, _ := currentIdentity(t, plain, api.URL, restored); status != 401 {
		t.Fatal("account outlived its lifetime:", status)
	}

	// 8. Ana shares a file. Without the partner's link rule the link stops at
	// her next sign-in. With it the link outlasts that sign-in and the end of
	// its lifetime, until the directory tells freightctl that she has no
	// group any more, which it learns when she tries to sign in.
	enter := func(when string) *http.Cookie {
		t.Helper()
		resp, _ := signIn(t, newBrowser(), api.URL, "ana", anaPW)
		resp.Body.Close()
		cookie := sessionCookie(resp)
		if resp.StatusCode != http.StatusSeeOther || cookie == nil {
			t.Fatal(when, resp.StatusCode)
		}
		signedIn = time.Now()
		return cookie
	}
	cookie := enter("ana signs in to share a file")
	r, _ = http.NewRequest(http.MethodGet, api.URL+"/v1/browser/session", nil)
	r.AddCookie(cookie)
	if resp, err = plain.Do(r); err != nil {
		t.Fatal(err)
	}
	var session struct {
		CSRF string `json:"csrf_token"`
	}
	err = json.NewDecoder(resp.Body).Decode(&session)
	resp.Body.Close()
	if err != nil || session.CSRF == "" {
		t.Fatal("her session", err)
	}
	byAna := func(method, target string, headers map[string]string, body []byte) []byte {
		t.Helper()
		r, _ := http.NewRequest(method, prefix+target, bytes.NewReader(body))
		r.AddCookie(cookie)
		r.Header.Set("Origin", api.URL)
		r.Header.Set("X-CSRF-Token", session.CSRF)
		r.Header.Set("Idempotency-Key", secure.NewID())
		for k, v := range headers {
			r.Header.Set(k, v)
		}
		resp, err := plain.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if resp.StatusCode != 201 {
			t.Fatalf("ana %s %s: %d %.200s", method, target, resp.StatusCode, b)
		}
		return b
	}
	parcel := []byte("a parcel for somebody without an account\n")
	b = byAna(http.MethodPut, "/namespace/file?path="+url.QueryEscape("/parcel.txt"), map[string]string{"Content-Type": "application/octet-stream", "X-File-Size": strconv.Itoa(len(parcel)), "X-Content-SHA256": secure.Digest(parcel)}, parcel)
	if json.Unmarshal(b, &accepted) != nil {
		t.Fatalf("parcel upload: %.200s", b)
	}
	raw, _ = json.Marshal(store.ShareInput{FileID: accepted.File.ID, FileName: "parcel.txt", Recipient: "Acme", ExpiresInSeconds: 3600, MaxDownloads: 9})
	var share store.ShareIssue
	if b = byAna(http.MethodPost, "/shares", map[string]string{"Content-Type": "application/json"}, raw); json.Unmarshal(b, &share) != nil {
		t.Fatalf("share: %.200s", b)
	}
	// open is what the recipient does: the passcode first, then the bytes.
	open := func(when string, works bool) {
		t.Helper()
		body, _ := json.Marshal(map[string]string{"secret": share.Secret, "passcode": share.Passcode})
		resp, err := plain.Post(api.URL+"/v1/shared/"+adminScope.Tenant+"/"+adminScope.Partner+"/"+share.Share.ID+"/retrievals", "application/json", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if !works {
			if code := errorCode(t, resp); resp.StatusCode != 410 || code != "share_unavailable" {
				t.Fatalf("%s: the link still answers %d %s", when, resp.StatusCode, code)
			}
			return
		}
		var admitted ShareAdmission
		err = json.NewDecoder(resp.Body).Decode(&admitted)
		resp.Body.Close()
		if resp.StatusCode/100 != 2 || err != nil {
			t.Fatalf("%s: the link answers %d", when, resp.StatusCode)
		}
		r, _ := http.NewRequest(http.MethodGet, api.URL+admitted.Download, nil)
		r.Header.Set(shareSecretHeader, share.Secret)
		if resp, err = plain.Do(r); err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || err != nil || !bytes.Equal(got, parcel) {
			t.Fatalf("%s: the download answers %d with %d bytes: %v", when, resp.StatusCode, len(got), err)
		}
	}
	open("right after sharing", true)
	enter("ana's next sign-in")
	open("after her next sign-in, no rule", false)
	if status, b = asAdmin(http.MethodPut, prefix+"/link-grace", "", []byte(`{"grace_days":1,"expected_revision":0}`), "application/json"); status != 200 {
		t.Fatalf("the link rule: %d %.200s", status, b)
	}
	open("after her next sign-in, one day", true)
	cookie = enter("ana signs in once more")
	time.Sleep(time.Until(signedIn.Add((lifetime + 2) * time.Second)))
	if status, _ := currentIdentity(t, plain, api.URL, cookie); status != 401 {
		t.Fatal("the rule kept ana herself signed in:", status)
	}
	open("after her sign-in ran out, one day", true)
	ldapModify(t, ldapPort, rootPW, "dn: cn=freightctl-operators,ou=groups,dc=freightctl,dc=test\nchangetype: modify\ndelete: member\nmember: uid=ana,ou=people,dc=freightctl,dc=test\n-\n")
	open("before freightctl hears of the removal", true)
	resp, _ = signIn(t, newBrowser(), api.URL, "ana", anaPW)
	if code := errorCode(t, resp); resp.StatusCode != 403 || code != "oidc_no_delegated_role" {
		t.Fatal("ana after her second removal:", resp.StatusCode, code)
	}
	open("after she was refused", false)
	ldapModify(t, ldapPort, rootPW, "dn: cn=freightctl-operators,ou=groups,dc=freightctl,dc=test\nchangetype: modify\nadd: member\nmember: uid=ana,ou=people,dc=freightctl,dc=test\n-\n")
	enter("ana is back")
	open("after she came back", false)
}
