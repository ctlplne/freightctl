//go:build integration && radiuspeer && (linux || darwin)

package api

import (
	"context"
	"encoding/hex"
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
	"syscall"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/radius"
	"github.com/ctlplne/freightctl/internal/store"
)

// I-RADIUS against an independent server: stock FreeRADIUS 3.2 as a RadSec
// (RADIUS over TLS, RFC 6614) server on loopback. Its own policy asks for the
// password, then answers with an Access-Challenge for a TOTP code (its rlm_totp
// module), keeps the challenge State single-use in its cache module, and
// sends Class attributes on Access-Accept. Certificates come from stock
// OpenSSL. freightctl only sees RADIUS packets inside TLS 1.3.

type radiusUser struct {
	password string
	seed     []byte
	class    string
}

type radiusPeer struct {
	dir, binary, port, port12 string
	cmd                       *exec.Cmd
}

func radiusOpenSSL(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("openssl", args...)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("openssl %v: %v\n%s", args, err, out)
	}
}

// radiusPKI makes a CA (name), and certificates it signs for the server
// and the client, with stock OpenSSL.
func radiusPKI(t *testing.T, dir, name string, server, client bool) {
	t.Helper()
	radiusOpenSSL(t, dir, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", name+"-ca.key", "-out", name+"-ca.pem",
		"-days", "2", "-subj", "/CN=freightctl "+name+" RADIUS CA", "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign")
	for _, role := range []string{"server", "client"} {
		if (role == "server" && !server) || (role == "client" && !client) {
			continue
		}
		radiusOpenSSL(t, dir, "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", name+"-"+role+".key", "-out", name+"-"+role+".csr", "-subj", "/CN="+role+".radius.freightctl.test")
		ext := "extendedKeyUsage=clientAuth\n"
		if role == "server" {
			ext = "subjectAltName=DNS:radius.freightctl.test\nextendedKeyUsage=serverAuth\n"
		}
		writeFile(t, filepath.Join(dir, name+"-"+role+".ext"), ext)
		radiusOpenSSL(t, dir, "x509", "-req", "-in", name+"-"+role+".csr", "-CA", name+"-ca.pem", "-CAkey", name+"-ca.key", "-CAcreateserial",
			"-out", name+"-"+role+".pem", "-days", "2", "-extfile", name+"-"+role+".ext")
		if err := os.Chmod(filepath.Join(dir, name+"-"+role+".key"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func radiusUsers(users map[string]radiusUser) string {
	var b strings.Builder
	for _, name := range slices.Sorted(func(yield func(string) bool) {
		for k := range users {
			if !yield(k) {
				return
			}
		}
	}) {
		u := users[name]
		fmt.Fprintf(&b, "%s\tCleartext-Password := %q, TOTP-Key := 0x%s\n", name, u.password, hex.EncodeToString(u.seed))
		if u.class != "" {
			fmt.Fprintf(&b, "\tClass := %q\n", u.class)
		}
		b.WriteString("\n")
	}
	return b.String()
}

// radiusConf is the whole server: RadSec listeners (TLS 1.3, and a
// TLS 1.2-only one), client certificates required, Message-Authenticator
// required, and the password-then-code policy.
// radiusInstall finds stock FreeRADIUS: Homebrew installs radiusd with its
// modules in lib, Debian and Ubuntu install freeradius with them in
// lib/freeradius (or an architecture directory).
func radiusInstall(t *testing.T) (binary, libdir, dictdir string) {
	t.Helper()
	for _, name := range []string{"radiusd", "freeradius"} {
		if path, err := exec.LookPath(name); err == nil {
			binary = path
			break
		}
	}
	if binary == "" {
		t.Fatal("stock FreeRADIUS (radiusd or freeradius) is required")
	}
	real, err := filepath.EvalSymlinks(binary)
	if err != nil {
		t.Fatal(err)
	}
	prefix := filepath.Dir(filepath.Dir(real))
	dictdir = filepath.Join(prefix, "share", "freeradius")
	candidates := []string{filepath.Join(prefix, "lib", "freeradius"), filepath.Join(prefix, "lib")}
	arch, _ := filepath.Glob(filepath.Join(prefix, "lib", "*", "freeradius"))
	for _, dir := range append(candidates, arch...) {
		if found, _ := filepath.Glob(filepath.Join(dir, "rlm_totp.*")); len(found) > 0 {
			return binary, dir, dictdir
		}
	}
	t.Fatal("FreeRADIUS modules (rlm_totp) not found under", prefix)
	return
}

func radiusConf(libdir, dictdir, dir, port, port12 string) string {
	listen := func(port, version string) string {
		return fmt.Sprintf(`listen {
	ipaddr = 127.0.0.1
	port = %s
	type = auth
	proto = tcp
	clients = radsec
	virtual_server = default
	tls {
		private_key_file = ${certdir}/service-server.key
		certificate_file = ${certdir}/service-server.pem
		ca_file = ${cadir}/service-ca.pem
		tls_min_version = "%s"
		tls_max_version = "%s"
		require_client_cert = yes
		cache {
			enable = no
		}
		verify {
		}
	}
}
`, port, version, version)
	}
	return fmt.Sprintf(`prefix = %[1]s
exec_prefix = ${prefix}
sysconfdir = %[1]s
localstatedir = %[1]s
sbindir = ${exec_prefix}/sbin
logdir = %[1]s/log
raddbdir = %[1]s
radacctdir = %[1]s/log
name = radiusd
confdir = ${raddbdir}
modconfdir = ${confdir}/mods-config
certdir = %[1]s/tls
cadir = %[1]s/tls
run_dir = %[1]s/run
db_dir = %[1]s
libdir = %[4]s
dictdir = %[5]s
pidfile = ${run_dir}/radiusd.pid
max_request_time = 10
cleanup_delay = 2
max_requests = 64
hostname_lookups = no
log {
	destination = files
	file = ${logdir}/radius.log
	auth = yes
}
security {
	allow_core_dumps = no
	max_attributes = 200
	reject_delay = 0
	status_server = no
	require_message_authenticator = yes
	limit_proxy_state = yes
}
thread pool {
	start_servers = 2
	max_servers = 4
	min_spare_servers = 1
	max_spare_servers = 2
	max_requests_per_server = 0
}
modules {
	expr {
	}
	always handled {
		rcode = handled
	}
	always reject {
		rcode = reject
	}
	pap {
		normalise = yes
	}
	files {
		filename = ${raddbdir}/users
	}
	totp {
		time_step = 30
		otp_length = 6
		lookback_steps = 1
		lookforward_steps = 0
		lookback_interval = 30
	}
	cache mfa {
		driver = "rlm_cache_rbtree"
		key = "%%{%%{reply:State}:-%%{request:State}}"
		ttl = 120
		update {
			&control:Tmp-String-1 := &request:User-Name
		}
	}
}
%[2]s%[3]sclients radsec {
	client freightctl {
		ipaddr = 127.0.0.1
		proto = tls
		secret = radsec
	}
}
server default {
	authorize {
		if (&State) {
			update control {
				&Cache-Read-Only := yes
			}
			mfa
			if (!&control:Tmp-String-1 || &control:Tmp-String-1 != &User-Name) {
				reject
			}
			update control {
				&Cache-TTL := 0
				&Cache-Read-Only !* ANY
			}
			mfa
			files
			update request {
				&TOTP-Password := &User-Password
			}
			update control {
				&Auth-Type := TOTP-STEP
			}
		}
		else {
			files
			pap
		}
	}
	authenticate {
		Auth-Type PAP {
			pap
			update reply {
				&Class !* ANY
				&State := "%%{randstr:hhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhh}"
				&Reply-Message := "Enter the 6-digit code from your authenticator app"
			}
			mfa
			update control {
				&Response-Packet-Type := Access-Challenge
			}
			handled
		}
		Auth-Type TOTP-STEP {
			totp
		}
	}
}
`, dir, listen(port, "1.3"), listen(port12, "1.2"), libdir, dictdir)
}

func (p *radiusPeer) start(t *testing.T, users map[string]radiusUser) {
	t.Helper()
	writeFile(t, filepath.Join(p.dir, "users"), radiusUsers(users))
	log, err := os.Create(filepath.Join(p.dir, "log", "radiusd.out"))
	if err != nil {
		t.Fatal(err)
	}
	// -f stays in the foreground; threads must stay on for TLS listeners.
	p.cmd = exec.Command(p.binary, "-f", "-d", p.dir, "-n", "radiusd", "-l", "stdout")
	p.cmd.Stdout, p.cmd.Stderr = log, log
	p.cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err = p.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 100; i++ {
		if c, err := net.DialTimeout("tcp", "127.0.0.1:"+p.port, time.Second); err == nil {
			c.Close()
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	out, _ := os.ReadFile(filepath.Join(p.dir, "log", "radiusd.out"))
	t.Fatalf("radiusd did not listen:\n%.4000s", out)
}

func (p *radiusPeer) stop() {
	if p.cmd != nil {
		_ = syscall.Kill(-p.cmd.Process.Pid, syscall.SIGKILL)
		_ = p.cmd.Wait()
		p.cmd = nil
	}
}

func startRADIUS(t *testing.T, users map[string]radiusUser) *radiusPeer {
	t.Helper()
	dir, err := os.MkdirTemp("", "fc-radius-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	for _, sub := range []string{"tls", "log", "run", "mods-config"} {
		if err = os.MkdirAll(filepath.Join(dir, sub), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err = os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	radiusPKI(t, filepath.Join(dir, "tls"), "service", true, true)
	radiusPKI(t, filepath.Join(dir, "tls"), "stranger", true, true)
	binary, libdir, dictdir := radiusInstall(t)
	p := &radiusPeer{dir: dir, binary: binary, port: fmt.Sprint(freePort(t)), port12: fmt.Sprint(freePort(t))}
	writeFile(t, filepath.Join(dir, "radiusd.conf"), radiusConf(libdir, dictdir, dir, p.port, p.port12))
	writeFile(t, filepath.Join(dir, "dictionary"), "")
	p.start(t, users)
	t.Cleanup(func() {
		p.stop()
		if t.Failed() {
			b, _ := os.ReadFile(filepath.Join(dir, "log", "radiusd.out"))
			t.Logf("radiusd output (last 6000 bytes):\n%s", b[max(0, len(b)-6000):])
		}
	})
	return p
}

type radiusAttempt struct {
	status    int
	code      string
	cookie    *http.Cookie
	body      map[string]any
	challenge string
}

func radiusPost(t *testing.T, server *httptest.Server, origin, path string, fields map[string]string) radiusAttempt {
	t.Helper()
	body, _ := json.Marshal(fields)
	r, _ := http.NewRequest(http.MethodPost, server.URL+path, strings.NewReader(string(body)))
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
	a := radiusAttempt{status: resp.StatusCode, cookie: sessionCookie(resp), body: map[string]any{}}
	_ = json.Unmarshal(raw, &a.body)
	a.code, _ = a.body["error"].(string)
	a.challenge, _ = a.body["challenge"].(string)
	return a
}

func totpNow(seed []byte) string { return secure.TOTPCodeForTest(seed, secure.TOTPStep(time.Now())) }

func wrongCode(code string) string {
	b := []byte(code)
	b[0] = '0' + (b[0]-'0'+1)%10
	return string(b)
}

func TestRADIUSSignInStockFreeRADIUSRadSecWithTOTPChallenge(t *testing.T) {
	ctx := context.Background()
	service, adminScope, _, _ := browserAPI(t, time.Minute)
	seed := func() []byte { b, _ := secure.RADIUSRandom(20); return b }
	users := map[string]radiusUser{
		"ana":  {secure.NewID(), seed(), "freightctl-operators"},
		"ben":  {secure.NewID(), seed(), "freightctl-auditors"},
		"dave": {secure.NewID(), seed(), "freightctl-operators"},
		"erin": {secure.NewID(), seed(), "freightctl-operators"},
	}
	p := startRADIUS(t, users)
	dir := t.TempDir()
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
	if _, err = service.DB.ChangeAccount(ctx, adminScope, "create-radius-manager", store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: managerHash,
		Policy: &store.AccountPolicy{Label: "radius manager", Root: "/", Permissions: []string{"accounts_manage", "admin", "list", "read", "write"}}}); err != nil {
		t.Fatal(err)
	}
	tlsDir := filepath.Join(p.dir, "tls")
	const lifetime = 20
	configure := func(port, ca, client string) *radius.Authenticator {
		t.Helper()
		config := fmt.Sprintf(`{"schema_version":1,"tenant":%q,"partner":%q,"address":"127.0.0.1:%s","server_name":"radius.freightctl.test",
"ca_file":%q,"client_certificate_file":%q,"client_key_reference":%q,"manager_token_reference":%q,"account_lifetime_seconds":%d,
"roles":[{"group":"freightctl-operators","permissions":["list","read","write"],"namespace_root":"/"},
{"group":"freightctl-auditors","permissions":["audit_read","read"],"namespace_root":"/"}]}`,
			adminScope.Tenant, adminScope.Partner, port, filepath.Join(tlsDir, ca+"-ca.pem"), filepath.Join(tlsDir, client+"-client.pem"),
			filepath.Join(tlsDir, client+"-client.key"), managerPath, lifetime)
		cfg, err := radius.ParseConfig(strings.NewReader(config))
		if err != nil {
			t.Fatal(err)
		}
		a, err := radius.New(cfg, service.DB)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	serve := func(a *radius.Authenticator) (*httptest.Server, string) {
		server := httptest.NewTLSServer(NewWithOptions(service, &audit.Service{DB: service.DB}, Options{BrowserSessionLifetime: time.Minute, RADIUS: a}))
		t.Cleanup(server.Close)
		server.Client().Timeout = 30 * time.Second
		return server, "https://" + strings.TrimPrefix(server.URL, "https://")
	}
	server, origin := serve(configure(p.port, "service", "service"))
	signIn := func(name, password string) radiusAttempt {
		return radiusPost(t, server, origin, radius.SignInPath, map[string]string{"username": name, "password": password})
	}
	answer := func(token, response string) radiusAttempt {
		return radiusPost(t, server, origin, radius.ChallengePath, map[string]string{"challenge": token, "response": response})
	}
	full := func(name string) radiusAttempt {
		t.Helper()
		first := signIn(name, users[name].password)
		if first.status != 200 || first.challenge == "" || first.cookie != nil {
			t.Fatalf("%s password step: %d %s %v", name, first.status, first.code, first.body)
		}
		return answer(first.challenge, totpNow(users[name].seed))
	}

	// 1. The password alone earns only the server's question; the code
	// then gives a Strict session with exactly the delegated permissions.
	first := signIn("ana", users["ana"].password)
	if first.status != 200 || len(first.challenge) != 64 || first.cookie != nil || first.body["prompt"] != "Enter the 6-digit code from your authenticator app" {
		t.Fatalf("ana password step: %d %s %v", first.status, first.code, first.body)
	}
	anaStep := secure.TOTPStep(time.Now())
	ana := answer(first.challenge, secure.TOTPCodeForTest(users["ana"].seed, anaStep))
	if ana.status != 200 || ana.cookie == nil || !ana.cookie.Secure || !ana.cookie.HttpOnly || ana.cookie.SameSite != http.SameSiteStrictMode || ana.body["csrf_token"] == "" {
		t.Fatalf("ana code step: %d %s %v", ana.status, ana.code, ana.body)
	}
	status, identity := currentIdentity(t, server.Client(), server.URL, ana.cookie)
	if status != 200 || !slices.Equal(identity.Permissions, []string{"list", "read", "write"}) {
		t.Fatalf("ana identity: %d %+v", status, identity)
	}
	anaActor := identity.Actor
	// The same challenge token cannot be answered twice.
	if a := answer(first.challenge, totpNow(users["ana"].seed)); a.status != 401 || a.code != "radius_challenge_unknown" || a.cookie != nil {
		t.Fatal("challenge replay:", a.status, a.code)
	}
	erin := full("erin")
	erinSignedIn := time.Now()
	if erin.status != 200 || erin.cookie == nil {
		t.Fatal("erin:", erin.status, erin.code)
	}

	// 2. A wrong password, an unknown user, another user's password and a
	// wrong code are all the server's Access-Reject, answered alike.
	wrong := signIn("ben", users["ben"].password)
	for name, a := range map[string]radiusAttempt{
		"wrong password": signIn("ben", users["ben"].password+"x"),
		"unknown user":   signIn("nobody", "x"),
		"other user's":   signIn("ben", users["ana"].password),
		"wrong code":     answer(wrong.challenge, wrongCode(totpNow(users["ben"].seed))),
	} {
		if a.status != 401 || a.code != "radius_credentials_invalid" || a.cookie != nil {
			t.Fatal(name, a.status, a.code)
		}
	}
	for name, a := range map[string]radiusAttempt{
		"odd username":   signIn("*", "x"),
		"empty password": signIn("ana", ""),
		"empty code":     answer(strings.Repeat("a", 64), ""),
	} {
		if a.status != 400 || a.code != "invalid_radius_sign_in_request" {
			t.Fatal(name, a.status, a.code)
		}
	}
	for name, o := range map[string]string{"no origin": "", "other origin": "https://evil.example"} {
		if a := radiusPost(t, server, o, radius.SignInPath, map[string]string{"username": "ana", "password": users["ana"].password}); a.status != 403 || a.code != "browser_origin_denied" {
			t.Fatal(name, a.status, a.code)
		}
	}

	// 3. Repeated rejections lock that username, without locking others.
	for i := 0; i < 5; i++ {
		if a := signIn("dave", "wrong"); a.status != 401 {
			t.Fatal("dave guess", i, a.status, a.code)
		}
	}
	if a := signIn("dave", users["dave"].password); a.status != 429 || a.code != "radius_sign_in_throttled" {
		t.Fatal("dave after guesses:", a.status, a.code)
	}

	// 4. Ben's Class delegates audit_read, which the manager lacks.
	if a := full("ben"); a.status != 403 || a.code != "permission_denied" || a.cookie != nil {
		t.Fatal("ben over-delegation:", a.status, a.code)
	}

	// 5. Signing in again (password and code) with the same Class renews:
	// the session of the replaced credential ends, but ana keeps her
	// authority revision, so records bound to it still apply. Stock rlm_totp
	// refuses a code it has already accepted, so the second sign-in answers
	// with one it has not: the previous step's code (the server looks back
	// one step) while ana's first step is still current, otherwise the
	// current code. A step boundary less than two seconds away is waited out
	// first, so the choice cannot go stale in flight.
	if next := time.Unix((secure.TOTPStep(time.Now())+1)*secure.TOTPPeriod, 0); time.Until(next) < 2*time.Second {
		time.Sleep(time.Until(next) + 100*time.Millisecond)
	}
	step := secure.TOTPStep(time.Now())
	if step == anaStep {
		step--
	}
	second := signIn("ana", users["ana"].password)
	if second.status != 200 || second.challenge == "" || second.cookie != nil {
		t.Fatalf("ana's second password step: %d %s", second.status, second.code)
	}
	again := answer(second.challenge, secure.TOTPCodeForTest(users["ana"].seed, step))
	if again.status != 200 || again.cookie == nil {
		t.Fatal("ana's second sign-in:", again.status, again.code)
	}
	if status, renewed := currentIdentity(t, server.Client(), server.URL, again.cookie); status != 200 || renewed.Actor != anaActor || renewed.AuthorityRevision != identity.AuthorityRevision {
		t.Fatalf("a sign-in with an unchanged Class moved her authority: %d %+v (was %d)", status, renewed, identity.AuthorityRevision)
	}
	if status, _ := currentIdentity(t, server.Client(), server.URL, ana.cookie); status != 401 {
		t.Fatal("the session of the replaced credential survived:", status)
	}
	ana = again

	// 6. The transport is pinned both ways: a server only reachable with
	// TLS 1.2, a server certificate from a CA freightctl does not pin, and a
	// client certificate the server does not trust are all unavailable,
	// before any password is sent. Two controls keep these refusals honest:
	// stock openssl completes a TLS 1.2 handshake with the 1.2-only listener
	// (so it is alive and only freightctl's floor refuses it), and a second,
	// correctly configured authenticator gets the code question right after.
	probe := exec.Command("openssl", "s_client", "-connect", "127.0.0.1:"+p.port12, "-tls1_2", "-servername", "radius.freightctl.test",
		"-CAfile", filepath.Join(tlsDir, "service-ca.pem"), "-cert", filepath.Join(tlsDir, "service-client.pem"),
		"-key", filepath.Join(tlsDir, "service-client.key"), "-verify_return_error", "-brief")
	probe.Stdin = strings.NewReader("")
	if out, err := probe.CombinedOutput(); err != nil || !strings.Contains(string(out), "TLSv1.2") {
		t.Fatalf("the TLS 1.2-only listener did not complete a stock handshake: %v\n%s", err, out)
	}
	for name, a := range map[string]*radius.Authenticator{
		"tls 1.2 only":     configure(p.port12, "service", "service"),
		"unpinned server":  configure(p.port, "stranger", "service"),
		"untrusted client": configure(p.port, "service", "stranger"),
	} {
		other, otherOrigin := serve(a)
		got := radiusPost(t, other, otherOrigin, radius.SignInPath, map[string]string{"username": "erin", "password": users["erin"].password})
		if got.status != 502 || got.code != "radius_server_unavailable" {
			t.Fatal(name, got.status, got.code)
		}
	}
	control, controlOrigin := serve(configure(p.port, "service", "service"))
	if got := radiusPost(t, control, controlOrigin, radius.SignInPath, map[string]string{"username": "erin", "password": users["erin"].password}); got.status != 200 || got.challenge == "" {
		t.Fatal("control authenticator:", got.status, got.code)
	}

	// 7. Removing the Class refuses the next sign-in and ends the open
	// session; an operator's revocation then outlasts restoring it.
	p.stop()
	if a := signIn("erin", users["erin"].password); a.status != 502 || a.code != "radius_server_unavailable" {
		t.Fatal("server down:", a.status, a.code)
	}
	stripped := map[string]radiusUser{}
	for k, v := range users {
		stripped[k] = v
	}
	ana2 := stripped["ana"]
	ana2.class = ""
	stripped["ana"] = ana2
	p.start(t, stripped)
	if a := full("ana"); a.status != 403 || a.code != "radius_no_delegated_role" {
		t.Fatal("ana after removal:", a.status, a.code)
	}
	if status, _ := currentIdentity(t, server.Client(), server.URL, ana.cookie); status != 401 {
		t.Fatal("ana's session survived Class removal:", status)
	}
	account, err := service.DB.Account(ctx, adminScope, anaActor)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = service.DB.ChangeAccount(ctx, adminScope, "revoke-ana", store.AccountCommand{Operation: "revoke", ID: anaActor, ExpectedRevision: account.Revision}); err != nil {
		t.Fatal(err)
	}
	p.stop()
	p.start(t, users)
	if a := full("ana"); a.status != 403 || a.code != "account_revoked" || a.cookie != nil {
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

	// 9. freightctl reuses at most four RadSec connections, so a long run of
	// sign-in steps never meets the server's per-client connection cap.
	for i := 0; i < 20; i++ {
		if a := signIn(fmt.Sprintf("burst%d", i), "x"); a.status != 401 {
			t.Fatal("burst", i, a.status, a.code)
		}
	}
	if a := full("ben"); a.code != "permission_denied" {
		t.Fatal("after the burst:", a.status, a.code)
	}
	out, err := os.ReadFile(filepath.Join(p.dir, "log", "radiusd.out"))
	if err != nil || strings.Contains(string(out), "max_connections") {
		t.Fatal("radiusd refused connections over its per-client cap:", err)
	}
}
