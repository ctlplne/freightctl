//go:build integration

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
)

// narrowListener gives each connection a small buffer to send from. Linux
// lets it grow to megabytes otherwise, so that a whole page fits in and the
// server never notices that nobody reads it.
type narrowListener struct{ net.Listener }

func (l narrowListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		err = c.(*net.TCPConn).SetWriteBuffer(16 << 10)
	}
	return c, err
}

// crowdServer is the ordinary server with its own limit, plus a client whose
// connections take in very little at a time, so an answer nobody reads soon
// stops the server's writing.
func crowdServer(t *testing.T, service *custody.Service, o Options) (*Server, *httptest.Server, *http.Client) {
	t.Helper()
	o.BrowserSessionLifetime = time.Minute
	s, handler := newServer(service, nil, o)
	server := httptest.NewUnstartedServer(handler)
	server.Listener = narrowListener{server.Listener}
	server.StartTLS()
	t.Cleanup(server.Close)
	narrow := server.Client().Transport.(*http.Transport).Clone()
	narrow.DisableKeepAlives = true
	narrow.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		c, err := (&net.Dialer{}).DialContext(ctx, network, address)
		if err == nil {
			err = c.(*net.TCPConn).SetReadBuffer(4 << 10)
		}
		return c, err
	}
	return s, server, &http.Client{Transport: narrow}
}

// Slow clients of every kind cost only themselves. Twelve at a time, more
// than the server works on at once, send a byte and stop, trickle files,
// pieces and form uploads in, or stop reading what they asked for. Some of
// them have no account at all. Meanwhile the health check, a signed-in
// account, another tenant's upload and a guest are all served at once, and
// the slow ones still finish when their line wakes up.
func TestACrowdOfSlowClientsHoldsUpNobody(t *testing.T) {
	service, scope, credential, _, references := browserAPIWithReferences(t, time.Minute)
	service.MaxFile, service.MaxStored = 64<<20, 1<<30
	s, server, narrow := crowdServer(t, service, Options{})
	ctx := t.Context()
	base := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	bearer := map[string]string{"Authorization": "Bearer " + string(credential.Bytes)}
	with := func(extra ...string) map[string]string {
		h := map[string]string{}
		for k, v := range bearer {
			h[k] = v
		}
		for i := 0; i < len(extra); i += 2 {
			h[extra[i]] = extra[i+1]
		}
		return h
	}
	const crowd = 12
	content := make([]byte, 24<<20)
	secure.FillRandom(content)
	big, _, err := service.Accept(ctx, scope, "crowd-source", int64(len(content)), secure.Digest(content), bytes.NewReader(content))
	if err != nil {
		t.Fatal(err)
	}
	piece := content[:512<<10]
	declared := func(data []byte) []string {
		return []string{"X-File-Size", strconv.Itoa(len(data)), "X-Content-SHA256", secure.Digest(data)}
	}

	// Another tenant with its own account, and a guest with a link.
	token := t.TempDir() + "/other.token"
	if err = secure.WriteToken(token); err != nil {
		t.Fatal(err)
	}
	other := store.Scope{Tenant: secure.NewID(), Partner: secure.NewID()}
	if err = store.Provision(ctx, references.Admin, other.Tenant, other.Partner, token); err != nil {
		t.Fatal(err)
	}
	secret, err := secure.ReadSecret(token, 64)
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Close()
	share := func(key string) store.ShareIssue {
		t.Helper()
		body, _ := json.Marshal(store.ShareInput{FileID: big.ID, FileName: "estate.bin", Recipient: "Acme receiving desk", ExpiresInSeconds: 3600, MaxDownloads: 20})
		_, raw := exchangeAPIRequest(t, server, "POST", base+"/shares", nil, with("Idempotency-Key", key, "Content-Type", "application/json"), body, 201)
		var v store.ShareIssue
		if err := json.Unmarshal(raw, &v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	admit := func(v store.ShareIssue) string {
		t.Helper()
		body, _ := json.Marshal(shareAdmissionRequest{Secret: v.Secret, Passcode: v.Passcode})
		_, raw := exchangeAPIRequest(t, server, "POST", "/v1/shared/"+scope.Tenant+"/"+scope.Partner+"/"+v.Share.ID+"/retrievals", nil, map[string]string{"Content-Type": "application/json"}, body, 200)
		var a ShareAdmission
		if err := json.Unmarshal(raw, &a); err != nil {
			t.Fatal(err)
		}
		return a.Download
	}
	guestLink, slowLink := share("crowd-guest"), share("crowd-slow")

	n := 0
	others := func(t *testing.T) {
		t.Helper()
		n++
		note := []byte("delivery note " + strconv.Itoa(n))
		body, _ := json.Marshal(shareAdmissionRequest{Secret: guestLink.Secret, Passcode: guestLink.Passcode})
		for _, x := range []struct {
			who, method, path string
			headers           map[string]string
			body              []byte
			want              int
		}{
			{"the health check", "GET", "/healthz", nil, nil, 200},
			{"the readiness check", "GET", "/readyz", nil, nil, 200},
			{"a signed-in account", "GET", base + "/identity", bearer, nil, 200},
			{"another tenant's upload", "POST", "/v1/tenants/" + other.Tenant + "/partners/" + other.Partner + "/files",
				map[string]string{"Authorization": "Bearer " + string(secret.Bytes), "Idempotency-Key": "note-" + strconv.Itoa(n), "X-File-Size": strconv.Itoa(len(note)), "X-Content-SHA256": secure.Digest(note)}, note, 201},
			{"a guest with a link", "POST", "/v1/shared/" + scope.Tenant + "/" + scope.Partner + "/" + guestLink.Share.ID + "/retrievals", map[string]string{"Content-Type": "application/json"}, body, 200},
		} {
			began := time.Now()
			r, _ := http.NewRequestWithContext(ctx, x.method, server.URL+x.path, bytes.NewReader(x.body))
			for k, v := range x.headers {
				r.Header.Set(k, v)
			}
			resp, err := server.Client().Do(r)
			if err != nil {
				t.Fatalf("%s: %v", x.who, err)
			}
			answer, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
			resp.Body.Close()
			if took := time.Since(began); resp.StatusCode != x.want || took > 4*time.Second {
				t.Fatalf("%s was held up: %d after %v: %s", x.who, resp.StatusCode, took.Round(time.Millisecond), answer)
			}
		}
	}
	others(t)

	type slow struct {
		method, path string
		headers      map[string]string
		first, rest  []byte // rest is nil when the client never finishes
		want         int
	}
	ticket := func(kind string) string {
		t.Helper()
		body, _ := json.Marshal(custody.CreateUpload{Path: "/" + kind + ".bin", Size: int64(len(piece)), SHA256: secure.Digest(piece)})
		_, raw := exchangeAPIRequest(t, server, "POST", base+"/uploads", nil, with("Idempotency-Key", "ticket-"+kind, "Content-Type", "application/json"), body, 201)
		var u custody.UploadResult
		if err := json.Unmarshal(raw, &u); err != nil || u.Upload.ID == "" {
			t.Fatalf("ticket: %v %s", err, raw)
		}
		return u.Upload.ID
	}
	for _, kind := range []struct {
		name    string
		clients int
		make    func(i int) slow
	}{
		{"strangers who send one byte of a sign-in", crowd, func(int) slow {
			return slow{method: "POST", path: "/v1/tenants/x/partners/y/browser-session", headers: map[string]string{"Authorization": "Bearer nonsense"}, first: []byte("{")}
		}},
		{"files that trickle in", crowd, func(i int) slow {
			return slow{method: "POST", path: base + "/files", headers: with(append(declared(piece), "Idempotency-Key", "slow-"+strconv.Itoa(i))...), first: piece[:1000], rest: piece[1000:], want: 201}
		}},
		{"files at a path that trickle in", crowd, func(i int) slow {
			return slow{method: "PUT", path: base + "/namespace/file?path=/slow-" + strconv.Itoa(i) + ".bin", headers: with(append(declared(piece), "Idempotency-Key", "path-"+strconv.Itoa(i))...), first: piece[:1000], rest: piece[1000:], want: 201}
		}},
		{"pieces of resumable uploads", uploadLanesPerCredential, func(i int) slow {
			return slow{method: "PATCH", path: base + "/uploads/" + ticket("piece-"+strconv.Itoa(i)), headers: with(append(declared(piece), "Idempotency-Key", "p-"+strconv.Itoa(i), "Upload-Offset", "0")...), first: piece[:1000], rest: piece[1000:], want: 200}
		}},
		{"pieces sent with tus", uploadLanesPerCredential, func(i int) slow {
			return slow{method: "PATCH", path: base + "/tus/uploads/" + ticket("tus-"+strconv.Itoa(i)), headers: with("Tus-Resumable", "1.0.0", "Upload-Offset", "0", "Content-Type", "application/offset+octet-stream"), first: piece[:1000], rest: piece[1000:], want: 204}
		}},
		{"downloads nobody reads", crowd, func(int) slow {
			return slow{method: "GET", path: base + "/files/" + big.ID, headers: bearer, want: 200}
		}},
		{"guests who stop reading", crowd, func(int) slow {
			return slow{method: "GET", path: admit(slowLink), headers: map[string]string{shareSecretHeader: slowLink.Secret}, want: 200}
		}},
		{"strangers who stop reading the page", crowd, func(int) slow { return slow{method: "GET", path: "/assets/app.js", want: 200} }},
	} {
		t.Run(kind.name, func(t *testing.T) {
			ctx, leave := context.WithCancel(t.Context())
			defer leave()
			type client struct {
				finish func()
				done   chan string
			}
			var clients []client
			for i := range kind.clients {
				x := kind.make(i)
				var body io.Reader
				var finish func()
				if x.first != nil {
					reader, writer := io.Pipe()
					body = reader
					go func() { _, _ = writer.Write(x.first) }()
					if x.rest != nil {
						finish = func() { _, _ = writer.Write(x.rest); writer.Close() }
					}
				}
				r, err := http.NewRequestWithContext(ctx, x.method, server.URL+x.path, body)
				if err != nil {
					t.Fatal(err)
				}
				if x.first != nil {
					r.ContentLength = int64(max(len(x.first)+len(x.rest), 100))
				}
				for k, v := range x.headers {
					r.Header.Set(k, v)
				}
				done := make(chan string, 1)
				go func() {
					resp, err := narrow.Do(r)
					if err != nil {
						done <- "no answer: " + err.Error()
						return
					}
					if x.first == nil { // read nothing more until everybody else was served
						<-ctx.Done()
					}
					answer, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<10))
					resp.Body.Close()
					if resp.StatusCode != x.want {
						done <- strconv.Itoa(resp.StatusCode) + " " + string(answer)
						return
					}
					done <- ""
				}()
				clients = append(clients, client{finish, done})
			}
			settled := func() bool { return s.door.Inside() == kind.clients && len(s.turns) == 0 && len(s.guestTurns) == 0 }
			for deadline := time.Now().Add(20 * time.Second); !settled(); time.Sleep(10 * time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatalf("%d slow clients inside, %d of them holding a turn", s.door.Inside(), len(s.turns))
				}
			}
			others(t)
			if s.door.Inside() != kind.clients {
				t.Fatalf("%d of %d slow clients were still there", s.door.Inside(), kind.clients)
			}
			for i, c := range clients {
				if c.finish != nil {
					c.finish()
					if problem := <-c.done; problem != "" {
						t.Fatalf("slow client %d did not finish: %s", i, problem)
					}
				}
			}
			leave()
			for deadline := time.Now().Add(20 * time.Second); s.door.Inside() != 0; time.Sleep(10 * time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatal("places are still taken after everybody left:", s.door.Inside())
				}
			}
			if len(s.turns) != 0 || len(s.guestTurns) != 0 {
				t.Fatal("turns are still taken after everybody left:", len(s.turns), len(s.guestTurns))
			}
		})
	}
}
