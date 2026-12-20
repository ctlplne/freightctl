//go:build integration

package api

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
)

// cutRelay relays TCP to PostgreSQL until it is cut; then every relayed
// connection closes and new ones are refused. Once stalled it drops
// PostgreSQL's answers, so a query is left waiting for one when the cut
// lands.
type cutRelay struct {
	listener net.Listener
	mu       sync.Mutex
	conns    []net.Conn
	cut      bool
	stalled  bool
	held     chan struct{}
	heldOnce sync.Once
}

func newCutRelay(t *testing.T, upstream string) *cutRelay {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &cutRelay{listener: l, held: make(chan struct{})}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			u, err := net.Dial("tcp", upstream)
			if err != nil {
				c.Close()
				continue
			}
			r.mu.Lock()
			if r.cut {
				r.mu.Unlock()
				c.Close()
				u.Close()
				continue
			}
			r.conns = append(r.conns, c, u)
			r.mu.Unlock()
			go func() { _, _ = io.Copy(u, c); u.Close() }()
			go r.answers(c, u)
		}
	}()
	t.Cleanup(r.sever)
	return r
}

// answers copies PostgreSQL's answers to the client until the relay is
// stalled; then it drops them and says one was held.
func (r *cutRelay) answers(c, u net.Conn) {
	defer c.Close()
	buf := make([]byte, 32<<10)
	for {
		n, err := u.Read(buf)
		if n > 0 {
			r.mu.Lock()
			stalled := r.stalled
			r.mu.Unlock()
			if stalled {
				r.heldOnce.Do(func() { close(r.held) })
			} else if _, err := c.Write(buf[:n]); err != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

// stall drops every answer from now on; the channel closes once a query is
// waiting for one.
func (r *cutRelay) stall() <-chan struct{} {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stalled = true
	return r.held
}

func (r *cutRelay) sever() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cut = true
	r.listener.Close()
	for _, c := range r.conns {
		c.Close()
	}
	r.conns = nil
}

// TestLostDatabaseIsAnsweredAsUnavailableNotAsAFailure pins what an HTTPS
// client hears when the server loses PostgreSQL. A server whose database
// connections run through a relay answers normally. Then the relay holds
// PostgreSQL's answer to a request's query and drops every connection while
// the request waits for it: pgx reports that loss as "conn closed" (a ping
// on a cut connection comes back as the socket's bare error instead; the
// store's connection-cut test covers that way), and the request is refused
// 503 database_unavailable rather than failing. Once the relay is cut (new
// connections are refused too) the same request is refused 503
// database_unavailable, a code a client can act on (retry later) instead
// of the catch-all operation_unavailable, and readiness names the database
// as the part that is not ready. The refusal is in the shared table, so
// every route may answer it.
func TestLostDatabaseIsAnsweredAsUnavailableNotAsAFailure(t *testing.T) {
	service, scope, credential, _, refs := browserAPIWithReferences(t, time.Minute)
	ctx := t.Context()
	secret, err := secure.ReadSecret(refs.Runtime, 4096)
	if err != nil {
		t.Fatal(err)
	}
	direct, err := url.Parse(string(secret.Bytes))
	secret.Close()
	if err != nil {
		t.Fatal(err)
	}
	relay := newCutRelay(t, direct.Host)
	relayed := *direct
	relayed.Host = relay.listener.Addr().String()
	relayedRef := filepath.Join(t.TempDir(), "relayed.dsn")
	if err = os.WriteFile(relayedRef, []byte(relayed.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(ctx, relayedRef)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Pool.Close)
	relayedService := &custody.Service{DB: db, Disk: service.Disk, MaxFile: service.MaxFile, MaxStored: service.MaxStored, NamespaceMaxEntries: service.NamespaceMaxEntries}
	server := httptest.NewTLSServer(NewWithBrowserLifetime(relayedService, nil, false, time.Minute))
	t.Cleanup(server.Close)
	server.Client().Timeout = 15 * time.Second
	prefix := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	bearer := map[string]string{"Authorization": "Bearer " + string(credential.Bytes)}

	browserRequest(t, server, "GET", prefix+"/identity", nil, bearer, "", 200)
	var refusal struct {
		Error string `json:"error"`
	}
	held := relay.stall()
	waiting := make(chan string, 1)
	go func() {
		req, err := http.NewRequestWithContext(ctx, "GET", server.URL+prefix+"/identity", nil)
		if err != nil {
			waiting <- err.Error()
			return
		}
		req.Header.Set("Authorization", bearer["Authorization"])
		res, err := server.Client().Do(req)
		if err != nil {
			waiting <- err.Error()
			return
		}
		defer res.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(res.Body, 4096))
		waiting <- fmt.Sprintf("%d %s", res.StatusCode, body)
	}()
	select {
	case <-held:
	case <-time.After(10 * time.Second):
		t.Fatal("the request's query never reached PostgreSQL")
	}
	relay.sever()
	if got := <-waiting; !strings.HasPrefix(got, "503 ") || json.Unmarshal([]byte(strings.TrimPrefix(got, "503 ")), &refusal) != nil || refusal.Error != "database_unavailable" {
		t.Fatalf("a request whose database connection dropped while it waited for the answer: %s", got)
	}
	_, body := browserRequest(t, server, "GET", prefix+"/identity", nil, bearer, "", 503)
	if json.Unmarshal(body, &refusal) != nil || refusal.Error != "database_unavailable" {
		t.Fatalf("a request after the database was lost: %s", body)
	}
	_, body = browserRequest(t, server, "GET", "/readyz", nil, nil, "", 503)
	var ready struct {
		Status string            `json:"status"`
		Checks map[string]string `json:"checks"`
	}
	if json.Unmarshal(body, &ready) != nil || ready.Status != "not_ready" || ready.Checks["database"] != "not_ready" {
		t.Fatalf("readiness after the database was lost: %s", body)
	}
	t.Logf("with the database cut off, %s answered %s and readiness said %v", prefix+"/identity", refusal.Error, ready.Checks)
}
