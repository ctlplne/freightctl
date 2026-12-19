//go:build integration

package api

import (
	"encoding/json"
	"io"
	"net"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
)

// cutRelay relays TCP to PostgreSQL until it is cut; then every relayed
// connection closes and new ones are refused.
type cutRelay struct {
	listener net.Listener
	mu       sync.Mutex
	conns    []net.Conn
	cut      bool
}

func newCutRelay(t *testing.T, upstream string) *cutRelay {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &cutRelay{listener: l}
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
			go func() { _, _ = io.Copy(c, u); c.Close() }()
		}
	}()
	t.Cleanup(r.sever)
	return r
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
// connections run through a relay answers normally; once the relay is cut
// (every connection drops, new ones are refused) the same request is
// refused 503 database_unavailable, a code a client can act on (retry
// later) instead of the catch-all operation_unavailable, and readiness
// names the database as the part that is not ready. The refusal is in the
// shared table, so every route may answer it.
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
	relay.sever()
	_, body := browserRequest(t, server, "GET", prefix+"/identity", nil, bearer, "", 503)
	var refusal struct {
		Error string `json:"error"`
	}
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
