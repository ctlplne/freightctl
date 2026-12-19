package api

import (
	"bytes"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/oidc"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestBrowserAnswersEncodeAsBefore: the sign-in, session, RADIUS challenge,
// token exchange and readiness answers became named types so their contract derives
// from Go. Clients already parse these bytes, so each named answer must
// write exactly what the map it replaced wrote, through the same respond.
func TestBrowserAnswersEncodeAsBefore(t *testing.T) {
	encode := func(v any) []byte {
		t.Helper()
		w := httptest.NewRecorder()
		respond(w, 200, v)
		return w.Body.Bytes()
	}
	expires := time.Date(2026, 12, 19, 8, 30, 15, 123456000, time.FixedZone("plus", 5*3600))
	identity := &store.Identity{Actor: "11111111-2222-4333-8444-555555555555", Permissions: []string{"list", "read"}}
	session := &store.BrowserSession{ID: "66666666-7777-4888-8999-000000000000", ExpiresAt: expires, State: "active", Replayed: true}
	var maxFile int64 = 1 << 30
	before := encode(map[string]any{"identity": identity, "session": map[string]any{"id": session.ID, "expires_at": session.ExpiresAt.UTC(), "state": session.State}, "csrf_token": "csrf", "replayed": session.Replayed,
		"limits": map[string]any{"max_file_bytes": maxFile, "min_chunk_bytes": custody.MinUploadChunk, "max_chunk_bytes": custody.MaxUploadChunk, "max_upload_chunks": 4096}})
	after := encode(browserSessionAnswer{CSRFToken: "csrf", Identity: identity, Replayed: session.Replayed,
		Limits:  browserUploadLimits{MaxChunkBytes: custody.MaxUploadChunk, MaxFileBytes: maxFile, MaxUploadChunks: 4096, MinChunkBytes: custody.MinUploadChunk},
		Session: browserSessionState{ExpiresAt: session.ExpiresAt.UTC(), ID: session.ID, State: session.State}})
	if !bytes.Equal(before, after) {
		t.Fatalf("browser session answer changed:\n%s\n%s", before, after)
	}

	before = encode(map[string]any{"challenge": "token", "prompt": "Enter the code", "expires_at": expires.UTC().Format(time.RFC3339)})
	after = encode(radiusChallengeAnswer{Challenge: "token", ExpiresAt: expires.UTC().Format(time.RFC3339), Prompt: "Enter the code"})
	if !bytes.Equal(before, after) {
		t.Fatalf("RADIUS challenge answer changed:\n%s\n%s", before, after)
	}

	permissions := []string{"read", "write"}
	before = encode(map[string]any{
		"access_token": "credential", "issued_token_type": oidc.TokenTypeAccess, "token_type": "Bearer", "expires_in": 900,
		"expires_at": expires.UTC().Format(time.RFC3339), "tenant": "t", "partner": "p", "account_id": "a",
		"client_id": "c", "permissions": permissions, "namespace_root": "/agents/c",
	})
	after = encode(tokenExchangeAnswer{AccessToken: "credential", AccountID: "a", ClientID: "c", ExpiresAt: expires.UTC().Format(time.RFC3339), ExpiresIn: 900,
		IssuedTokenType: oidc.TokenTypeAccess, NamespaceRoot: "/agents/c", Partner: "p", Permissions: permissions, Tenant: "t", TokenType: "Bearer"})
	if !bytes.Equal(before, after) {
		t.Fatalf("token exchange answer changed:\n%s\n%s", before, after)
	}

	checks := map[string]string{"database": "ready", "runtime_role": "ready", "row_security": "ready", "schema": "ready", "writer_isolation": "ready", "storage": "not_ready"}
	meaning := "Local dependencies answered this probe. A completed partner transfer still needs a real peer and its receipt."
	before = encode(map[string]any{"status": "not_ready", "checks": checks, "audit_signing": "configured", "transfer_readiness": "not-qualified", "meaning": meaning})
	after = encode(readinessAnswer{AuditSigning: "configured", Checks: checks, Meaning: meaning, Status: "not_ready", TransferReadiness: "not-qualified"})
	if !bytes.Equal(before, after) {
		t.Fatalf("readiness answer changed:\n%s\n%s", before, after)
	}
}
