package redact

import (
	"encoding/json"
	"strings"
	"testing"
)

// The fixtures are assembled at run time so the source holds no literal
// that looks like a real secret to a repository scanner.
var (
	credential = strings.Repeat("a1b2c3d4", 8)
	digest     = strings.Repeat("0f1e2d3c", 8)
	jwtValue   = strings.Join([]string{"eyJhbGciOiJSUzI1NiJ9", "eyJzdWIiOiJkYW5hIn0", "c2lnbmF0dXJlLXZhbHVlLWhlcmU"}, ".")
)

// begin and end make PEM and OpenPGP private key markers.
func begin(kind string) string { return "-----BEGIN " + kind + "PRIVATE KEY" + block(kind) + "-----" }
func end(kind string) string   { return "-----END " + kind + "PRIVATE KEY" + block(kind) + "-----" }
func block(kind string) string {
	if kind == "PGP " {
		return " BLOCK"
	}
	return ""
}

func TestLineRedactsSecretsAndPeopleButKeepsTheStory(t *testing.T) {
	for _, c := range []struct{ in, want, kind string }{
		{`{"time":"2026-12-18T10:00:00Z","level":"WARN","msg":"sign-in failed","password":"hunter2","credential_sha256":"` + digest + `"}`,
			`{"time":"2026-12-18T10:00:00Z","level":"WARN","msg":"sign-in failed","password":"[redacted]","credential_sha256":"` + digest + `"}`, KindField},
		{`{"msg":"retry","link_secret":"` + credential + `","secret_hash":"` + digest + `","token_hash":"` + digest + `"}`,
			`{"msg":"retry","link_secret":"[redacted]","secret_hash":"` + digest + `","token_hash":"` + digest + `"}`, KindField},
		{`time=2026-12-18T10:00:00Z level=INFO msg=connect dsn="postgres://app:s3cret@db:5432/x" token=` + credential + ` request_id=42`,
			`time=2026-12-18T10:00:00Z level=INFO msg=connect dsn=[redacted] token=[redacted] request_id=42`, KindField},
		{`{"msg":"login failed password=hunter2 for request"}`, `{"msg":"login failed password=[redacted] for request"}`, KindField},
		{`GET /v1/x HTTP/1.1 Authorization: Bearer ` + credential, `GET /v1/x HTTP/1.1 Authorization: [redacted]`, KindField},
		{`curl -H 'Cookie: __Host-freightctl-session=abc123def456'`, `curl -H 'Cookie: [redacted]`, KindField},
		{`upstream said Bearer ` + credential + ` was refused`, `upstream said Bearer [redacted] was refused`, KindBearer},
		{`dial postgres://freightctl:p%40ss@10.0.0.5:5432/db failed`, `dial postgres://freightctl:[redacted]@10.0.0.5:5432/db failed`, KindURLSecret},
		{`id_token ` + jwtValue + ` rejected`, `id_token [redacted-jwt] rejected`, KindJWT},
		{`opened https://files.example.com/#register=00000001-2222-4222-8222-222222222222/00000002-2222-4222-8222-222222222222/00000004-2222-4222-8222-222222222222/` + credential + ` ok`,
			`opened https://files.example.com/#register=00000001-2222-4222-8222-222222222222/00000002-2222-4222-8222-222222222222/00000004-2222-4222-8222-222222222222/[redacted] ok`, KindLink},
		{`request from Dana Supplier <dana@supplier.example> queued`, `request from Dana Supplier <[redacted-email]> queued`, KindEmail},
		{`{"msg":"approved","email":"dana@supplier.example"}`, `{"msg":"approved","email":"[redacted-email]"}`, KindEmail},
		{`{"msg":"key","private_key":"` + begin("") + `\nMIIEvQ\n` + end("") + `"}`, `{"msg":"key","private_key":"[redacted]"}`, KindField},
		{`blob ` + begin("OPENSSH ") + `AAAA` + end("OPENSSH ") + ` tail`, `blob [private key redacted] tail`, KindPrivateKey},
	} {
		r := New()
		got, keep := r.Line(c.in)
		if !keep || got != c.want {
			t.Errorf("Line(%q)\n got %q\nwant %q", c.in, got, c.want)
		}
		if r.Counts[c.kind] == 0 {
			t.Errorf("Line(%q) did not count %s: %v", c.in, c.kind, r.Counts)
		}
	}
}

func TestLineLeavesOrdinaryLinesAlone(t *testing.T) {
	for _, line := range []string{
		`{"time":"2026-12-18T10:00:00Z","level":"INFO","msg":"serving","listen":"127.0.0.1:28446","schema_version":150}`,
		`{"msg":"delivery","sha256":"` + digest + `","token_required":true,"secret":false,"kind":"credential_expiry"}`,
		`time=2026-12-18T10:00:00Z level=INFO msg="basic checks passed" secret_id=7 tokens_count=3`,
		`the bearer token was missing`,
		`upload 42 bytes to /inbox/report.csv`,
	} {
		r := New()
		if got, keep := r.Line(line); !keep || got != line || len(r.Counts) != 0 {
			t.Errorf("changed an ordinary line:\n got %q\nwant %q (%v)", got, line, r.Counts)
		}
	}
}

func TestPrivateKeyBlocksAcrossLinesAreDropped(t *testing.T) {
	r := New()
	var out []string
	for _, line := range []string{
		"loading key",
		"material " + begin("RSA "),
		"MIIEowIBAAKCAQEAsecretbase64",
		"AnotherSecretLine==",
		end("RSA ") + " done password=hunter2",
		begin("PGP "),
		"lQOYBGSecret",
		end("PGP "),
		"after",
	} {
		if got, keep := r.Line(line); keep {
			out = append(out, got)
		}
	}
	joined := strings.Join(out, "\n")
	if joined != "loading key\nmaterial [private key redacted]\n done password=[redacted]\n[private key redacted]\nafter" {
		t.Fatalf("got:\n%s", joined)
	}
	if r.Counts[KindPrivateKey] != 2 || r.Counts[KindField] != 1 {
		t.Fatalf("counts %v", r.Counts)
	}
}

// Every planted secret is gone from a mixed corpus, the JSON lines stay
// valid JSON, and digests and identifiers survive.
func TestNoPlantedSecretSurvives(t *testing.T) {
	secrets := []string{credential, "hunter2", "s3cret", jwtValue, "dana@supplier.example", "abc123def456", "MIIEowSecret"}
	corpus := []string{
		`{"level":"ERROR","msg":"bad request","authorization":"Bearer ` + credential + `","sha256":"` + digest + `"}`,
		`{"level":"WARN","msg":"proxy said password=hunter2","user":"dana@supplier.example"}`,
		`level=WARN msg="reconnect" url=postgres://app:s3cret@db/x`,
		`{"msg":"oidc","id_token":"` + jwtValue + `"}`,
		`Set-Cookie: __Host-freightctl-session=abc123def456; Secure`,
		begin("EC "),
		`MIIEowSecret`,
		end("EC "),
	}
	r := New()
	var out []string
	for _, line := range corpus {
		if got, keep := r.Line(line); keep {
			out = append(out, got)
			if strings.HasPrefix(line, "{") && !json.Valid([]byte(got)) {
				t.Errorf("a JSON line stopped being JSON: %q", got)
			}
		}
	}
	all := strings.Join(out, "\n")
	for _, s := range secrets {
		if strings.Contains(all, s) {
			t.Errorf("secret %q survived:\n%s", s, all)
		}
	}
	if !strings.Contains(all, digest) {
		t.Error("a digest was removed")
	}
	if total := r.Counts[KindField] + r.Counts[KindBearer] + r.Counts[KindURLSecret] + r.Counts[KindJWT] + r.Counts[KindEmail] + r.Counts[KindPrivateKey]; total < 6 {
		t.Errorf("counts %v", r.Counts)
	}
}
