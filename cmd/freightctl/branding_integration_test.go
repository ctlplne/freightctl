//go:build integration

package main

import (
	"bytes"
	"context"
	"errors"
	"image"
	"image/png"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/branding"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestBrandingCLISetsTracesKeepsAndRefuses runs the real command entry
// point against PostgreSQL: an account manager sets branding with a PNG
// logo (stored as the traced picture the API would store), keeps it on the
// next revision, and the CLI refuses a reader, a stale revision, a pale
// accent and a file that is not a PNG.
func TestBrandingCLISetsTracesKeepsAndRefuses(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("real PostgreSQL references required")
	}
	dir := t.TempDir()
	scope := store.Scope{Tenant: secure.NewID(), Partner: secure.NewID()}
	adminToken, readerToken := filepath.Join(dir, "admin"), filepath.Join(dir, "reader")
	for _, p := range []string{adminToken, readerToken} {
		if err := secure.WriteToken(p); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Provision(ctx, adminRef, scope.Tenant, scope.Partner, adminToken); err != nil {
		t.Fatal(err)
	}
	digest := func(p string) string {
		s, err := secure.ReadSecret(p, 64)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		return secure.Digest(s.Bytes)
	}
	scope.TokenHash = digest(adminToken)
	db, err := store.Open(ctx, runtimeRef)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Pool.Close)
	if _, err = db.ChangeAccount(ctx, scope, "cli-branding-reader", store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: digest(readerToken),
		Policy: &store.AccountPolicy{Label: "reader", Root: "/", Permissions: []string{"read", "list"}}}); err != nil {
		t.Fatal(err)
	}
	command := func(token, name string, extra ...string) ([]byte, error) {
		t.Helper()
		output, err := os.CreateTemp(dir, "command-output-*")
		if err != nil {
			t.Fatal(err)
		}
		previous := os.Stdout
		os.Stdout = output
		defer func() { os.Stdout = previous; output.Close() }()
		err = run(append([]string{name, "-dsn-file", runtimeRef, "-token-file", token, "-tenant", scope.Tenant, "-partner", scope.Partner}, extra...))
		if _, e := output.Seek(0, 0); e != nil {
			t.Fatal(e)
		}
		body, e := io.ReadAll(io.LimitReader(output, 32<<10))
		if e != nil {
			t.Fatal(e)
		}
		return body, err
	}
	write := func(name string, content []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, content, 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	var logo bytes.Buffer
	img := image.NewRGBA(image.Rect(0, 0, 32, 32))
	secure.FillRandom(img.Pix)
	if err = png.Encode(&logo, img); err != nil {
		t.Fatal(err)
	}
	logoFile := write("logo.png", logo.Bytes())
	traced, err := branding.NormalizeLogo(logo.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	request := write("branding.json", []byte(`{"expected_revision":0,"display_name":"Acme Logistics","accent":"#176249","message":"Welcome","keep_logo":false}`))
	if _, err = command(readerToken, "branding-set", "-request-file", request, "-logo-file", logoFile); !errors.Is(err, store.ErrForbidden) {
		t.Fatal("a reader set the branding", err)
	}
	if _, err = command(adminToken, "branding-set", "-request-file", request, "-logo-file", write("not.png", []byte("GIF89a not a png at all"))); !errors.Is(err, store.ErrBrandingInput) {
		t.Fatal("a GIF was taken as a logo", err)
	}
	pale := write("pale.json", []byte(`{"expected_revision":0,"display_name":"Acme Logistics","accent":"#9ec5ff","message":"","keep_logo":false}`))
	if _, err = command(adminToken, "branding-set", "-request-file", pale); !errors.Is(err, store.ErrBrandingContrast) {
		t.Fatal("a pale accent was saved", err)
	}
	out, err := command(adminToken, "branding-set", "-request-file", request, "-logo-file", logoFile)
	if err != nil || !strings.Contains(string(out), `"revision":1`) || !strings.Contains(string(out), secure.Digest(traced)) {
		t.Fatal("set", err, string(out))
	}
	if _, err = command(adminToken, "branding-set", "-request-file", request); !errors.Is(err, store.ErrRevision) {
		t.Fatal("a stale revision replaced the branding", err)
	}
	keep := write("keep.json", []byte(`{"expected_revision":1,"display_name":"Acme Logistics EU","accent":"#1f5fbf","message":"","keep_logo":true}`))
	if out, err = command(adminToken, "branding-set", "-request-file", keep); err != nil || !strings.Contains(string(out), `"revision":2`) || !strings.Contains(string(out), secure.Digest(traced)) {
		t.Fatal("keep", err, string(out))
	}
	if out, err = command(readerToken, "branding-status"); err != nil || !strings.Contains(string(out), `"display_name":"Acme Logistics EU"`) {
		t.Fatal("status", err, string(out))
	}
	stored, sha, err := db.PublicBrandingLogo(ctx, scope.Tenant, scope.Partner)
	if err != nil || !bytes.Equal(stored, traced) || sha != secure.Digest(traced) {
		t.Fatal("the CLI did not store the traced picture the API would", err)
	}
}
