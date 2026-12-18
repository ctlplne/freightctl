//go:build integration

package store

import (
	"errors"
	"strings"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/jackc/pgx/v5/pgconn"
)

// TestPartnerBrandingRevisionsReadersAndDatabaseRefusals sets, keeps and
// removes a partner's branding on real PostgreSQL through an account
// manager, reads it publicly with only the tenant and partner, and checks
// that other accounts, other partners and raw SQL forgeries cannot change it.
func TestPartnerBrandingRevisionsReadersAndDatabaseRefusals(t *testing.T) {
	f := newBrowserFixture(t)
	ctx := f.ctx
	credential := secure.Digest([]byte("branding-reader-credential"))
	readerID := secure.NewID()
	if _, err := f.db.ChangeAccount(ctx, f.scope, secure.NewID(), AccountCommand{Operation: "create", ID: readerID, CredentialHash: credential,
		Policy: &AccountPolicy{Label: "reader", Root: "/", Permissions: []string{"read", "list"}}}); err != nil {
		t.Fatal(err)
	}
	reader := Scope{Tenant: f.scope.Tenant, Partner: f.scope.Partner, TokenHash: credential}
	if _, err := f.db.Branding(ctx, reader); !errors.Is(err, ErrBrandingNotSet) {
		t.Fatal("branding before any was set", err)
	}
	if _, err := f.db.PublicBranding(ctx, f.scope.Tenant, f.scope.Partner); !errors.Is(err, ErrBrandingNotSet) {
		t.Fatal("public branding before any was set", err)
	}
	logo := []byte("\x89PNG\r\n\x1a\nstand-in pixels")
	good := BrandingInput{DisplayName: "Acme Logistics", Accent: "#176249", Message: "Welcome.\nUpload your manifests here.", Logo: logo}
	for name, c := range map[string]struct {
		edit func(*BrandingInput)
		want error
	}{
		"empty name":       {func(b *BrandingInput) { b.DisplayName = "" }, ErrBrandingInput},
		"65 characters":    {func(b *BrandingInput) { b.DisplayName = strings.Repeat("a", 65) }, ErrBrandingInput},
		"override in name": {func(b *BrandingInput) { b.DisplayName = "Acme ‮evil" }, ErrBrandingInput},
		"named colour":     {func(b *BrandingInput) { b.Accent = "green" }, ErrBrandingInput},
		"upper-case hex":   {func(b *BrandingInput) { b.Accent = "#17624A" }, ErrBrandingInput},
		"bell in message":  {func(b *BrandingInput) { b.Message = "hi\a" }, ErrBrandingInput},
		"long message":     {func(b *BrandingInput) { b.Message = strings.Repeat("m", 501) }, ErrBrandingInput},
		"logo and keep":    {func(b *BrandingInput) { b.KeepLogo = true }, ErrBrandingInput},
		"yellow":           {func(b *BrandingInput) { b.Accent = "#ffff00" }, ErrBrandingContrast},
		"light grey":       {func(b *BrandingInput) { b.Accent = "#949494" }, ErrBrandingContrast},
	} {
		bad := good
		c.edit(&bad)
		if _, err := f.db.SetBranding(ctx, f.scope, bad); !errors.Is(err, c.want) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if AccentContrast("#000000") < 20.9 || AccentContrast("#ffffff") != 1 || AccentContrast("#767676") < 4.5 {
		t.Fatal("contrast arithmetic", AccentContrast("#767676"))
	}
	if _, err := f.db.SetBranding(ctx, reader, good); !errors.Is(err, ErrForbidden) {
		t.Fatal("a reader set the branding", err)
	}
	first, err := f.db.SetBranding(ctx, f.scope, good)
	if err != nil {
		t.Fatal(err)
	}
	if first.Revision != 1 || first.LogoSHA256 == nil || *first.LogoSHA256 != secure.Digest(logo) || first.DisplayName != good.DisplayName || first.Message != good.Message {
		t.Fatalf("first branding: %+v", first)
	}
	if _, err = f.db.SetBranding(ctx, f.scope, good); !errors.Is(err, ErrRevision) {
		t.Fatal("a stale revision replaced the branding", err)
	}
	keep := BrandingInput{ExpectedRevision: 1, DisplayName: "Acme Logistics EU", Accent: "#1f5fbf", Message: "", KeepLogo: true}
	second, err := f.db.SetBranding(ctx, f.scope, keep)
	if err != nil || second.Revision != 2 || second.LogoSHA256 == nil || *second.LogoSHA256 != secure.Digest(logo) || second.Accent != "#1f5fbf" {
		t.Fatalf("keeping the logo: %+v %v", second, err)
	}
	if got, err := f.db.Branding(ctx, reader); err != nil || got.Revision != 2 || got.DisplayName != "Acme Logistics EU" {
		t.Fatalf("a reader reads the branding: %+v %v", got, err)
	}
	public, err := f.db.PublicBranding(ctx, f.scope.Tenant, f.scope.Partner)
	if err != nil || public.DisplayName != "Acme Logistics EU" || public.Accent != "#1f5fbf" || public.LogoSHA256 == nil {
		t.Fatalf("public branding: %+v %v", public, err)
	}
	if bytes, digest, err := f.db.PublicBrandingLogo(ctx, f.scope.Tenant, f.scope.Partner); err != nil || string(bytes) != string(logo) || digest != secure.Digest(logo) {
		t.Fatal("public logo", err)
	}
	if _, err = f.db.PublicBranding(ctx, secure.NewID(), f.scope.Partner); !errors.Is(err, ErrBrandingNotSet) {
		t.Fatal("another tenant saw the branding", err)
	}
	removed, err := f.db.SetBranding(ctx, f.scope, BrandingInput{ExpectedRevision: 2, DisplayName: "Acme Logistics EU", Accent: "#1f5fbf"})
	if err != nil || removed.Revision != 3 || removed.LogoSHA256 != nil {
		t.Fatalf("removing the logo: %+v %v", removed, err)
	}
	if _, _, err = f.db.PublicBrandingLogo(ctx, f.scope.Tenant, f.scope.Partner); !errors.Is(err, ErrBrandingNotSet) {
		t.Fatal("a removed logo was served", err)
	}

	// The database refuses changes that bypass the Go code.
	refused := func(name, code string, scope Scope, sql string, args ...any) {
		t.Helper()
		tx, err := f.db.Begin(ctx, scope)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(ctx)
		_, err = tx.Tx.Exec(ctx, sql, args...)
		var pg *pgconn.PgError
		if !errors.As(err, &pg) || pg.Code != code {
			t.Fatalf("%s was not refused with %s: %v", name, code, err)
		}
	}
	refused("a change without its event", "42501", f.scope, `UPDATE partner_branding SET display_name='Forged',revision=4`)
	refused("a logo whose digest is not its own", "42501", f.scope, `UPDATE partner_branding SET logo='\x89504e470d0a1a0a00'::bytea,logo_sha256=$1,revision=4`, secure.Digest([]byte("other")))
	refused("deleting the branding", "42501", f.scope, `DELETE FROM partner_branding`)
	tx, err := f.db.Begin(ctx, reader)
	if err != nil {
		t.Fatal(err)
	}
	if tag, err := tx.Tx.Exec(ctx, `UPDATE partner_branding SET accent='#000000'`); err == nil && tag.RowsAffected() != 0 {
		t.Fatal("a reader changed the branding")
	}
	tx.Tx.Rollback(ctx)
	// The forged event proof is exact: a valid event with another revision.
	tx, err = f.db.Begin(ctx, f.scope)
	if err != nil {
		t.Fatal(err)
	}
	event, err := tx.Append(ctx, "PartnerBrandingChanged", f.scope.Partner, map[string]any{"display_name": "Acme Logistics EU", "accent": "#1f5fbf", "message": "", "logo_sha256": nil, "revision": 9})
	if err != nil {
		t.Fatal(err)
	}
	var pg *pgconn.PgError
	if _, err = tx.Tx.Exec(ctx, `UPDATE partner_branding SET revision=4,changed_event_id=$1`, event); !errors.As(err, &pg) || pg.Code != "42501" {
		t.Fatal("an event naming another revision proved a change", err)
	}
	tx.Tx.Rollback(ctx)
	var leaked int
	admin, err := connect(ctx, f.adminPath)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	if err = admin.QueryRow(ctx, `SELECT count(*) FROM events WHERE tenant_id=$1 AND kind='PartnerBrandingChanged' AND payload::text LIKE '%stand-in pixels%'`, f.scope.Tenant).Scan(&leaked); err != nil || leaked != 0 {
		t.Fatal("an event held the logo", leaked, err)
	}
}
