//go:build integration && sharebrowser && (linux || darwin)

package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"image"
	"image/color"
	"image/png"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/audit"
	"github.com/ctlplne/freightctl/internal/branding"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestPartnerBrandingNativeBrowserSetsShowsAndRemovesTheSign serves the
// embedded UI from the real HTTPS API on real PostgreSQL and drives it with
// a real sandboxed Chromium-family browser: an account manager sets the
// partner's branding with a PNG logo, the workspace takes the accent, a
// stranger's sign-up page shows the sign with no session, and removing the
// logo takes it off. The database history must match the screens.
func TestPartnerBrandingNativeBrowserSetsShowsAndRemovesTheSign(t *testing.T) {
	service, scope, _, _ := browserAPI(t, 10*time.Minute)
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Second)
	defer cancel()
	private, err := os.MkdirTemp("../../.private", "freightctl-browser-branding-")
	if err != nil {
		t.Fatal(err)
	}
	if private, err = filepath.Abs(private); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if !t.Failed() {
			if err := os.RemoveAll(private); err != nil {
				t.Error(err)
			}
		}
	})
	certFile, keyFile := filepath.Join(private, "tls.crt"), filepath.Join(private, "tls.key")
	if err = secure.DevCertificate(certFile, keyFile); err != nil {
		t.Fatal(err)
	}
	_, tlsConfig, err := secure.NativeProofTLS(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(NewWithOptions(service, &audit.Service{DB: service.DB}, Options{BrowserSessionLifetime: 10 * time.Minute}))
	server.TLS = tlsConfig
	server.Config.ReadHeaderTimeout = 5 * time.Second
	server.StartTLS()
	defer server.Close()
	account := func(name string, permissions ...string) (string, string, store.Scope) {
		t.Helper()
		credential := filepath.Join(private, name+".credential")
		if err := secure.WriteToken(credential); err != nil {
			t.Fatal(err)
		}
		secret, err := secure.ReadSecret(credential, 64)
		if err != nil {
			t.Fatal(err)
		}
		digest := secure.Digest(secret.Bytes)
		secret.Close()
		command := store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: digest, Policy: &store.AccountPolicy{Label: "browser " + name, Root: "/", Permissions: permissions}}
		if _, err = service.DB.ChangeAccount(ctx, scope, "create-branding-"+name, command); err != nil {
			t.Fatal(err)
		}
		return command.ID, credential, store.Scope{Tenant: scope.Tenant, Partner: scope.Partner, TokenHash: digest}
	}
	_, managerCredential, _ := account("manager", "admin", "accounts_manage", "read", "list")
	inviterID, _, inviter := account("inviter", "read", "write", "list")
	if _, err = service.PathCommand(ctx, scope, "branding-mkdir-signup", store.PathCommand{Operation: "mkdir", Path: "/signup"}); err != nil {
		t.Fatal(err)
	}
	if _, err = service.DB.SetGuestDelegation(ctx, scope, "branding-delegate", store.GuestDelegationInput{InviterID: inviterID, Folders: []string{"/signup"}, Permissions: []string{"list", "write"}, MaxDays: 7, MaxGuests: 5}); err != nil {
		t.Fatal(err)
	}
	signup, err := service.DB.PublishGuestRegistrationForm(ctx, inviter, "branding-signup", store.GuestRegistrationFormInput{Label: "Manifest uploads", Root: "/signup",
		Permissions: []string{"list", "write"}, GuestSeconds: 86400, ExpiresInSeconds: 86400, MaxRequests: 5})
	if err != nil {
		t.Fatal(err)
	}
	img := image.NewRGBA(image.Rect(0, 0, 64, 64))
	for y := 0; y < 64; y++ {
		for x := 0; x < 64; x++ {
			img.Set(x, y, color.RGBA{R: 0x7a, G: uint8(x * 4), B: uint8(y * 4), A: 0xff})
		}
	}
	var logo bytes.Buffer
	if err = png.Encode(&logo, img); err != nil {
		t.Fatal(err)
	}
	logoPath := filepath.Join(private, "logo.png")
	if err = os.WriteFile(logoPath, logo.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	normalized, err := branding.NormalizeLogo(logo.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	config, result := filepath.Join(private, "config.json"), filepath.Join(private, "result.json")
	wire, _ := json.Marshal(map[string]any{"origin": server.URL, "certificate_der": base64.StdEncoding.EncodeToString(server.Certificate().Raw),
		"tenant": scope.Tenant, "partner": scope.Partner, "manager_credential": managerCredential, "logo": logoPath, "result": result,
		"signup_link": server.URL + "/#register=" + scope.Tenant + "/" + scope.Partner + "/" + signup.Form.ID + "/" + signup.Secret})
	if err = os.WriteFile(config, wire, 0o600); err != nil {
		t.Fatal(err)
	}
	log, err := os.OpenFile(filepath.Join(private, "browser.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	child := exec.CommandContext(ctx, "node", "../../scripts/branding-browser.mjs", config)
	child.Cancel = func() error { return child.Process.Signal(os.Interrupt) }
	child.WaitDelay = 5 * time.Second
	child.Stdout, child.Stderr = log, log
	runErr := child.Run()
	var observed struct {
		Phase       string `json:"phase"`
		Browser     string `json:"browser"`
		Node        string `json:"node"`
		Pale        bool   `json:"pale_refused"`
		Workspace   string `json:"workspace_accent"`
		Page        string `json:"page_accent"`
		SignIn      string `json:"signin_accent"`
		SignedIn    bool   `json:"signed_in"`
		LogoWidth   int    `json:"logo_width"`
		LogoRemoved bool   `json:"logo_removed"`
		Axe         int    `json:"accessibility"`
		External    int    `json:"external_requests"`
	}
	raw, _ := os.ReadFile(result)
	if json.Unmarshal(raw, &observed) != nil || runErr != nil || observed.Phase != "complete" || !observed.Pale || observed.LogoWidth != 64 || !observed.LogoRemoved ||
		observed.Workspace != "rgb(122, 31, 92)" || observed.Page != "rgb(122, 31, 92)" || observed.SignIn != "rgb(122, 31, 92)" || !observed.SignedIn || observed.Axe != 4 || observed.External != 0 {
		t.Fatalf("native branding proof failed at %q (%v), protected log %s", observed.Phase, runErr, filepath.Base(private))
	}
	tx, err := service.DB.Begin(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Tx.Rollback(ctx)
	var history []string
	rows, err := tx.Tx.Query(ctx, `SELECT (payload->>'revision')||':'||coalesce(payload->>'logo_sha256','none')||':'||(payload->>'accent') FROM events WHERE kind='PartnerBrandingChanged' ORDER BY happened_at,event_id`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var h string
		if err = rows.Scan(&h); err != nil {
			t.Fatal(err)
		}
		history = append(history, h)
	}
	rows.Close()
	want := "1:" + secure.Digest(normalized) + ":#7a1f5c,2:none:#7a1f5c"
	if strings.Join(history, ",") != want {
		t.Fatalf("branding history %v, want %s", history, want)
	}
	t.Logf("sandboxed %s, Node %s: a pale accent was refused in the page; the manager's branding with a 64-pixel PNG took the workspace, a stranger's sign-up page and the partner's sign-in page to %s; the sign-in link filled in both IDs and its credential signed in; removing the logo took it off; %d axe checks",
		observed.Browser, observed.Node, observed.Page, observed.Axe)
}
