//go:build integration

package api

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"image"
	"image/png"
	"net/http"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestPartnerBrandingOverHTTPSNormalizesLogosAndServesThemSafely has an
// account manager set a partner's branding with a PNG hiding a text chunk,
// refuses every unsafe or unreadable choice by name, and reads the
// branding and logo the way a link page does, with no session.
func TestPartnerBrandingOverHTTPSNormalizesLogosAndServesThemSafely(t *testing.T) {
	service, scope, admin, server := browserAPI(t, time.Minute)
	base := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	as := func(token []byte) map[string]string {
		return map[string]string{"Authorization": "Bearer " + string(token), "Content-Type": "application/json"}
	}
	set := func(token []byte, body map[string]any, want int) []byte {
		t.Helper()
		raw, _ := json.Marshal(body)
		_, out := exchangeAPIRequest(t, server, "POST", base+"/branding", nil, as(token), raw, want)
		return out
	}
	marker := "hidden-" + secure.NewID()
	logo := pngWithText(t, 64, marker)
	if !bytes.Contains(logo, []byte(marker)) {
		t.Fatal("the fixture lost its text chunk")
	}
	body := func(extra map[string]any) map[string]any {
		out := map[string]any{"expected_revision": 0, "display_name": "Acme Logistics", "accent": "#176249", "message": "Upload manifests here.",
			"logo_png_base64": base64.StdEncoding.EncodeToString(logo)}
		for k, v := range extra {
			out[k] = v
		}
		return out
	}
	exchangeAPIRequest(t, server, "GET", "/v1/shared/"+scope.Tenant+"/"+scope.Partner+"/branding", nil, nil, nil, 404)
	gif := append([]byte("GIF89a"), bytes.Repeat([]byte{1}, 64)...)
	var oversize bytes.Buffer
	noisy := image.NewRGBA(image.Rect(0, 0, 400, 400))
	secure.FillRandom(noisy.Pix)
	if err := png.Encode(&oversize, noisy); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		extra map[string]any
		code  string
	}{
		"a GIF":            {map[string]any{"logo_png_base64": base64.StdEncoding.EncodeToString(gif)}, "invalid_branding"},
		"too many pixels":  {map[string]any{"logo_png_base64": base64.StdEncoding.EncodeToString(pngWithText(t, 600, "x"))}, "invalid_branding"},
		"too few pixels":   {map[string]any{"logo_png_base64": base64.StdEncoding.EncodeToString(pngWithText(t, 8, "x"))}, "invalid_branding"},
		"over 64 KiB":      {map[string]any{"logo_png_base64": base64.StdEncoding.EncodeToString(oversize.Bytes())}, "invalid_branding"},
		"not base64":       {map[string]any{"logo_png_base64": "%%%"}, "invalid_branding"},
		"a pale accent":    {map[string]any{"accent": "#9ec5ff"}, "branding_contrast_too_low"},
		"an unknown field": {map[string]any{"extra": true}, "invalid_branding"},
	} {
		if out := set(admin.Bytes, body(c.extra), 400); !strings.Contains(string(out), c.code) {
			t.Fatalf("%s answered %s", name, out)
		}
	}
	if oversize.Len() <= 64<<10 {
		t.Fatal("the oversize fixture is too small", oversize.Len())
	}
	readerToken := []byte(strings.Repeat("ab", 32))
	if _, err := service.DB.ChangeAccount(t.Context(), scope, "branding-reader", store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: secure.Digest(readerToken),
		Policy: &store.AccountPolicy{Label: "reader", Root: "/", Permissions: []string{"read", "list"}}}); err != nil {
		t.Fatal(err)
	}
	if out := set(readerToken, body(nil), 403); !strings.Contains(string(out), "permission_denied") {
		t.Fatalf("a reader set the branding: %s", out)
	}
	// A logo near the 64 KiB limit fits: its body is far past ordinary
	// control input's 32 KiB.
	near := image.NewRGBA(image.Rect(0, 0, 100, 100))
	secure.FillRandom(near.Pix)
	var nearLimit bytes.Buffer
	if err := png.Encode(&nearLimit, near); err != nil {
		t.Fatal(err)
	}
	if nearLimit.Len() < 36<<10 || nearLimit.Len() > 64<<10 {
		t.Fatal("near-limit fixture size", nearLimit.Len())
	}
	var big store.Branding
	if json.Unmarshal(set(admin.Bytes, body(map[string]any{"logo_png_base64": base64.StdEncoding.EncodeToString(nearLimit.Bytes())}), 200), &big) != nil || big.Revision != 1 || big.LogoSHA256 == nil {
		t.Fatalf("a near-limit logo: %+v", big)
	}
	var saved store.Branding
	if json.Unmarshal(set(admin.Bytes, body(map[string]any{"expected_revision": 1}), 200), &saved) != nil || saved.Revision != 2 || saved.LogoSHA256 == nil {
		t.Fatalf("saved: %+v", saved)
	}
	if out := set(admin.Bytes, body(map[string]any{"expected_revision": 1}), 409); !strings.Contains(string(out), "revision_conflict") {
		t.Fatalf("a stale revision: %s", out)
	}
	_, raw := exchangeAPIRequest(t, server, "GET", base+"/branding", nil, as(readerToken), nil, 200)
	var read store.Branding
	if json.Unmarshal(raw, &read) != nil || read.Revision != 2 || read.DisplayName != "Acme Logistics" {
		t.Fatalf("a reader reads the branding: %s", raw)
	}

	// The link page's view: no session, the stored logo only, served safely.
	public := "/v1/shared/" + scope.Tenant + "/" + scope.Partner + "/branding"
	_, raw = exchangeAPIRequest(t, server, "GET", public, nil, nil, nil, 200)
	var shown store.PublicBranding
	if json.Unmarshal(raw, &shown) != nil || shown.DisplayName != "Acme Logistics" || shown.Accent != "#176249" || shown.LogoSHA256 == nil || *shown.LogoSHA256 != *saved.LogoSHA256 ||
		strings.Contains(string(raw), "revision") || strings.Contains(string(raw), "changed_by") {
		t.Fatalf("public branding: %s", raw)
	}
	resp, served := exchangeAPIRequest(t, server, "GET", public+"/logo", nil, nil, nil, 200)
	if resp.Header.Get("Content-Type") != "image/png" || resp.Header.Get("X-Content-Type-Options") != "nosniff" || resp.Header.Get("Content-Security-Policy") != "default-src 'none'; sandbox" ||
		resp.Header.Get("ETag") != `"`+*saved.LogoSHA256+`"` || secure.Digest(served) != *saved.LogoSHA256 {
		t.Fatalf("logo headers: %v", resp.Header)
	}
	if bytes.Contains(served, []byte(marker)) || bytes.Contains(served, []byte("tEXt")) {
		t.Fatal("the hidden text chunk survived")
	}
	if cfg, err := png.DecodeConfig(bytes.NewReader(served)); err != nil || cfg.Width != 64 || cfg.Height != 64 {
		t.Fatal("the stored logo is not the same picture", err)
	}
	if resp, _ = exchangeAPIRequest(t, server, "GET", public+"/logo", nil, map[string]string{"If-None-Match": `"` + *saved.LogoSHA256 + `"`}, nil, http.StatusNotModified); resp.Header.Get("ETag") == "" {
		t.Fatal("a revalidation lost its ETag")
	}
	exchangeAPIRequest(t, server, "GET", "/v1/shared/"+secure.NewID()+"/"+scope.Partner+"/branding", nil, nil, nil, 404)
	// Removing the logo keeps the rest and stops serving it.
	set(admin.Bytes, map[string]any{"expected_revision": 2, "display_name": "Acme Logistics", "accent": "#176249", "message": ""}, 200)
	exchangeAPIRequest(t, server, "GET", public+"/logo", nil, nil, nil, 404)
}
