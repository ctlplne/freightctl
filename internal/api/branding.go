package api

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"unicode/utf8"

	"github.com/ctlplne/freightctl/internal/branding"
	"github.com/ctlplne/freightctl/internal/store"
)

// Partner branding: the sign on a partner's door. Its account manager sets
// it under ordinary authority; the public routes under /v1/shared/ show it
// to any link page of that partner and ignore any session cookie.
var brandingRoutes = []string{
	"GET /v1/tenants/{tenant}/partners/{partner}/branding",
	"POST /v1/tenants/{tenant}/partners/{partner}/branding",
}

var brandingPublicRoutes = []string{
	"GET /v1/shared/{tenant}/{partner}/branding",
	"GET /v1/shared/{tenant}/{partner}/branding/logo",
}

type brandingRequest struct {
	ExpectedRevision int64  `json:"expected_revision"`
	DisplayName      string `json:"display_name"`
	Accent           string `json:"accent"`
	Message          string `json:"message"`
	LogoPNGBase64    string `json:"logo_png_base64"`
	KeepLogo         bool   `json:"keep_logo"`
}

const brandingBodyMax = 128 << 10

// decodeBranding reads exactly one JSON object with no duplicate or unknown
// keys and nothing after it, like ordinary control input but with room for
// a logo.
func decodeBranding(data []byte, in *brandingRequest) error {
	if len(data) == 0 || len(data) > brandingBodyMax || !utf8.Valid(data) {
		return store.ErrBrandingInput
	}
	d := json.NewDecoder(bytes.NewReader(data))
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return store.ErrBrandingInput
	}
	seen := map[string]bool{}
	for d.More() {
		tok, err := d.Token()
		key, ok := tok.(string)
		if err != nil || !ok || seen[key] {
			return store.ErrBrandingInput
		}
		seen[key] = true
		var value json.RawMessage
		if err = d.Decode(&value); err != nil {
			return store.ErrBrandingInput
		}
	}
	if tok, err := d.Token(); err != nil || tok != json.Delim('}') {
		return store.ErrBrandingInput
	}
	if _, err := d.Token(); err != io.EOF {
		return store.ErrBrandingInput
	}
	strict := json.NewDecoder(bytes.NewReader(data))
	strict.DisallowUnknownFields()
	if strict.Decode(in) != nil {
		return store.ErrBrandingInput
	}
	return nil
}

func (s *Server) branding(w http.ResponseWriter, r *http.Request) {
	scope, err := scope(r)
	if err != nil {
		failure(w, err)
		return
	}
	var result *store.Branding
	switch r.Pattern {
	case brandingRoutes[0]:
		result, err = s.Service.DB.Branding(r.Context(), scope)
	case brandingRoutes[1]:
		// A logo makes this body larger than ordinary control input, so it
		// gets its own bound with the same strict decoding.
		var in brandingRequest
		r.Body = http.MaxBytesReader(w, r.Body, brandingBodyMax)
		data, readErr := io.ReadAll(r.Body)
		if readErr != nil || decodeBranding(data, &in) != nil {
			err = store.ErrBrandingInput
			break
		}
		command := store.BrandingInput{ExpectedRevision: in.ExpectedRevision, DisplayName: in.DisplayName, Accent: in.Accent, Message: in.Message, KeepLogo: in.KeepLogo}
		if in.LogoPNGBase64 != "" {
			raw, decodeErr := base64.StdEncoding.Strict().DecodeString(in.LogoPNGBase64)
			if decodeErr != nil {
				err = store.ErrBrandingInput
				break
			}
			if command.Logo, err = branding.NormalizeLogo(raw); err != nil {
				break
			}
		}
		result, err = s.Service.DB.SetBranding(r.Context(), scope, command)
	default:
		err = store.ErrBrandingInput
	}
	if err != nil {
		failure(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	respond(w, 200, result)
}

// publicBranding shows a partner's sign to its link pages.
func (s *Server) publicBranding(w http.ResponseWriter, r *http.Request) {
	if !s.shareSlot(w) {
		return
	}
	defer func() { <-s.shareSlots }()
	w.Header().Set("Cache-Control", "no-cache")
	b, err := s.Service.DB.PublicBranding(r.Context(), r.PathValue("tenant"), r.PathValue("partner"))
	if err != nil {
		failure(w, err)
		return
	}
	respond(w, 200, b)
}

// publicBrandingLogo serves the stored, re-encoded logo as an image only:
// never sniffed, never run, never framed.
func (s *Server) publicBrandingLogo(w http.ResponseWriter, r *http.Request) {
	if !s.shareSlot(w) {
		return
	}
	defer func() { <-s.shareSlots }()
	logo, digest, err := s.Service.DB.PublicBrandingLogo(r.Context(), r.PathValue("tenant"), r.PathValue("partner"))
	if err != nil {
		failure(w, err)
		return
	}
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'none'; sandbox")
	h.Set("Cache-Control", "private, max-age=300")
	h.Set("ETag", `"`+digest+`"`)
	if r.Header.Get("If-None-Match") == `"`+digest+`"` {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	h.Set("Content-Type", "image/png")
	h.Set("Content-Disposition", "inline")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(logo)
}

// brandingStatus names each branding refusal.
func brandingStatus(err error) (int, string, bool) {
	switch {
	case errors.Is(err, store.ErrBrandingInput):
		return 400, "invalid_branding", true
	case errors.Is(err, store.ErrBrandingContrast):
		return 400, "branding_contrast_too_low", true
	case errors.Is(err, store.ErrBrandingNotSet):
		return 404, "branding_not_set", true
	}
	return 0, "", false
}
