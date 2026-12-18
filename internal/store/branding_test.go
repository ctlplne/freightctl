package store

import (
	"errors"
	"testing"
)

// A colour white text cannot be read on is refused as a contrast problem,
// not as malformed input; a dark one passes.
func TestBrandingValidationNamesContrastSeparately(t *testing.T) {
	in := BrandingInput{DisplayName: "Acme Logistics", Accent: "#9ec5ff", Message: "Upload manifests here.", Logo: []byte("\x89PNG\r\n\x1a\nplaceholder")}
	if err := validBranding(in); !errors.Is(err, ErrBrandingContrast) {
		t.Fatalf("pale accent: %v (contrast %.2f)", err, AccentContrast(in.Accent))
	}
	in.Accent = "#176249"
	if err := validBranding(in); err != nil {
		t.Fatalf("dark accent: %v", err)
	}
}
