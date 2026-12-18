// Package branding prepares a partner's logo for storage.
//
// ELI5: before a picture goes on the shop sign, it is traced again by hand,
// so only the drawing itself ends up on the sign: no note hidden on the
// back, no second picture glued underneath. The API and the CLI both trace
// logos here, so they keep exactly the same pixels.
package branding

import (
	"bytes"
	"image/png"

	"github.com/ctlplne/freightctl/internal/store"
)

const (
	LogoMaxInput = 64 << 10
	LogoMinSide  = 16
	LogoMaxSide  = 512
)

var pngSignature = []byte("\x89PNG\r\n\x1a\n")

// NormalizeLogo accepts only a PNG of 16 to 512 pixels a side and at most
// 64 KiB, then decodes and re-encodes it, so only plain pixels survive: no
// text chunks, no trailing bytes and nothing another program could read as
// a different format. Dimensions are checked before the pixels are decoded.
func NormalizeLogo(raw []byte) ([]byte, error) {
	if len(raw) < len(pngSignature) || len(raw) > LogoMaxInput || !bytes.HasPrefix(raw, pngSignature) {
		return nil, store.ErrBrandingInput
	}
	cfg, err := png.DecodeConfig(bytes.NewReader(raw))
	if err != nil || cfg.Width < LogoMinSide || cfg.Height < LogoMinSide || cfg.Width > LogoMaxSide || cfg.Height > LogoMaxSide {
		return nil, store.ErrBrandingInput
	}
	img, err := png.Decode(bytes.NewReader(raw))
	if err != nil {
		return nil, store.ErrBrandingInput
	}
	var out bytes.Buffer
	if err = (&png.Encoder{CompressionLevel: png.BestCompression}).Encode(&out, img); err != nil {
		return nil, err
	}
	if out.Len() > 128<<10 {
		return nil, store.ErrBrandingInput
	}
	return out.Bytes(), nil
}
