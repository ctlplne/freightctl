package branding

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"image"
	"image/color"
	"image/png"
	"testing"
)

// pngWithText encodes a side x side PNG and slips a tEXt chunk carrying
// marker in front of IEND, as a crafted upload might.
func pngWithText(t *testing.T, side int, marker string) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, side, side))
	for y := 0; y < side; y++ {
		for x := 0; x < side; x++ {
			img.Set(x, y, color.RGBA{R: uint8(x * 7), G: uint8(y * 5), B: 0x80, A: 0xff})
		}
	}
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		t.Fatal(err)
	}
	raw := b.Bytes()
	iend := bytes.LastIndex(raw, []byte("IEND")) - 4
	data := append([]byte("Comment\x00"), marker...)
	chunk := make([]byte, 8, 12+len(data))
	binary.BigEndian.PutUint32(chunk, uint32(len(data)))
	copy(chunk[4:], "tEXt")
	chunk = append(chunk, data...)
	chunk = binary.BigEndian.AppendUint32(chunk, crc32.ChecksumIEEE(append([]byte("tEXt"), data...)))
	return append(append(append([]byte{}, raw[:iend]...), chunk...), raw[iend:]...)
}

// TestNormalizeLogoKeepsPixelsAndDropsEverythingElse decodes and
// re-encodes a PNG hiding a text chunk and refuses unreadable, too small,
// too large and non-PNG input before decoding pixels.
func TestNormalizeLogoKeepsPixelsAndDropsEverythingElse(t *testing.T) {
	logo := pngWithText(t, 64, "hidden-marker")
	out, err := NormalizeLogo(logo)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(out, []byte("hidden-marker")) || bytes.Contains(out, []byte("tEXt")) {
		t.Fatal("the text chunk survived")
	}
	a, _ := png.Decode(bytes.NewReader(logo))
	b, err := png.Decode(bytes.NewReader(out))
	if err != nil || a.Bounds() != b.Bounds() {
		t.Fatal("the picture changed size", err)
	}
	for y := 0; y < 64; y++ {
		for x := 0; x < 64; x++ {
			if a.At(x, y) != b.At(x, y) {
				r1, g1, b1, a1 := a.At(x, y).RGBA()
				r2, g2, b2, a2 := b.At(x, y).RGBA()
				if r1 != r2 || g1 != g2 || b1 != b2 || a1 != a2 {
					t.Fatalf("pixel %d,%d changed", x, y)
				}
			}
		}
	}
	for name, raw := range map[string][]byte{
		"empty":        nil,
		"a GIF":        append([]byte("GIF89a"), bytes.Repeat([]byte{1}, 64)...),
		"8 pixels":     pngWithText(t, 8, "x"),
		"600 pixels":   pngWithText(t, 600, "x"),
		"truncated":    logo[:len(logo)/2],
		"over 64 KiB":  append(append([]byte{}, logo...), bytes.Repeat([]byte{0}, 64<<10)...),
		"bad checksum": append(append([]byte{}, logo[:40]...), append([]byte{logo[40] ^ 0xff}, logo[41:]...)...),
	} {
		if _, err := NormalizeLogo(raw); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}
