package api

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

// The branding body holds a logo, so it has its own bound, but it is as
// strict as ordinary control input.
func TestDecodeBrandingIsStrict(t *testing.T) {
	var in brandingRequest
	if err := decodeBranding([]byte(`{"expected_revision":0,"display_name":"Acme","accent":"#176249","message":"","keep_logo":false}`), &in); err != nil || in.DisplayName != "Acme" {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"duplicate key":  `{"display_name":"Acme","display_name":"Evil","accent":"#176249"}`,
		"unknown key":    `{"display_name":"Acme","accent":"#176249","color":"red"}`,
		"trailing value": `{"display_name":"Acme","accent":"#176249"} {}`,
		"an array":       `[{"display_name":"Acme"}]`,
		"bad utf-8":      "{\"display_name\":\"\xff\"}",
		"empty":          ``,
	} {
		if err := decodeBranding([]byte(body), &brandingRequest{}); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if err := decodeBranding(bytes.Repeat([]byte(" "), brandingBodyMax+1), &brandingRequest{}); err == nil {
		t.Error("an oversize body was accepted")
	}
}
