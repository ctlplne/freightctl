package as2

import (
	"errors"
	"testing"
)

func TestDecodeFilePartTakesOneFileAndRefusesWrappers(t *testing.T) {
	data, name, err := DecodeFilePart([]byte("Content-Type: application/edi-x12\r\nContent-Disposition: attachment; filename=\"a.x12\"\r\nContent-Transfer-Encoding: base64\r\n\r\nSVNBKjAw\r\n"), 1<<10)
	if err != nil || string(data) != "ISA*00" || name != "a.x12" {
		t.Fatal(string(data), name, err)
	}
	for label, c := range map[string]struct {
		entity string
		want   error
	}{
		"compressed CMS":    {"Content-Type: application/pkcs7-mime; smime-type=compressed-data; name=smime.p7z\r\n\r\nxx", ErrFilePart},
		"compressed legacy": {"Content-Type: application/x-pkcs7-mime; smime-type=Compressed-Data\r\n\r\nxx", ErrFilePart},
		"multipart":         {"Content-Type: multipart/mixed; boundary=b\r\n\r\n--b--\r\n", ErrFilePart},
		"two content types": {"Content-Type: text/plain\r\nContent-Type: text/plain\r\n\r\nxx", ErrFilePart},
		"unknown encoding":  {"Content-Type: text/plain\r\nContent-Transfer-Encoding: x-uuencode\r\n\r\nxx", ErrFilePartEncoding},
		"over the limit":    {"Content-Type: text/plain\r\n\r\n" + string(make([]byte, 1025)), ErrFilePartTooBig},
	} {
		if _, _, err := DecodeFilePart([]byte(c.entity), 1<<10); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", label, err, c.want)
		}
	}
}
