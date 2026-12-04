package as2

import (
	"bytes"
	"encoding/base64"
	"errors"
	"io"
	"mime"
	"mime/quotedprintable"
	"net/mail"
	"strings"
)

var (
	// ErrFilePart means the signed content is not one non-multipart file part.
	ErrFilePart = errors.New("signed content is not a single file part")
	// ErrFilePartEncoding means the part uses an unknown transfer encoding.
	ErrFilePartEncoding = errors.New("unsupported Content-Transfer-Encoding")
	// ErrFilePartTooBig means the decoded file exceeds the caller's limit.
	ErrFilePartTooBig = errors.New("file exceeds the custody file limit")
)

// DecodeFilePart decodes the signed content of an AS1 or AS3 message: one
// non-multipart MIME part whose body is the file, never compressed CMS. The name comes from
// Content-Disposition, else the Content-Type name parameter, else "".
func DecodeFilePart(entity []byte, maxFile int64) ([]byte, string, error) {
	part, err := mail.ReadMessage(bytes.NewReader(entity))
	if err != nil {
		return nil, "", ErrFilePart
	}
	values := part.Header["Content-Type"]
	if len(values) != 1 {
		return nil, "", ErrFilePart
	}
	media, params, err := mime.ParseMediaType(strings.TrimSpace(values[0]))
	if err != nil || strings.HasPrefix(media, "multipart/") || strings.HasPrefix(media, "message/") {
		return nil, "", ErrFilePart
	}
	// Compressed content (RFC 3274, AS3 1.1) is not decompressed, so it is
	// refused rather than filed as an opaque blob that looks like the file.
	if (media == "application/pkcs7-mime" || media == "application/x-pkcs7-mime") && strings.EqualFold(params["smime-type"], "compressed-data") {
		return nil, "", ErrFilePart
	}
	name := params["name"]
	if v := part.Header["Content-Disposition"]; len(v) == 1 {
		if _, dparams, err := mime.ParseMediaType(strings.TrimSpace(v[0])); err == nil && dparams["filename"] != "" {
			name = dparams["filename"]
		}
	}
	var decoded io.Reader
	encoding := ""
	if v := part.Header["Content-Transfer-Encoding"]; len(v) == 1 {
		encoding = strings.TrimSpace(v[0])
	} else if len(v) > 1 {
		return nil, "", ErrFilePartEncoding
	}
	switch strings.ToLower(encoding) {
	case "base64":
		decoded = base64.NewDecoder(base64.StdEncoding, part.Body)
	case "quoted-printable":
		decoded = quotedprintable.NewReader(part.Body)
	case "", "7bit", "8bit", "binary":
		decoded = part.Body
	default:
		return nil, "", ErrFilePartEncoding
	}
	data, err := io.ReadAll(io.LimitReader(decoded, maxFile+1))
	if err != nil {
		return nil, "", ErrFilePart
	}
	if int64(len(data)) > maxFile {
		return nil, "", ErrFilePartTooBig
	}
	return data, name, nil
}
