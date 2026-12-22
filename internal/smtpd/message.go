package smtpd

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"errors"
	"html"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"net/textproto"
	"path"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"github.com/ctlplne/freightctl/internal/vpath"
)

// A refusal is an SMTP reply the client can act on: a 4xx says "try again
// later", a 5xx says "this message will never be accepted as sent".
type refusal struct {
	code   int
	status string
	text   string
	reason string // stable log code
}

func (r *refusal) Error() string { return r.reason }

func refuse(code int, status, text, reason string) *refusal {
	return &refusal{code: code, status: status, text: text, reason: reason}
}

var (
	errTooBig       = refuse(552, "5.3.4", "message exceeds the mail drop size limit", "message_too_big")
	errBareLine     = refuse(550, "5.6.0", "bare CR or LF in message; lines must end with CRLF", "bare_line_ending")
	errLongLine     = refuse(550, "5.6.0", "line longer than 1000 octets", "line_too_long")
	errMalformed    = refuse(550, "5.6.0", "message is not valid RFC 5322 / MIME", "malformed_message")
	errMessageID    = refuse(550, "5.6.0", "exactly one Message-ID header is required so a resend is recognized", "message_id_required")
	errNoAttachment = refuse(550, "5.6.0", "message carries no attachment", "no_attachment")
	errAttachments  = refuse(552, "5.3.4", "too many attachments or MIME parts", "too_many_attachments")
	errEncoding     = refuse(550, "5.6.0", "unsupported Content-Transfer-Encoding", "unsupported_encoding")
	errFileTooBig   = refuse(552, "5.3.4", "an attachment exceeds the custody file limit", "attachment_too_big")
	errMemoryFull   = refuse(451, "4.3.2", "mail drop busy, try again later", "memory_full")
)

// errDrain means the client kept sending far past the limit; the session
// is closed rather than read further.
var errDrain = errors.New("data exceeded the drain bound")

// readData reads one DATA body up to the lone "." line. It removes dot
// stuffing, and it refuses bare CR or LF (the ambiguity "SMTP smuggling"
// exploits) and lines over 1000 octets. Only CRLF "." CRLF ends the body.
// Bytes past max are counted and discarded so the reply can still be sent,
// but a client that keeps going past twice the limit loses the connection.
// take asks for the memory each line needs; when there is none the message
// is refused for now, in the same way.
func readData(r *bufio.Reader, max int64, take func(int) error) ([]byte, *refusal, error) {
	var body bytes.Buffer
	var verdict *refusal
	var drained int64
	lineStart, lineLen := true, 0
	for {
		chunk, err := r.ReadSlice('\n')
		if err != nil && err != bufio.ErrBufferFull {
			return nil, nil, err
		}
		complete := err == nil
		drained += int64(len(chunk))
		if drained > 2*max+(1<<20) {
			return nil, nil, errDrain
		}
		if lineStart && complete && string(chunk) == ".\r\n" {
			break
		}
		if lineStart && len(chunk) > 0 && chunk[0] == '.' {
			chunk = chunk[1:]
		}
		lineLen += len(chunk)
		// content is the line without its terminator. A partial chunk (a line
		// longer than the read buffer) is already over the length limit; its
		// last byte may be the CR of a CRLF split across reads.
		content := bytes.TrimSuffix(chunk, []byte{'\r'})
		if complete {
			if len(chunk) < 2 || chunk[len(chunk)-2] != '\r' {
				verdict = first(verdict, errBareLine)
				content = chunk[:len(chunk)-1]
			} else {
				content = chunk[:len(chunk)-2]
			}
		}
		if bytes.IndexByte(content, '\r') >= 0 {
			verdict = first(verdict, errBareLine)
		}
		if lineLen > 1000 {
			verdict = first(verdict, errLongLine)
		}
		if int64(body.Len()+len(chunk)) > max {
			verdict = first(verdict, errTooBig)
		} else if verdict == nil {
			if take(len(chunk)) != nil {
				verdict = errMemoryFull
			} else {
				body.Write(chunk)
			}
		}
		lineStart = complete
		if complete {
			lineLen = 0
		}
	}
	if verdict != nil {
		return nil, verdict, nil
	}
	return body.Bytes(), nil, nil
}

func first(current, next *refusal) *refusal {
	if current != nil {
		return current
	}
	return next
}

type attachment struct {
	name string
	data []byte
}

type message struct {
	id          string
	attachments []attachment
	// subject and note are the sender's Subject and first plain-text body,
	// kept only for a secure-mail notification: bounded, decoded, control
	// characters other than line breaks removed.
	subject, note string
	// receipt marks a partner's signed receipt for one of our AS1 messages.
	receipt bool
}

var messageIDPattern = regexp.MustCompile(`^<[\x21-\x3b\x3d\x3f-\x7e]{1,250}>$`)

// parseMessage extracts the Message-ID and every attachment: any leaf part
// whose Content-Disposition is "attachment" or that carries a filename. Text
// bodies are not stored. Nesting, part count and decoded sizes are bounded.
func parseMessage(raw []byte, maxAttachments int, maxFile int64) (*message, *refusal) {
	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return nil, errMalformed
	}
	ids := m.Header["Message-Id"]
	if len(ids) != 1 || !messageIDPattern.MatchString(strings.TrimSpace(ids[0])) {
		return nil, errMessageID
	}
	out := &message{id: strings.TrimSpace(ids[0])}
	w := walker{maxAttachments: maxAttachments, maxFile: maxFile, names: map[string]bool{"ready.json": true}}
	if r := w.walk(textproto.MIMEHeader(m.Header), m.Body, 0); r != nil {
		return nil, r
	}
	if len(w.found) == 0 {
		return nil, errNoAttachment
	}
	out.attachments = w.found
	subject := m.Header.Get("Subject")
	if decoded, err := new(mime.WordDecoder).DecodeHeader(subject); err == nil {
		subject = decoded
	}
	out.subject = cleanText(strings.Join(strings.Fields(subject), " "), 200)
	if w.note == "" {
		w.note = w.htmlNote
	}
	out.note = cleanText(w.note, maxNote)
	return out, nil
}

type walker struct {
	maxAttachments int
	maxFile        int64
	parts          int
	names          map[string]bool
	found          []attachment
	note           string
	noted          bool
	// The first HTML body, as text: the note when no plain-text body came.
	htmlNote  string
	htmlNoted bool
}

// maxNote bounds the sender's note carried into a secure-mail notification.
const maxNote = 4000

// cleanText keeps valid UTF-8 text up to max runes, with LF line breaks and
// no other control characters, so it can be placed in a new message safely.
func cleanText(v string, max int) string {
	v = strings.ToValidUTF8(strings.ReplaceAll(v, "\r\n", "\n"), "")
	var b strings.Builder
	n := 0
	for _, r := range v {
		if n >= max {
			break
		}
		if r == '\t' {
			r = ' '
		}
		if r != '\n' && (unicode.IsControl(r) || r == unicode.ReplacementChar || unicode.Is(unicode.Cf, r)) {
			continue
		}
		b.WriteRune(r)
		n++
	}
	return strings.TrimSpace(b.String())
}

func (w *walker) walk(h textproto.MIMEHeader, body io.Reader, depth int) *refusal {
	w.parts++
	if w.parts > 128 || depth > 4 {
		return errAttachments
	}
	mediaType, params := "text/plain", map[string]string{}
	if v := h.Get("Content-Type"); v != "" {
		var err error
		if mediaType, params, err = mime.ParseMediaType(v); err != nil {
			return errMalformed
		}
	}
	if strings.HasPrefix(mediaType, "multipart/") {
		if params["boundary"] == "" {
			return errMalformed
		}
		mr := multipart.NewReader(body, params["boundary"])
		for {
			p, err := mr.NextRawPart()
			if err == io.EOF {
				return nil
			}
			if err != nil {
				return errMalformed
			}
			if r := w.walk(p.Header, p, depth+1); r != nil {
				return r
			}
		}
	}
	disposition, dparams := "", map[string]string{}
	if v := h.Get("Content-Disposition"); v != "" {
		var err error
		if disposition, dparams, err = mime.ParseMediaType(v); err != nil {
			return errMalformed
		}
	}
	name := dparams["filename"]
	if name == "" {
		name = params["name"]
	}
	if disposition != "attachment" && name == "" {
		// A text body, not a file. The first plain-text one in UTF-8 or
		// ASCII is kept as the sender's note; without one, the text of the
		// first HTML body (never its markup). Others are not stored.
		charset := strings.ToLower(params["charset"])
		plain, rich := mediaType == "text/plain" && !w.noted, mediaType == "text/html" && !w.htmlNoted
		if !plain && !rich || charset != "" && charset != "utf-8" && charset != "us-ascii" {
			return nil
		}
		if plain {
			w.noted = true
		} else {
			w.htmlNoted = true
		}
		var text io.Reader
		switch strings.ToLower(strings.TrimSpace(h.Get("Content-Transfer-Encoding"))) {
		case "base64":
			text = base64.NewDecoder(base64.StdEncoding, body)
		case "quoted-printable":
			text = quotedprintable.NewReader(body)
		case "", "7bit", "8bit":
			text = body
		default:
			return nil
		}
		limit := int64(maxNote * 4)
		if rich {
			limit = maxHTMLNote
		}
		data, err := io.ReadAll(io.LimitReader(text, limit))
		if err != nil {
			return nil
		}
		if rich {
			w.htmlNote = htmlText(string(data))
		} else {
			w.note = string(data)
		}
		return nil
	}
	if len(w.found) >= w.maxAttachments {
		return errAttachments
	}
	var decoded io.Reader
	switch strings.ToLower(strings.TrimSpace(h.Get("Content-Transfer-Encoding"))) {
	case "base64":
		decoded = base64.NewDecoder(base64.StdEncoding, body)
	case "quoted-printable":
		decoded = quotedprintable.NewReader(body)
	case "", "7bit", "8bit", "binary":
		decoded = body
	default:
		return errEncoding
	}
	data, err := io.ReadAll(io.LimitReader(decoded, w.maxFile+1))
	if err != nil {
		return errMalformed
	}
	if int64(len(data)) > w.maxFile {
		return errFileTooBig
	}
	w.found = append(w.found, attachment{name: w.uniqueName(name, len(w.found)+1), data: data})
	return nil
}

// uniqueName keeps the sender's base name when it is a safe single path
// element; otherwise, or on a repeat, it uses a numbered name. "ready.json"
// is reserved for the manifest.
func (w *walker) uniqueName(raw string, n int) string {
	if decoded, err := new(mime.WordDecoder).DecodeHeader(raw); err == nil {
		raw = decoded
	}
	name := path.Base(strings.ReplaceAll(raw, `\`, "/"))
	ok := name != "" && name != "." && name != ".." && name != "/" && len(name) <= 200 && strings.IndexFunc(name, func(r rune) bool { return unicode.IsControl(r) || r == unicode.ReplacementChar }) < 0
	if ok {
		if c, err := vpath.Canonical("/" + name); err != nil || c != "/"+name || vpath.ControlPath(c) {
			ok = false
		}
	}
	if !ok {
		name = "attachment-" + strconv.Itoa(n) + ".bin"
	}
	if w.names[strings.ToLower(name)] {
		name = strconv.Itoa(n) + "-" + name
	}
	w.names[strings.ToLower(name)] = true
	return name
}

// maxHTMLNote bounds how much of an HTML body is read for its text: markup
// takes room, the note itself is still at most maxNote characters.
const maxHTMLNote = 256 << 10

// htmlText keeps the words of an HTML body and drops everything else:
// tags, comments, scripts, styles and the head, links reduced to their
// visible text. Block elements become line breaks and character references
// are decoded. Like reading a printed letter aloud: the words survive, the
// letterhead, images and hidden ink do not. The result is plain text that
// cleanText then bounds; no markup ever reaches a notification.
func htmlText(src string) string {
	var b strings.Builder
	space := func() {
		if s := b.String(); s != "" && s[len(s)-1] != ' ' && s[len(s)-1] != '\n' {
			b.WriteByte(' ')
		}
	}
	skip := ""
	for i := 0; i < len(src); {
		switch {
		case strings.HasPrefix(src[i:], "<!--"):
			end := strings.Index(src[i+4:], "-->")
			if end < 0 {
				i = len(src)
			} else {
				i += 4 + end + 3
			}
		case src[i] == '<':
			end := strings.IndexByte(src[i:], '>')
			if end < 0 {
				i = len(src)
				break
			}
			tag := strings.ToLower(strings.TrimSpace(src[i+1 : i+end]))
			i += end + 1
			closing := strings.HasPrefix(tag, "/")
			name := strings.TrimPrefix(tag, "/")
			if j := strings.IndexAny(name, " \t\r\n/"); j >= 0 {
				name = name[:j]
			}
			if skip != "" {
				if closing && name == skip {
					skip = ""
				}
				break
			}
			switch name {
			case "script", "style", "head", "title", "template", "noscript":
				if !closing {
					skip = name
				}
			case "br", "p", "div", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6", "blockquote", "pre", "table", "ul", "ol", "hr":
				b.WriteByte('\n')
			case "td", "th":
				space()
			}
		default:
			end := strings.IndexByte(src[i:], '<')
			if end < 0 {
				end = len(src) - i
			}
			if run := src[i : i+end]; skip == "" {
				if words := strings.Fields(run); len(words) == 0 {
					space()
				} else {
					if strings.ContainsRune(" \t\r\n", rune(run[0])) {
						space()
					}
					b.WriteString(html.UnescapeString(strings.Join(words, " ")))
					if strings.ContainsRune(" \t\r\n", rune(run[len(run)-1])) {
						space()
					}
				}
			}
			i += end
		}
	}
	// Collapse runs of blank lines left by nested blocks.
	lines := strings.Split(b.String(), "\n")
	var out []string
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if l == "" && (len(out) == 0 || out[len(out)-1] == "") {
			continue
		}
		out = append(out, l)
	}
	return strings.TrimSpace(strings.Join(out, "\n"))
}
