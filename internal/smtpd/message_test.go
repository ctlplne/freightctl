package smtpd

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

func data(t *testing.T, wire string, max int64) ([]byte, *refusal, string) {
	t.Helper()
	r := bufio.NewReaderSize(strings.NewReader(wire), 4096)
	body, verdict, err := readData(r, max, unlimited)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	rest, _ := r.ReadString(0)
	return body, verdict, rest
}

func TestDataEndsOnlyAtCRLFDotCRLFAndUnstuffs(t *testing.T) {
	body, verdict, rest := data(t, "a\r\n..b\r\n.c\r\n.\r\nQUIT\r\n", 1<<10)
	if verdict != nil || string(body) != "a\r\n.b\r\nc\r\n" || rest != "QUIT\r\n" {
		t.Fatalf("body %q verdict %v rest %q", body, verdict, rest)
	}
}

// SMTP smuggling relies on a server treating "\n.\n" or "\r.\r" as the end of
// data while the next hop does not. Neither ends the body here, and the
// message carrying them is refused as a whole.
func TestDataRefusesBareLineEndingsWithoutEndingEarly(t *testing.T) {
	for _, wire := range []string{
		"a\n.\nMAIL FROM:<x>\r\n.\r\n",
		"a\r\n.\r\r\nb\r\n.\r\n",
		"a\rb\r\n.\r\n",
	} {
		body, verdict, rest := data(t, wire, 1<<10)
		if verdict != errBareLine || body != nil || rest != "" {
			t.Fatalf("%q: verdict %v body %q rest %q", wire, verdict, body, rest)
		}
	}
}

func TestDataBoundsLineLengthAndSizeButDrainsToTheEnd(t *testing.T) {
	if _, verdict, rest := data(t, strings.Repeat("x", 1001)+"\r\n.\r\nNOOP\r\n", 1<<20); verdict != errLongLine || rest != "NOOP\r\n" {
		t.Fatalf("long line: %v %q", verdict, rest)
	}
	if _, verdict, rest := data(t, strings.Repeat("y", 9000)+"\r\n.\r\nNOOP\r\n", 1<<20); verdict != errLongLine || rest != "NOOP\r\n" {
		t.Fatalf("line past the read buffer: %v %q", verdict, rest)
	}
	if _, verdict, rest := data(t, strings.Repeat("z\r\n", 600)+".\r\nNOOP\r\n", 1024); verdict != errTooBig || rest != "NOOP\r\n" {
		t.Fatalf("size: %v %q", verdict, rest)
	}
	r := bufio.NewReaderSize(strings.NewReader(strings.Repeat("w\r\n", 400000)+".\r\n"), 4096)
	if _, _, err := readData(r, 1024, unlimited); err != errDrain {
		t.Fatalf("a client far past the limit keeps the connection: %v", err)
	}
}

func mixed(parts ...string) string {
	return "From: a@example.org\r\nMessage-ID: <m1@example.org>\r\nMIME-Version: 1.0\r\n" +
		"Content-Type: multipart/mixed; boundary=b1\r\n\r\npreamble\r\n" + strings.Join(parts, "") + "--b1--\r\n"
}

func part(headers, body string) string { return "--b1\r\n" + headers + "\r\n" + body + "\r\n" }

func TestParseKeepsAttachmentsDecodedAndNamesSafe(t *testing.T) {
	bin := []byte{0, 1, 2, 0xff, '\r', '\n', 'x'}
	raw := mixed(
		part("Content-Type: text/plain\r\n", "hello, see attached"),
		part("Content-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"invoice.csv\"\r\nContent-Transfer-Encoding: base64\r\n", base64.StdEncoding.EncodeToString(bin)),
		part("Content-Type: text/csv; name=\"../../etc/passwd\"\r\nContent-Transfer-Encoding: quoted-printable\r\n", "a=3Db"),
		part("Content-Disposition: attachment; filename=\"Invoice.csv\"\r\n", "dup"),
		part("Content-Disposition: attachment; filename=\"ready.json\"\r\n", "{}"),
		part("Content-Disposition: attachment; filename*=UTF-8''r%C3%A9sum%C3%A9.txt\r\n", "cv"),
		part("Content-Disposition: attachment; filename=\"=?utf-8?q?a=01b?=\"\r\n", "ctl"),
	)
	m, verdict := parseMessage([]byte(raw), 16, 1<<20)
	if verdict != nil {
		t.Fatal(verdict)
	}
	want := []attachment{{"invoice.csv", bin}, {"passwd", []byte("a=b")}, {"3-Invoice.csv", []byte("dup")}, {"4-ready.json", []byte("{}")}, {"résumé.txt", []byte("cv")}, {"attachment-6.bin", []byte("ctl")}}
	if m.id != "<m1@example.org>" || len(m.attachments) != len(want) {
		t.Fatalf("got %+v", m)
	}
	for i, a := range m.attachments {
		if a.name != want[i].name || !bytes.Equal(a.data, want[i].data) {
			t.Fatalf("attachment %d: %q %q, want %q %q", i, a.name, a.data, want[i].name, want[i].data)
		}
	}
}

func TestParseRefusesWhatCannotBeStoredAsSent(t *testing.T) {
	one := part("Content-Disposition: attachment; filename=f\r\n", "x")
	cases := map[string]struct {
		raw string
		max int
		err *refusal
	}{
		"no message id":     {strings.Replace(mixed(one), "Message-ID: <m1@example.org>\r\n", "", 1), 4, errMessageID},
		"two message ids":   {strings.Replace(mixed(one), "MIME-Version", "Message-ID: <m2@example.org>\r\nMIME-Version", 1), 4, errMessageID},
		"no attachment":     {mixed(part("Content-Type: text/plain\r\n", "just text")), 4, errNoAttachment},
		"too many":          {mixed(one, one, one), 2, errAttachments},
		"encoding":          {mixed(part("Content-Disposition: attachment; filename=f\r\nContent-Transfer-Encoding: x-uuencode\r\n", "x")), 4, errEncoding},
		"too big":           {mixed(part("Content-Disposition: attachment; filename=f\r\n", strings.Repeat("x", 2000))), 4, errFileTooBig},
		"no boundary":       {"Message-ID: <m@x>\r\nContent-Type: multipart/mixed\r\n\r\nx\r\n", 4, errMalformed},
		"deep nesting":      {nested(6), 4, errAttachments},
		"control in header": {mixed(part("Content-Disposition: attachment; filename=\"a\x01b\"\r\n", "x")), 4, errMalformed},
	}
	for name, c := range cases {
		if _, verdict := parseMessage([]byte(c.raw), c.max, 1024); verdict != c.err {
			t.Errorf("%s: %v, want %v", name, verdict, c.err)
		}
	}
}

func nested(depth int) string {
	s := "Content-Disposition: attachment; filename=f\r\n\r\nx\r\n"
	for i := depth; i > 0; i-- {
		b := "n" + string(rune('a'+i))
		s = "Content-Type: multipart/mixed; boundary=" + b + "\r\n\r\n--" + b + "\r\n" + s + "--" + b + "--\r\n"
	}
	return "Message-ID: <m@x>\r\n" + s
}

func TestConfigDefaultsAndBounds(t *testing.T) {
	c, err := ParseConfig(strings.NewReader(`{"schema_version":1,"domain":"files.example.net","routes":[{"name":"invoices","directory":"/inbound/mail"}]}`))
	if err != nil || c.MaxMessageBytes != 10<<20 || c.MaxAttachments != 16 || c.MaxSessions != 32 || c.MaxReceiving != 8 {
		t.Fatalf("%+v %v", c, err)
	}
	for _, bad := range []string{
		`{"schema_version":1,"domain":"files.example.net","routes":[]}`,
		`{"schema_version":1,"domain":"Files.Example.Net","routes":[{"name":"a","directory":"/a"}]}`,
		`{"schema_version":1,"domain":"x.net","routes":[{"name":"a","directory":"/"}]}`,
		`{"schema_version":1,"domain":"x.net","routes":[{"name":"a","directory":"/a/../b"}]}`,
		`{"schema_version":1,"domain":"x.net","routes":[{"name":"a","directory":"/a"},{"name":"a","directory":"/b"}]}`,
		`{"schema_version":1,"domain":"x.net","routes":[{"name":"A","directory":"/a"}]}`,
		`{"schema_version":1,"domain":"x.net","routes":[{"name":"a","directory":"/a"}],"max_message_bytes":999999999}`,
		`{"schema_version":1,"domain":"x.net","routes":[{"name":"a","directory":"/a"}],"relay":true}`,
		`{"schema_version":2,"domain":"x.net","routes":[{"name":"a","directory":"/a"}]}`,
	} {
		if _, err := ParseConfig(strings.NewReader(bad)); err != ErrConfiguration {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestPlainCredentialShape(t *testing.T) {
	tenant, partner := "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
	token := strings.Repeat("a", 64)
	enc := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	if s, ok := plainScope(enc("\x00" + tenant + "/" + partner + "\x00" + token)); !ok || s.Tenant != tenant || s.Partner != partner || s.TokenHash == "" {
		t.Fatal("valid PLAIN refused")
	}
	for _, bad := range []string{
		enc("other\x00" + tenant + "/" + partner + "\x00" + token),
		enc("\x00" + tenant + "\x00" + token),
		enc("\x00" + tenant + "/" + partner + "\x00short"),
		enc("\x00" + tenant + "/" + partner + "\x00" + token + "\x00x"),
		"not base64!",
	} {
		if _, ok := plainScope(bad); ok {
			t.Errorf("accepted %q", bad)
		}
	}
}

// An HTML-only message carries its words as the note, never its markup;
// a plain-text body, when there is one, wins.
func TestHTMLBodyBecomesAPlainNote(t *testing.T) {
	htmlBody := `<html><head><title>x</title><style>p{color:red}</style><script>alert(1)</script></head><body>` +
		`<p>Dear Ana,</p><p>Hello<b>x</b> world &amp; please find the <a href="https://evil.example/">invoices</a> attached.<br>` +
		`Total:&nbsp;&euro;990.00</p><!-- tracking --><img src="https://track.example/p.gif"><table><tr><td>Line</td><td>1</td></tr></table></body></html>`
	raw := mixed(
		part("Content-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n", strings.ReplaceAll(htmlBody, "=", "=3D")),
		part("Content-Disposition: attachment; filename=\"invoice.csv\"\r\n", "a,b"),
	)
	m, verdict := parseMessage([]byte(raw), 16, 1<<20)
	if verdict != nil {
		t.Fatal(verdict)
	}
	// Paragraphs keep a blank line between them; "Hello<b>x</b>" renders
	// as one word, as a browser shows it.
	want := "Dear Ana,\n\nHellox world & please find the invoices attached.\nTotal:\u00a0€990.00\n\nLine 1"
	if m.note != want {
		t.Fatalf("note %q, want %q", m.note, want)
	}
	for _, leak := range []string{"<", "evil.example", "track.example", "alert", "color", "tracking"} {
		if strings.Contains(m.note, leak) {
			t.Fatalf("the note carries %q: %q", leak, m.note)
		}
	}
	both := mixed(
		part("Content-Type: text/html\r\n", "<p>rich</p>"),
		part("Content-Type: text/plain\r\n", "plain words"),
		part("Content-Disposition: attachment; filename=\"a.txt\"\r\n", "a"),
	)
	if m, _ = parseMessage([]byte(both), 16, 1<<20); m.note != "plain words" {
		t.Fatalf("with both bodies the note is %q", m.note)
	}
}

func unlimited(int) error { return nil }

// When other messages hold all the memory, a message is refused for now. The
// rest of it is read and dropped, so the session goes on.
func TestDataWithoutMemoryIsRefusedForNow(t *testing.T) {
	left := 20
	take := func(n int) error {
		if n > left {
			return errors.New("none left")
		}
		left -= n
		return nil
	}
	r := bufio.NewReader(strings.NewReader("first line\r\nsecond line\r\nthird line\r\n.\r\nQUIT\r\n"))
	body, verdict, err := readData(r, 1<<20, take)
	if body != nil || verdict != errMemoryFull || verdict.code != 451 || err != nil {
		t.Fatal(string(body), verdict, err)
	}
	if next, _ := r.ReadString('\n'); next != "QUIT\r\n" {
		t.Fatalf("the session is out of step: %q", next)
	}
}
