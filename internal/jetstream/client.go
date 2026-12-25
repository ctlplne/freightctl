// Package jetstream is a minimal NATS JetStream publisher. Think of a post
// office counter that stamps every parcel: freightctl hands over one file
// with a tracking number (Nats-Msg-Id), and the counter answers with the
// shelf and position where it stored it, or says "already have this one"
// when the same tracking number comes back within its duplicate window.
// If the answer is lost on the way back, freightctl does not guess; it can
// ask the shelf, read-only, whether the parcel is there.
package jetstream

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/egress"
)

var (
	ErrProtocol     = errors.New("malformed NATS server response")
	ErrNoTLS        = errors.New("NATS server does not require TLS")
	ErrAuth         = errors.New("NATS server refused the credentials")
	ErrNoResponders = errors.New("no JetStream stream accepts this subject")
	ErrNoAck        = errors.New("no publish acknowledgment before the deadline")
	ErrNotFound     = errors.New("no stored message for this subject")
	ErrTooLarge     = errors.New("message exceeds the server's maximum payload")
)

// AckError is a JetStream API error, for example a wrong expected stream.
type AckError struct {
	Code        int    `json:"code"`
	ErrCode     int    `json:"err_code"`
	Description string `json:"description"`
}

func (e *AckError) Error() string {
	return fmt.Sprintf("JetStream refused: %d/%d %s", e.Code, e.ErrCode, e.Description)
}

// PubAck is the stream's receipt: where the message is stored and whether it
// was recognized as a duplicate of an earlier publish with the same id.
type PubAck struct {
	Stream    string    `json:"stream"`
	Sequence  uint64    `json:"seq"`
	Duplicate bool      `json:"duplicate,omitempty"`
	Error     *AckError `json:"error,omitempty"`
}

type Destination struct {
	Address    string
	ServerName string
	CAPEM      []byte
	User       string
	Password   []byte
}

type info struct {
	MaxPayload  int64 `json:"max_payload"`
	TLSRequired bool  `json:"tls_required"`
	Headers     bool  `json:"headers"`
	JetStream   bool  `json:"jetstream"`
	AuthNeeded  bool  `json:"auth_required"`
}

type Conn struct {
	c          net.Conn
	r          *bufio.Reader
	maxPayload int64
	inbox      string
	sid        int
	timeout    time.Duration
}

var (
	subjectPattern = regexp.MustCompile(`^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+){0,15}$`)
	streamPattern  = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
)

func ValidSubject(s string) bool { return len(s) <= 255 && subjectPattern.MatchString(s) }
func ValidStream(s string) bool  { return streamPattern.MatchString(s) }

const maxLine = 64 << 10

func readLine(r *bufio.Reader) (string, error) {
	var line []byte
	for {
		part, isPrefix, err := r.ReadLine()
		if err != nil {
			return "", err
		}
		line = append(line, part...)
		if len(line) > maxLine {
			return "", ErrProtocol
		}
		if !isPrefix {
			return string(line), nil
		}
	}
}

// Dial connects, requires TLS 1.3 before credentials, authenticates and
// subscribes one private reply inbox.
func Dial(ctx context.Context, d Destination) (*Conn, error) {
	raw, err := egress.Dial(ctx, d.Address, 5*time.Second)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*Conn, error) {
		raw.Close()
		return nil, err
	}
	_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
	line, err := readLine(bufio.NewReaderSize(raw, 4096))
	if err != nil || !strings.HasPrefix(line, "INFO ") {
		return fail(ErrProtocol)
	}
	var i info
	if json.Unmarshal([]byte(line[5:]), &i) != nil {
		return fail(ErrProtocol)
	}
	if !i.TLSRequired {
		return fail(ErrNoTLS)
	}
	if !i.Headers || i.MaxPayload < 1 {
		return fail(ErrProtocol)
	}
	secured, err := secure.UpgradeClientTLS(ctx, raw, d.ServerName, d.CAPEM)
	if err != nil {
		return fail(err)
	}
	c := &Conn{c: secured, r: bufio.NewReaderSize(secured, 64<<10), maxPayload: min(i.MaxPayload, 64<<20), timeout: 10 * time.Second}
	connect, _ := json.Marshal(map[string]any{"verbose": false, "pedantic": false, "tls_required": true, "user": d.User, "pass": string(d.Password),
		"name": "freightctl", "lang": "go", "version": "1", "protocol": 1, "headers": true, "no_responders": true, "echo": false})
	inbox := make([]byte, 16)
	secure.FillRandom(inbox)
	c.inbox = "_INBOX.freightctl." + fmt.Sprintf("%x", inbox)
	c.sid = 1
	c.deadline(ctx)
	if _, err = fmt.Fprintf(c.c, "CONNECT %s\r\nPING\r\nSUB %s.* %d\r\nPING\r\n", connect, c.inbox, c.sid); err != nil {
		c.c.Close()
		return nil, err
	}
	for pongs := 0; pongs < 2; {
		line, err := readLine(c.r)
		switch {
		case err != nil:
			c.c.Close()
			return nil, err
		case line == "PONG":
			pongs++
		case line == "PING":
			fmt.Fprint(c.c, "PONG\r\n")
		case strings.HasPrefix(line, "-ERR"):
			c.c.Close()
			if strings.Contains(strings.ToLower(line), "authorization") || strings.Contains(strings.ToLower(line), "authentication") {
				return nil, ErrAuth
			}
			return nil, fmt.Errorf("NATS server error: %s", strings.TrimSpace(line[4:]))
		case strings.HasPrefix(line, "INFO ") || line == "+OK":
		default:
			c.c.Close()
			return nil, ErrProtocol
		}
	}
	return c, nil
}

func (c *Conn) MaxPayload() int64 { return c.maxPayload }

func (c *Conn) deadline(ctx context.Context) {
	d := time.Now().Add(c.timeout)
	if t, ok := ctx.Deadline(); ok && t.Before(d) {
		d = t
	}
	_ = c.c.SetDeadline(d)
}

func (c *Conn) Close() error { return c.c.Close() }

// PeerCertificateNotAfter is when the certificate the NATS server presented
// on this connection's TLS session stops being valid.
func (c *Conn) PeerCertificateNotAfter() time.Time { return secure.PeerCertificateNotAfter(c.c) }

// message is one delivery to the reply inbox.
type message struct {
	subject string
	status  int
	headers map[string]string
	data    []byte
}

func parseHeaders(b []byte) (int, map[string]string, error) {
	lines := strings.Split(strings.TrimSuffix(string(b), "\r\n\r\n"), "\r\n")
	if len(lines) == 0 || !strings.HasPrefix(lines[0], "NATS/1.0") {
		return 0, nil, ErrProtocol
	}
	status := 0
	if fields := strings.Fields(lines[0]); len(fields) >= 2 {
		status, _ = strconv.Atoi(fields[1])
	}
	h := map[string]string{}
	for _, l := range lines[1:] {
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			return 0, nil, ErrProtocol
		}
		h[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	return status, h, nil
}

// await reads until a message arrives on reply, answering server PINGs and
// failing on -ERR. Anything else is a protocol violation.
func (c *Conn) await(ctx context.Context, reply string) (*message, error) {
	c.deadline(ctx)
	for {
		line, err := readLine(c.r)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return nil, ErrNoAck
			}
			return nil, err
		}
		switch {
		case line == "PING":
			if _, err := fmt.Fprint(c.c, "PONG\r\n"); err != nil {
				return nil, err
			}
			continue
		case line == "PONG" || line == "+OK" || strings.HasPrefix(line, "INFO "):
			continue
		case strings.HasPrefix(line, "-ERR"):
			return nil, fmt.Errorf("NATS server error: %s", strings.TrimSpace(line[4:]))
		}
		fields := strings.Fields(line)
		var m message
		var hdrLen, total int
		switch {
		case len(fields) == 4 && fields[0] == "MSG":
			total, err = strconv.Atoi(fields[3])
		case len(fields) == 5 && fields[0] == "MSG":
			total, err = strconv.Atoi(fields[4])
		case len(fields) == 5 && fields[0] == "HMSG":
			hdrLen, err = strconv.Atoi(fields[3])
			if err == nil {
				total, err = strconv.Atoi(fields[4])
			}
		case len(fields) == 6 && fields[0] == "HMSG":
			hdrLen, err = strconv.Atoi(fields[4])
			if err == nil {
				total, err = strconv.Atoi(fields[5])
			}
		default:
			return nil, ErrProtocol
		}
		if err != nil || total < hdrLen || hdrLen < 0 || int64(total) > c.maxPayload+maxLine {
			return nil, ErrProtocol
		}
		body := make([]byte, total+2)
		if _, err = readFull(c.r, body); err != nil {
			return nil, err
		}
		if !bytes.HasSuffix(body, []byte("\r\n")) {
			return nil, ErrProtocol
		}
		body = body[:total]
		m.subject = fields[1]
		if hdrLen > 0 {
			if m.status, m.headers, err = parseHeaders(body[:hdrLen]); err != nil {
				return nil, err
			}
		}
		m.data = body[hdrLen:]
		if m.subject != reply {
			// Only our own inbox is subscribed; a stray delivery is ignored.
			continue
		}
		return &m, nil
	}
}

func readFull(r *bufio.Reader, b []byte) (int, error) {
	n := 0
	for n < len(b) {
		k, err := r.Read(b[n:])
		n += k
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

func (c *Conn) nextReply() string {
	token := make([]byte, 8)
	secure.FillRandom(token)
	return c.inbox + "." + fmt.Sprintf("%x", token)
}

// Publish stores payload on subject with the given message id and returns
// the stream's acknowledgment. expectedStream, when set, makes the server
// refuse rather than store into a different stream.
func (c *Conn) Publish(ctx context.Context, subject, msgID, expectedStream string, extra map[string]string, payload []byte) (*PubAck, error) {
	if !ValidSubject(subject) || msgID == "" || strings.ContainsAny(msgID, "\r\n:") {
		return nil, ErrProtocol
	}
	var h strings.Builder
	h.WriteString("NATS/1.0\r\nNats-Msg-Id: " + msgID + "\r\n")
	if expectedStream != "" {
		h.WriteString("Nats-Expected-Stream: " + expectedStream + "\r\n")
	}
	for k, v := range extra {
		if strings.ContainsAny(k+v, "\r\n") || strings.Contains(k, ":") {
			return nil, ErrProtocol
		}
		h.WriteString(k + ": " + v + "\r\n")
	}
	h.WriteString("\r\n")
	if int64(h.Len()+len(payload)) > c.maxPayload {
		return nil, ErrTooLarge
	}
	reply := c.nextReply()
	c.deadline(ctx)
	if _, err := fmt.Fprintf(c.c, "HPUB %s %s %d %d\r\n%s", subject, reply, h.Len(), h.Len()+len(payload), h.String()); err != nil {
		return nil, ErrNoAck
	}
	if _, err := c.c.Write(append(append([]byte{}, payload...), '\r', '\n')); err != nil {
		return nil, ErrNoAck
	}
	m, err := c.await(ctx, reply)
	if err != nil {
		if errors.Is(err, ErrProtocol) {
			return nil, err
		}
		return nil, ErrNoAck
	}
	if m.status == 503 {
		return nil, ErrNoResponders
	}
	var ack PubAck
	if json.Unmarshal(m.data, &ack) != nil {
		return nil, ErrProtocol
	}
	if ack.Error != nil {
		return nil, ack.Error
	}
	if ack.Stream == "" || ack.Sequence == 0 {
		return nil, ErrProtocol
	}
	return &ack, nil
}

// Request sends a JetStream API request and returns the raw JSON response.
func (c *Conn) Request(ctx context.Context, subject string, payload []byte) ([]byte, error) {
	if !strings.HasPrefix(subject, "$JS.API.") || strings.ContainsAny(subject, " \r\n") {
		return nil, ErrProtocol
	}
	reply := c.nextReply()
	c.deadline(ctx)
	if _, err := fmt.Fprintf(c.c, "PUB %s %s %d\r\n%s\r\n", subject, reply, len(payload), payload); err != nil {
		return nil, err
	}
	m, err := c.await(ctx, reply)
	if err != nil {
		return nil, err
	}
	if m.status == 503 {
		return nil, ErrNoResponders
	}
	return m.data, nil
}

// Stored is a message read back from a stream.
type Stored struct {
	Subject  string
	Sequence uint64
	Headers  map[string]string
	Data     []byte
}

// LastBySubject reads, without writing anything, the newest message stored
// on subject in stream.
func (c *Conn) LastBySubject(ctx context.Context, stream, subject string) (*Stored, error) {
	if !ValidStream(stream) || !ValidSubject(subject) {
		return nil, ErrProtocol
	}
	req, _ := json.Marshal(map[string]string{"last_by_subj": subject})
	raw, err := c.Request(ctx, "$JS.API.STREAM.MSG.GET."+stream, req)
	if err != nil {
		return nil, err
	}
	var resp struct {
		Error   *AckError `json:"error"`
		Message *struct {
			Subject string `json:"subject"`
			Seq     uint64 `json:"seq"`
			Hdrs    string `json:"hdrs"`
			Data    string `json:"data"`
		} `json:"message"`
	}
	if json.Unmarshal(raw, &resp) != nil {
		return nil, ErrProtocol
	}
	if resp.Error != nil {
		if resp.Error.Code == 404 {
			return nil, ErrNotFound
		}
		return nil, resp.Error
	}
	if resp.Message == nil || resp.Message.Subject != subject {
		return nil, ErrProtocol
	}
	s := &Stored{Subject: resp.Message.Subject, Sequence: resp.Message.Seq, Headers: map[string]string{}}
	if s.Data, err = base64.StdEncoding.DecodeString(resp.Message.Data); err != nil {
		return nil, ErrProtocol
	}
	if resp.Message.Hdrs != "" {
		h, err := base64.StdEncoding.DecodeString(resp.Message.Hdrs)
		if err != nil {
			return nil, ErrProtocol
		}
		if _, s.Headers, err = parseHeaders(h); err != nil {
			return nil, err
		}
	}
	return s, nil
}
