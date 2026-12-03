package ldap

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

// A minimal LDAPv3 client (RFC 4511): simple bind and search over implicit
// TLS. Filters are built as structured values, never parsed from text, so a
// username containing "*)(" is just bytes to compare, not filter syntax.

var (
	ErrInvalidCredentials = errors.New("directory refused the username or password")
	ErrTooMany            = errors.New("directory returned more entries than allowed")
)

// ResultError is a non-success LDAP result code.
type ResultError struct {
	Code int64
	Op   string
}

func (e *ResultError) Error() string { return fmt.Sprintf("LDAP %s result code %d", e.Op, e.Code) }

const (
	tagBindRequest    = 0x60
	tagBindResponse   = 0x61
	tagUnbindRequest  = 0x42
	tagSearchRequest  = 0x63
	tagSearchEntry    = 0x64
	tagSearchDone     = 0x65
	tagSearchRef      = 0x73
	tagExtendedResult = 0x78

	resultSuccess            = 0
	resultSizeLimitExceeded  = 4
	resultInvalidCredentials = 49
)

// Filter is an equality match or an AND of filters.
type Filter struct {
	and         []Filter
	attr, value string
}

func Equal(attr, value string) Filter { return Filter{attr: attr, value: value} }
func And(f ...Filter) Filter          { return Filter{and: f} }

func (f Filter) encode() []byte {
	if f.and != nil {
		var parts [][]byte
		for _, x := range f.and {
			parts = append(parts, x.encode())
		}
		return tlv(0xa0, concat(parts...))
	}
	return tlv(0xa3, concat(str(f.attr), str(f.value)))
}

type Entry struct {
	DN string
	// Attrs maps lower-cased attribute names to their values.
	Attrs map[string][]string
}

type Conn struct {
	c       net.Conn
	r       *bufio.Reader
	id      int64
	timeout time.Duration
}

// Dial connects to an ldaps:// URL. Plain ldap:// and StartTLS are refused.
func Dial(ctx context.Context, rawURL string, caPEM []byte) (*Conn, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "ldaps" || u.Hostname() == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.User != nil {
		return nil, errors.New("directory URL must be ldaps://host[:port]")
	}
	port := u.Port()
	if port == "" {
		port = "636"
	}
	c, err := secure.DialLDAPS(ctx, net.JoinHostPort(u.Hostname(), port), u.Hostname(), caPEM)
	if err != nil {
		return nil, err
	}
	return &Conn{c: c, r: bufio.NewReaderSize(c, 16<<10), timeout: 10 * time.Second}, nil
}

func (c *Conn) deadline(ctx context.Context) {
	d := time.Now().Add(c.timeout)
	if t, ok := ctx.Deadline(); ok && t.Before(d) {
		d = t
	}
	_ = c.c.SetDeadline(d)
}

func (c *Conn) send(ctx context.Context, op []byte) (int64, error) {
	c.id++
	c.deadline(ctx)
	_, err := c.c.Write(seq(integer(0x02, c.id), op))
	return c.id, err
}

// receive reads the next message for id and returns its protocol op.
func (c *Conn) receive(ctx context.Context, id int64) (element, error) {
	c.deadline(ctx)
	msg, err := readElement(c.r)
	if err != nil {
		return element{}, err
	}
	parts, err := children(msg.content)
	if msg.tag != 0x30 || err != nil || len(parts) < 2 || parts[0].tag != 0x02 {
		return element{}, errProtocol
	}
	got, err := parts[0].int()
	if err != nil {
		return element{}, err
	}
	if got == 0 && parts[1].tag == tagExtendedResult {
		return element{}, errors.New("directory closed the connection")
	}
	if got != id {
		return element{}, errProtocol
	}
	return parts[1], nil
}

func resultCode(op element) (int64, error) {
	parts, err := children(op.content)
	if err != nil || len(parts) < 3 || parts[0].tag != 0x0a {
		return 0, errProtocol
	}
	return parts[0].int()
}

// Bind performs a simple bind. An empty password is refused locally: LDAP
// treats it as an unauthenticated bind that "succeeds" (RFC 4513 5.1.2).
func (c *Conn) Bind(ctx context.Context, dn string, password []byte) error {
	if len(password) == 0 || dn == "" {
		return ErrInvalidCredentials
	}
	id, err := c.send(ctx, tlv(tagBindRequest, concat(integer(0x02, 3), str(dn), octets(0x80, password))))
	if err != nil {
		return err
	}
	op, err := c.receive(ctx, id)
	if err != nil {
		return err
	}
	if op.tag != tagBindResponse {
		return errProtocol
	}
	code, err := resultCode(op)
	switch {
	case err != nil:
		return err
	case code == resultInvalidCredentials:
		return ErrInvalidCredentials
	case code != resultSuccess:
		return &ResultError{Code: code, Op: "bind"}
	}
	return nil
}

// Search runs a subtree search, never chasing referrals, and returns at most
// sizeLimit entries; more is ErrTooMany rather than a silently short list.
func (c *Conn) Search(ctx context.Context, base string, filter Filter, attrs []string, sizeLimit int) ([]Entry, error) {
	var list [][]byte
	for _, a := range attrs {
		list = append(list, str(a))
	}
	req := tlv(tagSearchRequest, concat(str(base), integer(0x0a, 2), integer(0x0a, 0), integer(0x02, int64(sizeLimit)), integer(0x02, 10),
		tlv(0x01, []byte{0}), filter.encode(), seq(list...)))
	id, err := c.send(ctx, req)
	if err != nil {
		return nil, err
	}
	var entries []Entry
	for refs := 0; ; {
		op, err := c.receive(ctx, id)
		if err != nil {
			return nil, err
		}
		switch op.tag {
		case tagSearchEntry:
			if len(entries) >= sizeLimit {
				return nil, ErrTooMany
			}
			e, err := entry(op)
			if err != nil {
				return nil, err
			}
			entries = append(entries, e)
		case tagSearchRef:
			if refs++; refs > 64 {
				return nil, errProtocol
			}
		case tagSearchDone:
			code, err := resultCode(op)
			switch {
			case err != nil:
				return nil, err
			case code == resultSizeLimitExceeded:
				return nil, ErrTooMany
			case code != resultSuccess:
				return nil, &ResultError{Code: code, Op: "search"}
			}
			return entries, nil
		default:
			return nil, errProtocol
		}
	}
}

func entry(op element) (Entry, error) {
	parts, err := children(op.content)
	if err != nil || len(parts) != 2 || parts[0].tag != 0x04 || parts[1].tag != 0x30 {
		return Entry{}, errProtocol
	}
	e := Entry{DN: string(parts[0].content), Attrs: map[string][]string{}}
	list, err := children(parts[1].content)
	if err != nil {
		return Entry{}, err
	}
	for _, a := range list {
		pair, err := children(a.content)
		if err != nil || a.tag != 0x30 || len(pair) != 2 || pair[0].tag != 0x04 || pair[1].tag != 0x31 {
			return Entry{}, errProtocol
		}
		vals, err := children(pair[1].content)
		if err != nil {
			return Entry{}, err
		}
		name := strings.ToLower(string(pair[0].content))
		for _, v := range vals {
			if v.tag != 0x04 {
				return Entry{}, errProtocol
			}
			e.Attrs[name] = append(e.Attrs[name], string(v.content))
		}
	}
	return e, nil
}

// Close sends an unbind and closes the connection.
func (c *Conn) Close() error {
	c.id++
	_ = c.c.SetDeadline(time.Now().Add(time.Second))
	_, _ = c.c.Write(seq(integer(0x02, c.id), []byte{tagUnbindRequest, 0}))
	return c.c.Close()
}
