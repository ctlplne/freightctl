package crypto

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"path/filepath"
	"regexp"
	"sync/atomic"
	"time"
)

var ErrAS2HTTPS = errors.New("AS2 HTTPS identity, request or response profile failed")
var as2HTTPID = regexp.MustCompile(`^<[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}@freightctl\.invalid>$`)
var as2HTTPPath = regexp.MustCompile(`^/[A-Za-z0-9/._-]{0,255}$`)
var as2HTTPPartner = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
var as2HTTPVersion = regexp.MustCompile(`^1\.[0-9]$`)

func ValidAS2HTTPSPath(target string) bool {
	return as2HTTPPath.MatchString(target) && path.Clean(target) == target
}

func ValidAS2CertificateReference(ref string) bool {
	return filepath.IsAbs(ref) && filepath.Clean(ref) == ref && ftpsText(ref, 1024)
}

type AS2PostRequest struct {
	Address, ServerName, Target, CARef, CASHA256 string
	From, To, MessageID, Date, EnvelopeSHA256    string
	EnvelopeSize                                 int64
}

func (r AS2PostRequest) Valid() bool {
	date, err := time.Parse(http.TimeFormat, r.Date)
	return err == nil && date.Format(http.TimeFormat) == r.Date &&
		ValidHTTPSPeer(r.Address, r.ServerName) && ValidAS2HTTPSPath(r.Target) &&
		ValidAS2CertificateReference(r.CARef) && httpsReadDigest(r.CASHA256) &&
		as2HTTPPartner.MatchString(r.From) && as2HTTPPartner.MatchString(r.To) &&
		as2HTTPID.MatchString(r.MessageID) && httpsReadDigest(r.EnvelopeSHA256) &&
		r.EnvelopeSize > 0 && r.EnvelopeSize <= MaxAS2Envelope
}

// AS2Post binds a single request and opens no socket on construction. A durable
// worker must commit its publishing state before it calls Post.
type AS2Post struct {
	request   AS2PostRequest
	transport *http.Transport
	check     func() error
	attempted atomic.Bool
}

func NewAS2Post(r AS2PostRequest, check func() error) (*AS2Post, error) {
	if !r.Valid() || check == nil {
		return nil, ErrAS2HTTPS
	}
	trust, err := httpsReadTrust(HTTPSReadDestination{CAFile: r.CARef, CASHA256: r.CASHA256, ServerName: r.ServerName})
	if err != nil {
		return nil, ErrAS2HTTPS
	}
	transport := pinnedHTTPTransport(trust, r.Address)
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	transport.Protocols, transport.DisableKeepAlives = protocols, true
	return &AS2Post{request: r, transport: transport, check: check}, nil
}

// Post asks for a synchronous signed MDN. It returns the exact bounded MIME
// body and type for signature verification. The transport has no retry,
// redirect, DNS, proxy, decompression or alternative method capability.
func (p *AS2Post) Post(ctx context.Context, envelope []byte, maxReceipt int64) (string, []byte, error) {
	r := p.request
	if !p.attempted.CompareAndSwap(false, true) || int64(len(envelope)) != r.EnvelopeSize ||
		Digest(envelope) != r.EnvelopeSHA256 || maxReceipt < 1 || maxReceipt > 128<<10 {
		return "", nil, ErrAS2HTTPS
	}
	if err := p.check(); err != nil {
		return "", nil, err
	}
	defer p.transport.CloseIdleConnections()
	source := &guardedDeliverySource{ctx: ctx, check: p.check, source: io.NewSectionReader(bytes.NewReader(envelope), 0, r.EnvelopeSize)}
	defer func() {
		// RoundTrip may close or finish reading the request body on another
		// goroutine. The caller may clear its buffer as soon as Post returns.
		source.Close()
		source.mu.Lock()
		source.mu.Unlock()
	}()
	target := url.URL{Scheme: "https", Host: r.Address, Path: r.Target}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), source)
	if err != nil {
		return "", nil, ErrAS2HTTPS
	}
	_, port, _ := net.SplitHostPort(r.Address)
	req.Host, req.ContentLength = net.JoinHostPort(r.ServerName, port), r.EnvelopeSize
	req.Header.Set("AS2-Version", "1.0")
	req.Header.Set("AS2-From", r.From)
	req.Header.Set("AS2-To", r.To)
	req.Header.Set("Message-ID", r.MessageID)
	req.Header.Set("Date", r.Date)
	req.Header.Set("MIME-Version", "1.0")
	req.Header.Set("Content-Type", "application/pkcs7-mime; smime-type=authEnveloped-data; name=smime.p7m")
	req.Header.Set("Content-Transfer-Encoding", "binary")
	req.Header.Set("Disposition-Notification-To", "receipt@freightctl.invalid")
	req.Header.Set("Disposition-Notification-Options", "signed-receipt-protocol=required,pkcs7-signature; signed-receipt-micalg=required,sha-256")
	response, err := p.transport.RoundTrip(req)
	if err != nil {
		return "", nil, ErrAS2HTTPS
	}
	defer response.Body.Close()
	types := response.Header.Values("Content-Type")
	version := response.Header.Values("AS2-Version")
	encoding := response.Header.Values("Content-Encoding")
	if response.StatusCode != http.StatusOK || source.read.Load() != r.EnvelopeSize ||
		!as2ResponseParty(response.Header.Values("AS2-From"), r.To) || !as2ResponseParty(response.Header.Values("AS2-To"), r.From) ||
		(len(version) != 0 && (len(version) != 1 || !as2HTTPVersion.MatchString(version[0]))) ||
		(len(encoding) != 0 && (len(encoding) != 1 || encoding[0] != "identity")) ||
		len(response.Header.Values("Content-Range")) != 0 ||
		len(types) != 1 || types[0] == "" || len(types[0]) > 4<<10 || response.ContentLength > maxReceipt {
		return "", nil, ErrAS2HTTPS
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxReceipt+1))
	if err != nil || len(body) == 0 || int64(len(body)) > maxReceipt || (response.ContentLength >= 0 && int64(len(body)) != response.ContentLength) {
		Clear(body)
		return "", nil, ErrAS2HTTPS
	}
	if err = p.check(); err != nil {
		Clear(body)
		return "", nil, err
	}
	return types[0], body, nil
}

func as2ResponseParty(values []string, want string) bool {
	return len(values) == 1 && (values[0] == want || values[0] == "\""+want+"\"")
}
