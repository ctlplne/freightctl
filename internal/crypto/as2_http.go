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
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

var ErrAS2HTTPS = errors.New("AS2 HTTPS identity, request or response profile failed")
var as2HTTPID = regexp.MustCompile(`^<[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}@freightctl\.invalid>$`)
var as2HTTPPath = regexp.MustCompile(`^/[A-Za-z0-9/._-]{0,255}$`)
var as2HTTPPartner = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
var as2HTTPVersion = regexp.MustCompile(`^1\.[0-9]$`)

const AS2ReceiptPath = "/as2/mdn"

// The stock Mendelson server mounts its AS2 receiver at this exact route.
// A callback still needs a configured numeric socket and pinned TLS identity.
const AS2MendelsonReceiptPath = "/as2/HttpReceiver"

// ValidAS2ReceiptURL checks one of the two qualified callback endpoints
// carried as a header value. The sending transport never connects to this URL.
func ValidAS2ReceiptURL(value string) bool {
	if len(value) > len("https://")+253+len(":65535")+len(AS2MendelsonReceiptPath) {
		return false
	}
	authority, ok := strings.CutPrefix(value, "https://")
	if !ok {
		return false
	}
	if stripped, found := strings.CutSuffix(authority, AS2ReceiptPath); found {
		authority = stripped
	} else if stripped, found := strings.CutSuffix(authority, AS2MendelsonReceiptPath); found {
		authority = stripped
	} else {
		return false
	}
	host, port, hasPort := strings.Cut(authority, ":")
	if !httpsReadServerName(host) {
		return false
	}
	if !hasPort {
		return true
	}
	n, err := strconv.Atoi(port)
	return err == nil && n >= 1 && n <= 65535 && strconv.Itoa(n) == port
}

func ValidAS2HTTPSPath(target string) bool {
	return as2HTTPPath.MatchString(target) && path.Clean(target) == target
}

func ValidAS2CertificateReference(ref string) bool {
	return filepath.IsAbs(ref) && filepath.Clean(ref) == ref && ftpsText(ref, 1024)
}

type AS2PostRequest struct {
	Address, ServerName, Target, CARef, CASHA256 string
	From, To, MessageID, Date, EnvelopeSHA256    string
	ReceiptURL                                   string
	EnvelopeSize                                 int64
	EnvelopeProfile                              AS2EnvelopeProfile
}

func (r AS2PostRequest) Valid() bool {
	date, err := time.Parse(http.TimeFormat, r.Date)
	return err == nil && date.Format(http.TimeFormat) == r.Date &&
		ValidHTTPSPeer(r.Address, r.ServerName) && ValidAS2HTTPSPath(r.Target) &&
		ValidAS2CertificateReference(r.CARef) && httpsReadDigest(r.CASHA256) &&
		as2HTTPPartner.MatchString(r.From) && as2HTTPPartner.MatchString(r.To) &&
		as2HTTPID.MatchString(r.MessageID) && httpsReadDigest(r.EnvelopeSHA256) &&
		r.EnvelopeSize > 0 && r.EnvelopeSize <= MaxAS2Envelope && r.EnvelopeProfile.Valid() &&
		(r.ReceiptURL == "" || ValidAS2ReceiptURL(r.ReceiptURL))
}

// AS2Post binds a single request and opens no socket on construction. A durable
// worker must commit its publishing state before it calls Post.
type AS2Post struct {
	request   AS2PostRequest
	transport *http.Transport
	check     func() error
	attempted atomic.Bool
	// notAfter is when the receiver's presented certificate stops being
	// valid, from the POST's verified TLS connection; zero before it.
	notAfter time.Time
}

// PeerCertificateNotAfter is when the AS2 receiver's certificate, as its
// endpoint presented it to the POST, stops being valid; zero before a
// response arrived.
func (p *AS2Post) PeerCertificateNotAfter() time.Time { return p.notAfter }

func NewAS2Post(r AS2PostRequest, check func() error) (*AS2Post, error) {
	if !r.Valid() || check == nil {
		return nil, ErrAS2HTTPS
	}
	transport, err := newAS2Transport(r.Address, r.ServerName, r.CARef, r.CASHA256)
	if err != nil {
		return nil, err
	}
	return &AS2Post{request: r, transport: transport, check: check}, nil
}

func newAS2Transport(address, serverName, ca, caSHA string) (*http.Transport, error) {
	trust, err := httpsReadTrust(HTTPSReadDestination{CAFile: ca, CASHA256: caSHA, ServerName: serverName})
	if err != nil {
		return nil, ErrAS2HTTPS
	}
	transport := pinnedHTTPTransport(trust, address)
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	transport.Protocols, transport.DisableKeepAlives = protocols, true
	return transport, nil
}

// Post returns the exact bounded synchronous MDN or acknowledges an empty
// transport response when the approved request selects a separate callback.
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
	defer closeAS2Source(source)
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
	setTraceparent(ctx, req)
	smimeType := "authEnveloped-data"
	if r.EnvelopeProfile == AS2EnvelopeAES256CBC {
		smimeType = "enveloped-data"
	}
	req.Header.Set("Content-Type", "application/pkcs7-mime; smime-type="+smimeType+"; name=smime.p7m")
	req.Header.Set("Content-Transfer-Encoding", "binary")
	req.Header.Set("Disposition-Notification-To", "receipt@freightctl.invalid")
	req.Header.Set("Disposition-Notification-Options", "signed-receipt-protocol=required,pkcs7-signature; signed-receipt-micalg=required,sha-256")
	if r.ReceiptURL != "" {
		req.Header.Set("Receipt-Delivery-Option", r.ReceiptURL)
	}
	response, err := p.transport.RoundTrip(req)
	if err != nil {
		return "", nil, ErrAS2HTTPS
	}
	defer response.Body.Close()
	if response.TLS != nil && len(response.TLS.PeerCertificates) > 0 {
		p.notAfter = response.TLS.PeerCertificates[0].NotAfter
	}
	types := response.Header.Values("Content-Type")
	version := response.Header.Values("AS2-Version")
	encoding := response.Header.Values("Content-Encoding")
	if r.ReceiptURL != "" {
		if err = checkAS2TransportAck(response, source.read.Load(), r.EnvelopeSize, r.To, r.From); err != nil {
			return "", nil, err
		}
		return "", nil, p.check()
	}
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

func closeAS2Source(source *guardedDeliverySource) {
	// RoundTrip may finish reading on another goroutine. The caller can
	// clear the source buffer after Close and the outstanding read.
	source.Close()
	source.mu.Lock()
	source.mu.Unlock()
}

func checkAS2TransportAck(response *http.Response, sent, size int64, wantFrom, wantTo string) error {
	switch response.StatusCode {
	case http.StatusOK, http.StatusAccepted, http.StatusNoContent:
	default:
		return ErrAS2HTTPS
	}
	from, to := response.Header.Values("AS2-From"), response.Header.Values("AS2-To")
	version := response.Header.Values("AS2-Version")
	if sent != size || response.ContentLength > 0 ||
		len(response.Header.Values("Content-Range")) != 0 || len(response.Header.Values("Content-Encoding")) != 0 ||
		(len(version) != 0 && (len(version) != 1 || !as2HTTPVersion.MatchString(version[0]))) ||
		((len(from) != 0 || len(to) != 0) && (!as2ResponseParty(from, wantFrom) || !as2ResponseParty(to, wantTo))) {
		return ErrAS2HTTPS
	}
	var first [1]byte
	if n, err := io.ReadFull(response.Body, first[:]); n != 0 || err != io.EOF {
		return ErrAS2HTTPS
	}
	return nil
}

func as2ResponseParty(values []string, want string) bool {
	return len(values) == 1 && (values[0] == want || values[0] == "\""+want+"\"")
}
