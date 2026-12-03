package crypto

import (
	"bytes"
	"context"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"sync/atomic"
	"time"
)

const MaxAS2ReceiptBody = 128 << 10

// AS2ReceiptDestination comes only from protected operator configuration. The
// same URL in an inbound AS2 header is a selector for this pinned destination.
type AS2ReceiptDestination struct {
	URL        string `json:"url"`
	Address    string `json:"address"`
	ServerName string `json:"server_name"`
	CARef      string `json:"ca_reference"`
	CASHA256   string `json:"ca_sha256"`
}

func (d AS2ReceiptDestination) Valid() bool {
	if !ValidAS2ReceiptURL(d.URL) || !ValidHTTPSPeer(d.Address, d.ServerName) ||
		!ValidAS2CertificateReference(d.CARef) || !httpsReadDigest(d.CASHA256) {
		return false
	}
	u, err := url.Parse(d.URL)
	if err != nil || u.Hostname() != d.ServerName {
		return false
	}
	_, port, _ := net.SplitHostPort(d.Address)
	return (u.Port() == "" && port == "443") || u.Port() == port
}

type AS2ReceiptPost struct {
	destination AS2ReceiptDestination
	transport   *http.Transport
	attempted   atomic.Bool
}

func NewAS2ReceiptPost(destination AS2ReceiptDestination) (*AS2ReceiptPost, error) {
	if !destination.Valid() {
		return nil, ErrAS2HTTPS
	}
	transport, err := newAS2Transport(destination.Address, destination.ServerName, destination.CARef, destination.CASHA256)
	if err != nil {
		return nil, err
	}
	return &AS2ReceiptPost{destination: destination, transport: transport}, nil
}

type AS2ReceiptRequest struct {
	From, To, MessageID, Date, ContentType, SHA256 string
	Size                                           int64
}

// Post sends one immutable signed MIME receipt after the worker's publication
// fence commits. The transport dials the pinned numeric socket.
func (p *AS2ReceiptPost) Post(ctx context.Context, r AS2ReceiptRequest, body []byte, check func() error) error {
	typ, _, err := mime.ParseMediaType(r.ContentType)
	date, dateErr := time.Parse(http.TimeFormat, r.Date)
	if !p.attempted.CompareAndSwap(false, true) || check == nil || !as2HTTPPartner.MatchString(r.From) ||
		!as2HTTPPartner.MatchString(r.To) || !as2HTTPID.MatchString(r.MessageID) || dateErr != nil || date.Format(http.TimeFormat) != r.Date ||
		err != nil || typ != "multipart/signed" || !ftpsText(r.ContentType, 512) ||
		r.Size < 1 || r.Size > MaxAS2ReceiptBody || int64(len(body)) != r.Size || Digest(body) != r.SHA256 {
		return ErrAS2HTTPS
	}
	defer p.transport.CloseIdleConnections()
	if err = check(); err != nil {
		return err
	}
	source := &guardedDeliverySource{ctx: ctx, check: check, source: io.NewSectionReader(bytes.NewReader(body), 0, r.Size)}
	defer closeAS2Source(source)
	configured, err := url.Parse(p.destination.URL)
	if err != nil {
		return ErrAS2HTTPS
	}
	target := url.URL{Scheme: "https", Host: p.destination.Address, Path: configured.Path}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), source)
	if err != nil {
		return ErrAS2HTTPS
	}
	req.Host, req.ContentLength = configured.Host, r.Size
	req.Header.Set("AS2-Version", "1.0")
	req.Header.Set("AS2-From", r.From)
	req.Header.Set("AS2-To", r.To)
	req.Header.Set("Message-ID", r.MessageID)
	req.Header.Set("Date", r.Date)
	req.Header.Set("MIME-Version", "1.0")
	req.Header.Set("Content-Type", r.ContentType)
	setTraceparent(ctx, req)
	response, err := p.transport.RoundTrip(req)
	if err != nil {
		return ErrAS2HTTPS
	}
	defer response.Body.Close()
	if err = checkAS2TransportAck(response, source.read.Load(), r.Size, r.To, r.From); err != nil {
		return err
	}
	return check()
}
