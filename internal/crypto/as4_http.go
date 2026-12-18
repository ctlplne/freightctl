package crypto

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync/atomic"
	"time"
)

var (
	// ErrAS4Trust means a key or certificate reference no longer matches its
	// pin; nothing was signed or sent.
	ErrAS4Trust = errors.New("AS4 key or certificate reference changed")
	// ErrAS4HTTPS means the exchange failed at the transport: no usable
	// answer was read. After a request was sent its outcome is unknown.
	ErrAS4HTTPS = errors.New("AS4 HTTPS exchange failed")
	// ErrAS4ReceiptPending is a message the receiver took with an empty
	// answer under a callback receipt agreement: its signed receipt comes
	// later, posted to this station.
	ErrAS4ReceiptPending = errors.New("AS4 receipt will be posted back")
)

// AS4Destination is one pinned HTTPS AS4 endpoint: a numeric address, the
// TLS server name, the path, and the CA that must issue its certificate.
type AS4Destination struct {
	Address    string `json:"address"`
	ServerName string `json:"server_name"`
	Path       string `json:"path"`
	CAFile     string `json:"ca_reference"`
	CASHA256   string `json:"ca_sha256"`
}

func (d AS4Destination) Valid() bool {
	return ValidHTTPSPeer(d.Address, d.ServerName) && ValidAS2HTTPSPath(d.Path) &&
		ValidAS2CertificateReference(d.CAFile) && httpsReadDigest(d.CASHA256)
}

// AS4Keys names the sender's signing key and certificate and the
// receiver's receipt-signing certificate, by protected reference and pin.
type AS4Keys struct {
	SignerKey           string `json:"signer_key_reference"`
	SignerCertificate   string `json:"signer_certificate_reference"`
	SignerPin           string `json:"signer_certificate_sha256"`
	ReceiverCertificate string `json:"receiver_certificate_reference"`
	ReceiverPin         string `json:"receiver_certificate_sha256"`
	// Encryption, when set: the partner certificate payloads are
	// encrypted to (eDelivery AS4: AES-128-GCM under RSA-OAEP), by
	// reference and pin. It may be the receipt certificate.
	EncryptionCertificate string `json:"encryption_certificate_reference,omitempty"`
	EncryptionPin         string `json:"encryption_certificate_sha256,omitempty"`
}

func (k AS4Keys) Valid() bool {
	return ValidAS2CertificateReference(k.SignerKey) && ValidAS2CertificateReference(k.SignerCertificate) &&
		ValidAS2CertificateReference(k.ReceiverCertificate) && httpsReadDigest(k.SignerPin) && httpsReadDigest(k.ReceiverPin) &&
		k.SignerKey != k.SignerCertificate && k.SignerPin != k.ReceiverPin &&
		(k.EncryptionCertificate == "") == (k.EncryptionPin == "") && (k.EncryptionPin == "" || ValidAS2CertificateReference(k.EncryptionCertificate) &&
		httpsReadDigest(k.EncryptionPin) && k.EncryptionPin != k.SignerPin && k.EncryptionCertificate != k.SignerKey && k.EncryptionCertificate != k.SignerCertificate)
}

// AS4Send is one signed message bound to one destination. It opens no
// socket on construction; a durable worker commits its publishing intent
// before it calls Post. Every Post of the same message sends identical
// bytes.
type AS4Send struct {
	destination AS4Destination
	message     AS4UserMessage
	prepared    *AS4Prepared
	receiver    []byte
	receiverPin string
	source      io.ReaderAt
	size        int64 // octets in the payload part (the ciphertext when encrypted)
	encrypted   bool
	check       func() error
	now         time.Time
	attempted   atomic.Bool
	callback    bool
	// notAfter is when the receiver's presented certificate stops being
	// valid, from the POST's verified TLS connection; zero before it.
	notAfter time.Time
}

// PeerCertificateNotAfter is when the AS4 receiver's certificate, as its
// endpoint presented it to the POST, stops being valid; zero before a
// response arrived.
func (s *AS4Send) PeerCertificateNotAfter() time.Time { return s.notAfter }

// ExpectCallback makes an empty 200 or 202 answer mean that the signed
// receipt will be posted back later (ErrAS4ReceiptPending).
func (s *AS4Send) ExpectCallback() { s.callback = true }

// NewAS4Send reads the pinned references and signs the message. A changed
// reference is ErrAS4Trust; nothing is sent.
func NewAS4Send(d AS4Destination, k AS4Keys, m AS4UserMessage, source io.ReaderAt, check func() error, now time.Time) (*AS4Send, error) {
	if !d.Valid() || !k.Valid() || !m.Valid() || source == nil || check == nil {
		return nil, ErrAS4Message
	}
	read := func(path, pin string, limit int64) (*Secret, error) {
		s, err := ReadSecret(path, limit)
		if err != nil {
			return nil, ErrAS4Trust
		}
		if pin != "" && Digest(s.Bytes) != pin {
			s.Close()
			return nil, ErrAS4Trust
		}
		return s, nil
	}
	cert, err := read(k.SignerCertificate, k.SignerPin, MaxAS2Certificate)
	if err != nil {
		return nil, err
	}
	defer cert.Close()
	key, err := read(k.SignerKey, "", MaxAS2PrivateKey)
	if err != nil {
		return nil, err
	}
	defer key.Close()
	receiver, err := read(k.ReceiverCertificate, k.ReceiverPin, MaxAS2Certificate)
	if err != nil {
		return nil, err
	}
	defer receiver.Close()
	if _, _, err = as4SigningCertificate(receiver.Bytes, k.ReceiverPin, now); err != nil {
		return nil, ErrAS4Trust
	}
	prepared, err := PrepareAS4UserMessage(m, cert.Bytes, key.Bytes, k.SignerPin, now)
	if err != nil {
		return nil, ErrAS4Trust
	}
	send := &AS4Send{destination: d, message: m, prepared: prepared, receiver: bytes.Clone(receiver.Bytes), receiverPin: k.ReceiverPin,
		source: source, size: m.PayloadSize, check: check, now: now}
	if k.EncryptionPin != "" {
		// Signed first (the signature covers the plaintext's digest), then
		// sealed once for this send: every Post sends the same octets.
		recipient, err := read(k.EncryptionCertificate, k.EncryptionPin, MaxAS2Certificate)
		if err != nil {
			return nil, err
		}
		defer recipient.Close()
		sealed, envelope, err := sealAS4Payload(prepared.Envelope, m, source, recipient.Bytes, k.EncryptionPin, now)
		if err != nil {
			return nil, err
		}
		send.prepared = &AS4Prepared{Envelope: envelope, References: prepared.References}
		send.source, send.size, send.encrypted = bytes.NewReader(sealed), int64(len(sealed)), true
	}
	return send, nil
}

// Prepared returns the signed envelope's references.
func (s *AS4Send) Prepared() *AS4Prepared { return s.prepared }

// as4Body serves framing, payload and closing boundary as one ReaderAt.
type as4Body struct {
	before, after []byte
	payload       io.ReaderAt
	size          int64
}

func (b *as4Body) ReadAt(p []byte, off int64) (int, error) {
	total := int64(len(b.before)) + b.size + int64(len(b.after))
	if off >= total {
		return 0, io.EOF
	}
	n := 0
	for n < len(p) && off < total {
		var m int
		var err error
		switch {
		case off < int64(len(b.before)):
			m = copy(p[n:], b.before[off:])
		case off < int64(len(b.before))+b.size:
			rel := off - int64(len(b.before))
			want := min(int64(len(p)-n), b.size-rel)
			m, err = b.payload.ReadAt(p[n:n+int(want)], rel)
			if err == io.EOF {
				// The custody file ended before its accepted size: never a
				// clean end of the body.
				err = nil
				if int64(m) != want {
					err = io.ErrUnexpectedEOF
				}
			}
			if err != nil {
				return n + m, err
			}
		default:
			m = copy(p[n:], b.after[off-int64(len(b.before))-b.size:])
		}
		n += m
		off += int64(m)
	}
	if off >= total {
		return n, io.EOF
	}
	return n, nil
}

// Post sends the message once and returns the verified receipt. A receiver
// error signal is *AS4ErrorSignal; an answer that is not a valid receipt
// is ErrAS4Receipt; a transport failure is ErrAS4HTTPS.
func (s *AS4Send) Post(ctx context.Context) (*AS4Receipt, error) {
	if !s.attempted.CompareAndSwap(false, true) {
		return nil, ErrAS4HTTPS
	}
	if err := s.check(); err != nil {
		return nil, err
	}
	d := s.destination
	transport, err := newAS2Transport(d.Address, d.ServerName, d.CAFile, d.CASHA256)
	if err != nil {
		return nil, ErrAS4HTTPS
	}
	defer transport.CloseIdleConnections()
	before, after := AS4MIMEFraming(s.message, s.prepared)
	if s.encrypted {
		// The ciphertext part is plain octets; its type before encryption
		// is the EncryptedData MimeType.
		before = bytes.Replace(before, []byte("Content-Type: "+AS4Gzip+"\r\n"), []byte("Content-Type: application/octet-stream\r\n"), 1)
	}
	body := &as4Body{before: before, after: after, payload: s.source, size: s.size}
	size := int64(len(before)) + s.size + int64(len(after))
	source := &guardedDeliverySource{ctx: ctx, check: s.check, source: io.NewSectionReader(body, 0, size), every: 1 << 20}
	defer closeAS2Source(source)
	target := url.URL{Scheme: "https", Host: d.Address, Path: d.Path}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), source)
	if err != nil {
		return nil, ErrAS4HTTPS
	}
	_, port, _ := net.SplitHostPort(d.Address)
	_, contentType := AS4MIME(s.message)
	req.Host, req.ContentLength = net.JoinHostPort(d.ServerName, port), size
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("MIME-Version", "1.0")
	setTraceparent(ctx, req)
	response, err := transport.RoundTrip(req)
	if err != nil {
		return nil, ErrAS4HTTPS
	}
	defer response.Body.Close()
	if response.TLS != nil && len(response.TLS.PeerCertificates) > 0 {
		s.notAfter = response.TLS.PeerCertificates[0].NotAfter
	}
	if s.callback && (response.StatusCode == http.StatusOK || response.StatusCode == http.StatusAccepted) && source.read.Load() == size {
		if empty, err := io.ReadAll(io.LimitReader(response.Body, 1)); err == nil && len(empty) == 0 {
			if err = s.check(); err != nil {
				return nil, err
			}
			return nil, ErrAS4ReceiptPending
		}
		return nil, ErrAS4Receipt // only the receipt itself may follow, by callback
	}
	types := response.Header.Values("Content-Type")
	if (response.StatusCode != http.StatusOK && response.StatusCode != http.StatusInternalServerError) || source.read.Load() != size ||
		len(types) != 1 || len(types[0]) > 4<<10 || len(response.Header.Values("Content-Encoding")) != 0 || response.ContentLength > MaxAS4Response {
		return nil, ErrAS4HTTPS
	}
	answer, err := io.ReadAll(io.LimitReader(response.Body, MaxAS4Response+1))
	if err != nil || len(answer) == 0 || len(answer) > MaxAS4Response || (response.ContentLength >= 0 && int64(len(answer)) != response.ContentLength) {
		return nil, ErrAS4HTTPS
	}
	if err = s.check(); err != nil {
		return nil, err
	}
	envelope, err := AS4ResponseEnvelope(types[0], answer)
	if err != nil {
		return nil, ErrAS4Receipt
	}
	return VerifyAS4Receipt(envelope, s.message, s.prepared, s.receiver, s.receiverPin, s.now)
}
