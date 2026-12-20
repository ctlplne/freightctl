package crypto

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"regexp"
	"sync/atomic"
	"time"

	"github.com/ctlplne/freightctl/internal/protectedfs"
)

// A gateway link is the private wire between the perimeter gateway and the
// internal link process. Each side holds its own self-signed identity and pins
// the other side's certificate by SHA-256, like two people who swapped
// photographs in advance and check faces at the door. No public CA, hostname
// or ambient trust store is involved, and the identities never sign anything
// a client sees: client TLS and SSH pass through the gateway untouched.

var gatewayFingerprint = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ErrGatewayIdentity reports an unreadable, unpinned or malformed identity.
var ErrGatewayIdentity = errors.New("gateway link identity is invalid or not pinned")

// GenerateGatewayIdentity writes a new P-256 key (mode 0600) and a
// self-signed certificate valid for two years, and returns its fingerprint.
// Both files are created exclusively; an existing file is never replaced.
func GenerateGatewayIdentity(certPath, keyPath, name string) (string, error) {
	if name == "" || len(name) > 64 {
		return "", ErrGatewayIdentity
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return "", err
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "freightctl gateway link " + name},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(2 * 365 * 24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return "", err
	}
	k, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", err
	}
	defer Clear(k)
	for _, v := range []struct {
		path, kind string
		data       []byte
	}{{keyPath, "PRIVATE KEY", k}, {certPath, "CERTIFICATE", der}} {
		f, e := protectedfs.CreateExclusive(v.path)
		if e != nil {
			return "", errors.New("gateway identity target already exists or cannot be created")
		}
		e = pem.Encode(f, &pem.Block{Type: v.kind, Bytes: v.data})
		if e == nil {
			e = f.Sync()
		}
		if closeErr := f.Close(); e == nil {
			e = closeErr
		}
		if e != nil {
			return "", e
		}
	}
	return fingerprint(der), nil
}

// GatewayFingerprint returns the pin for a certificate file.
func GatewayFingerprint(certPath string) (string, error) {
	data, err := os.ReadFile(certPath)
	if err != nil {
		return "", ErrGatewayIdentity
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return "", ErrGatewayIdentity
	}
	if _, err = x509.ParseCertificate(block.Bytes); err != nil {
		return "", ErrGatewayIdentity
	}
	return fingerprint(block.Bytes), nil
}

// ValidGatewayFingerprint reports whether s is a lowercase SHA-256 pin.
func ValidGatewayFingerprint(s string) bool { return gatewayFingerprint.MatchString(s) }

func fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// gatewayState is one identity and its pins. A reload builds a new one and
// swaps it in whole, so a handshake never sees half of each.
type gatewayState struct {
	config     *tls.Config
	pins       map[string]bool
	generation uint64
}

func gatewayTLS(certPath, keyPath string, pins []string) (*tls.Config, map[string]bool, error) {
	if len(pins) == 0 || len(pins) > 4 {
		return nil, nil, ErrGatewayIdentity
	}
	allowed := map[string]bool{}
	for _, p := range pins {
		if !ValidGatewayFingerprint(p) || allowed[p] {
			return nil, nil, ErrGatewayIdentity
		}
		allowed[p] = true
	}
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, nil, ErrGatewayIdentity
	}
	if pair.Leaf, err = x509.ParseCertificate(pair.Certificate[0]); err != nil {
		return nil, nil, ErrGatewayIdentity
	}
	now := time.Now()
	if now.Before(pair.Leaf.NotBefore) || now.After(pair.Leaf.NotAfter) {
		return nil, nil, ErrGatewayIdentity
	}
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		Certificates:           []tls.Certificate{pair},
		SessionTicketsDisabled: true,
		// Pinning replaces chain and hostname validation: the only accepted
		// peer is one whose exact certificate was configured in advance.
		InsecureSkipVerify: true,
		ClientAuth:         tls.RequireAnyClientCert,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) != 1 || !allowed[fingerprint(raw[0])] {
				return ErrGatewayIdentity
			}
			cert, err := x509.ParseCertificate(raw[0])
			if err != nil || time.Now().Before(cert.NotBefore) || time.Now().After(cert.NotAfter) {
				return ErrGatewayIdentity
			}
			return nil
		},
	}, allowed, nil
}

// pinnedPeer reports whether an established connection's peer certificate is
// one of pins.
func pinnedPeer(c net.Conn, pins map[string]bool) bool {
	t, ok := c.(*tls.Conn)
	if !ok {
		return false
	}
	certs := t.ConnectionState().PeerCertificates
	return len(certs) == 1 && pins[fingerprint(certs[0].Raw)]
}

// GatewayDialProtocol is the ALPN name a link connection offers when it
// carries one request for the edge to dial out (an active-mode FTP data
// connection back to a connected client) instead of waiting in the idle pool.
// Like a courier who walks out with a letter instead of waiting for one, the
// purpose is fixed during the authenticated handshake, before any byte of
// the request.
const GatewayDialProtocol = "freightctl-gateway-dial/1"

// ErrGatewayDialUnsupported reports an edge that did not agree to the dial
// purpose (for example an older edge).
var ErrGatewayDialUnsupported = errors.New("the gateway edge does not offer dialing out")

// GatewayDialPurpose reports whether an accepted link connection negotiated
// GatewayDialProtocol.
func GatewayDialPurpose(c net.Conn) bool {
	t, ok := c.(*tls.Conn)
	return ok && t.ConnectionState().NegotiatedProtocol == GatewayDialProtocol
}

// GatewayEdge accepts link connections from pinned link identities only.
type GatewayEdge struct{ state atomic.Pointer[gatewayState] }

// NewGatewayEdge loads the gateway's own identity and the pinned links (one
// to four, so an old and a new link identity can overlap during rotation).
func NewGatewayEdge(certPath, keyPath string, linkPins []string) (*GatewayEdge, error) {
	e := &GatewayEdge{}
	if err := e.Reload(certPath, keyPath, linkPins); err != nil {
		return nil, err
	}
	return e, nil
}

// Reload swaps in a new identity and pinned links for every handshake from
// now on. Connections already made keep the identity they were made with;
// Pinned tells whether one's link is still pinned. A reload that fails
// changes nothing.
func (e *GatewayEdge) Reload(certPath, keyPath string, linkPins []string) error {
	c, allowed, err := gatewayTLS(certPath, keyPath, linkPins)
	if err != nil {
		return err
	}
	// A link that offers no ALPN waits in the idle pool as before; one that
	// offers the dial purpose gets it.
	c.NextProtos = []string{GatewayDialProtocol}
	var next uint64
	if old := e.state.Load(); old != nil {
		next = old.generation + 1
	}
	e.state.Store(&gatewayState{config: c, pins: allowed, generation: next})
	return nil
}

// Pinned reports whether an established link connection's identity is still
// among the pinned links.
func (e *GatewayEdge) Pinned(c net.Conn) bool { return pinnedPeer(c, e.state.Load().pins) }

// Accept completes the mutual TLS 1.3 handshake on an accepted TCP
// connection within the context's deadline.
func (e *GatewayEdge) Accept(ctx context.Context, raw net.Conn) (net.Conn, error) {
	c := tls.Server(raw, e.state.Load().config)
	if err := c.HandshakeContext(ctx); err != nil {
		c.Close()
		return nil, ErrGatewayIdentity
	}
	return c, nil
}

// GatewayLink dials the gateway and accepts only a pinned gateway identity
// (one to four, so an old and a new gateway identity can overlap during
// rotation).
type GatewayLink struct{ state atomic.Pointer[gatewayState] }

func NewGatewayLink(certPath, keyPath string, gatewayPins []string) (*GatewayLink, error) {
	l := &GatewayLink{}
	if err := l.Reload(certPath, keyPath, gatewayPins); err != nil {
		return nil, err
	}
	return l, nil
}

// Reload swaps in a new identity and pinned gateways for every dial from now
// on; connections already made keep theirs. A reload that fails changes
// nothing.
func (l *GatewayLink) Reload(certPath, keyPath string, gatewayPins []string) error {
	c, allowed, err := gatewayTLS(certPath, keyPath, gatewayPins)
	if err != nil {
		return err
	}
	c.ClientAuth = tls.NoClientCert
	var next uint64
	if old := l.state.Load(); old != nil {
		next = old.generation + 1
	}
	l.state.Store(&gatewayState{config: c, pins: allowed, generation: next})
	return nil
}

// Generation counts reloads, so a connection dialed while one happened can
// tell it was made with the identity before it.
func (l *GatewayLink) Generation() uint64 { return l.state.Load().generation }

// Pinned reports whether an established connection's gateway is still
// pinned.
func (l *GatewayLink) Pinned(c net.Conn) bool { return pinnedPeer(c, l.state.Load().pins) }

// Dial opens one link connection and completes the handshake.
func (l *GatewayLink) Dial(ctx context.Context, address string) (net.Conn, error) {
	return l.dial(ctx, address, l.state.Load().config)
}

// DialPurpose opens one link connection that carries a single dial-out
// request (GatewayDialProtocol). An edge that does not agree to the purpose
// is refused with ErrGatewayDialUnsupported.
func (l *GatewayLink) DialPurpose(ctx context.Context, address string) (net.Conn, error) {
	config := l.state.Load().config.Clone()
	config.NextProtos = []string{GatewayDialProtocol}
	c, err := l.dial(ctx, address, config)
	if err != nil {
		return nil, err
	}
	if !GatewayDialPurpose(c) {
		c.Close()
		return nil, ErrGatewayDialUnsupported
	}
	return c, nil
}

func (l *GatewayLink) dial(ctx context.Context, address string, config *tls.Config) (net.Conn, error) {
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 15 * time.Second}, Config: config}
	c, err := d.DialContext(ctx, "tcp", address)
	if err != nil {
		var identity *tls.AlertError
		if errors.As(err, &identity) || errors.Is(err, ErrGatewayIdentity) {
			return nil, ErrGatewayIdentity
		}
		return nil, err
	}
	return c, nil
}
