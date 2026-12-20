package crypto

import (
	"crypto/tls"
	"errors"
	"os"
	"sync/atomic"
	"time"
)

// ErrServingCertificate is a certificate and key that cannot replace the one
// a server presents: unreadable, a key that does not match, or a
// certificate outside its validity period.
var ErrServingCertificate = errors.New("the HTTPS certificate and key cannot be used")

// ServingCertificate is the identity an HTTPS listener presents, swappable
// while it runs, like changing the name plate on a shop door without closing
// the shop: customers already inside keep talking to the same clerk (open
// TLS sessions are untouched), and the next customer to arrive reads the new
// plate (every new handshake gets the new certificate). A replacement that
// would make things worse is refused and the current plate stays.
type ServingCertificate struct {
	certPath, keyPath string
	current           atomic.Pointer[servingState]
}

type servingState struct {
	cert        *tls.Certificate
	notAfter    time.Time
	fingerprint string
}

// LoadServingCertificate reads the certificate and key a listener starts
// with. They must be a matching pair; validity is not checked here, so a
// server can start (and report the expiry) with the certificate it has.
func LoadServingCertificate(certPath, keyPath string) (*ServingCertificate, error) {
	s := &ServingCertificate{certPath: certPath, keyPath: keyPath}
	state, err := loadServing(certPath, keyPath)
	if err != nil {
		return nil, err
	}
	s.current.Store(state)
	return s, nil
}

// loadServing reads the key as a protected secret reference (a private,
// regular file, as at startup) and the certificate as public bytes.
func loadServing(certPath, keyPath string) (*servingState, error) {
	certPEM, err := os.ReadFile(certPath)
	if err != nil || len(certPEM) > 1<<20 {
		return nil, ErrServingCertificate
	}
	key, err := ReadSecret(keyPath, 16384)
	if err != nil {
		return nil, ErrServingCertificate
	}
	defer key.Close()
	pair, err := tls.X509KeyPair(certPEM, key.Bytes)
	if err != nil || pair.Leaf == nil {
		return nil, ErrServingCertificate
	}
	return &servingState{cert: &pair, notAfter: pair.Leaf.NotAfter, fingerprint: Digest(pair.Leaf.Raw)}, nil
}

// Reload reads the same two paths again and, if they hold a matching pair
// that is valid now, presents it to every new handshake. Otherwise it
// returns ErrServingCertificate and the current certificate stays.
func (s *ServingCertificate) Reload() error {
	next, err := loadServing(s.certPath, s.keyPath)
	if err != nil {
		return err
	}
	now := time.Now()
	if now.Before(next.cert.Leaf.NotBefore) || now.After(next.cert.Leaf.NotAfter) {
		return ErrServingCertificate
	}
	s.current.Store(next)
	return nil
}

// GetCertificate is the tls.Config hook: each handshake reads the current
// certificate once.
func (s *ServingCertificate) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return s.current.Load().cert, nil
}

// TLSConfig is the server's TLS policy presenting this certificate.
func (s *ServingCertificate) TLSConfig() *tls.Config {
	c := TLSConfig()
	c.GetCertificate = s.GetCertificate
	return c
}

// NotAfter is when the presented certificate stops being valid.
func (s *ServingCertificate) NotAfter() time.Time { return s.current.Load().notAfter }

// Fingerprint is the SHA-256 of the presented certificate, for logs.
func (s *ServingCertificate) Fingerprint() string { return s.current.Load().fingerprint }
