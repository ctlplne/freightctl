package crypto

import (
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"time"
)

// RADIUS (RFC 2865) predates modern cryptography: it hides the password
// and signs replies with MD5 keyed by a shared secret. freightctl only
// speaks it inside RadSec (RFC 6614), where TLS 1.3 with a pinned CA and a
// client certificate provides the real confidentiality and authentication,
// and the MD5 fields are kept and checked as the protocol requires. Over
// RadSec the shared secret is the fixed string "radsec".

// RADIUSRandom returns n random bytes for a request authenticator or
// identifier. RFC 2865 requires the request authenticator to be
// unpredictable.
func RADIUSRandom(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}

// RADIUSHidePassword applies RFC 2865 section 5.2: pad to a multiple of 16,
// then XOR each block with MD5(secret + previous block), starting from the
// request authenticator. The password must be 1-128 bytes.
func RADIUSHidePassword(secret, requestAuthenticator, password []byte) ([]byte, error) {
	if len(password) == 0 || len(password) > 128 || len(requestAuthenticator) != 16 {
		return nil, errors.New("RADIUS password must be 1-128 bytes")
	}
	out := make([]byte, (len(password)+15)/16*16)
	copy(out, password)
	previous := requestAuthenticator
	for i := 0; i < len(out); i += 16 {
		h := md5.New()
		h.Write(secret)
		h.Write(previous)
		block := h.Sum(nil)
		for j := 0; j < 16; j++ {
			out[i+j] ^= block[j]
		}
		previous = out[i : i+16]
	}
	return out, nil
}

// RADIUSMessageAuthenticator is HMAC-MD5 over the packet with the
// Message-Authenticator value zeroed (RFC 3579 section 3.2). For a reply,
// the authenticator field must hold the request authenticator.
func RADIUSMessageAuthenticator(secret, packet []byte) []byte {
	m := hmac.New(md5.New, secret)
	m.Write(packet)
	return m.Sum(nil)
}

// RADIUSResponseAuthenticator is MD5(Code+ID+Length+RequestAuth+Attributes+
// Secret) (RFC 2865 section 3): it proves the reply answers this request and
// came from a holder of the secret.
func RADIUSResponseAuthenticator(secret, packet, requestAuthenticator []byte) []byte {
	h := md5.New()
	h.Write(packet[:4])
	h.Write(requestAuthenticator)
	h.Write(packet[20:])
	h.Write(secret)
	return h.Sum(nil)
}

// RADIUSEqual compares authenticators in constant time.
func RADIUSEqual(a, b []byte) bool { return hmac.Equal(a, b) }

// DialRadSec opens RADIUS over TLS (RFC 6614): TLS 1.3 only, the server
// certificate verified for serverName against caPEM alone (never system
// roots), and freightctl's own client certificate presented. The private
// key is a protected secret the caller keeps owning.
func DialRadSec(ctx context.Context, address, serverName string, caPEM, certPEM []byte, key *Secret) (net.Conn, error) {
	pool := x509.NewCertPool()
	if serverName == "" || key == nil || !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("RadSec trust anchor, client key and server name required")
	}
	pair, err := tls.X509KeyPair(certPEM, key.Bytes)
	if err != nil {
		return nil, errors.New("RadSec client certificate and key do not match")
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool, ServerName: serverName, Certificates: []tls.Certificate{pair}}
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second}, Config: cfg}
	return d.DialContext(ctx, "tcp", address)
}
