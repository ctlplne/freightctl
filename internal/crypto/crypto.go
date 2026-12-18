// Package crypto is the application boundary for cryptographic policy and secrets.
package crypto

import (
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
	"hash"
	"math/big"
	"net"
	"os"
	"runtime"
	"time"

	"github.com/ctlplne/freightctl/internal/protectedfs"
)

func Digest(b []byte) string { sum := sha256.Sum256(b); return hex.EncodeToString(sum[:]) }
func NewDigest() hash.Hash   { return sha256.New() }
func NewID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b[:])
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}
func Clear(b []byte) {
	for i := range b {
		b[i] = 0
	}
	runtime.KeepAlive(b)
}

// Secret owns a bounded buffer. Lock/dump protection is best effort and reported.
type Secret struct {
	Bytes  []byte
	Locked bool
}

// ProtectBytes takes ownership of a bounded caller buffer. HTTP and TLS
// libraries still make string copies; Close clears the buffer we control.
func ProtectBytes(b []byte) *Secret {
	s := &Secret{Bytes: b}
	s.Locked = protect(b)
	return s
}

func ReadSecret(path string, max int64) (*Secret, error) {
	lst, err := os.Lstat(path)
	if err != nil || !lst.Mode().IsRegular() {
		return nil, errors.New("secret reference must be a regular file, without symlink")
	}
	f, err := os.OpenFile(path, os.O_RDONLY, 0)
	if err != nil {
		return nil, errors.New("cannot open secret reference")
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !os.SameFile(lst, st) || !st.Mode().IsRegular() || st.Size() < 1 || st.Size() > max || protectedfs.ValidateFile(f) != nil {
		return nil, errors.New("secret must be a bounded regular file with protected access permissions")
	}
	b := make([]byte, st.Size())
	if _, err = f.ReadAt(b, 0); err != nil {
		Clear(b)
		return nil, errors.New("cannot read secret reference")
	}
	s := &Secret{Bytes: b}
	s.Locked = protect(b)
	return s, nil
}
func (s *Secret) Close() {
	Clear(s.Bytes)
	if s.Locked {
		unprotect(s.Bytes)
	}
	s.Bytes = nil
}

// NewAccountCredential returns a fresh account credential in the same form
// WriteToken stores (64 hex digits from 256 random bits) in a protected
// buffer, with the SHA-256 digest that authentication compares. The server
// keeps only the digest.
func NewAccountCredential() (*Secret, string, error) {
	b := make([]byte, 32)
	defer Clear(b)
	if _, err := rand.Read(b); err != nil {
		return nil, "", err
	}
	out := make([]byte, 64)
	hex.Encode(out, b)
	return ProtectBytes(out), Digest(out), nil
}

func WriteToken(path string) error {
	b := make([]byte, 32)
	defer Clear(b)
	if _, err := rand.Read(b); err != nil {
		return err
	}
	out := make([]byte, 64)
	defer Clear(out)
	hex.Encode(out, b)
	f, err := protectedfs.CreateExclusive(path)
	if err != nil {
		return errors.New("cannot create token reference")
	}
	defer f.Close()
	if _, err = f.Write(out); err != nil {
		return err
	}
	return f.Sync()
}
func TLSConfig() *tls.Config { return &tls.Config{MinVersion: tls.VersionTLS13} }

// TLSConfigWithRoots is TLSConfig trusting the system roots plus every
// certificate in a public PEM bundle. A bundle with no certificate is an error.
func TLSConfigWithRoots(pemBytes []byte) (*tls.Config, error) {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, errors.New("PEM bundle holds no certificate")
	}
	c := TLSConfig()
	c.RootCAs = pool
	return c, nil
}

// FillRandom fills b from the operating system's cryptographic source. It
// panics if that source fails, as NewID does, rather than emit weak IDs.
func FillRandom(b []byte) {
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
}

// Development certificate generation is explicit; production must enroll a trusted identity.
func DevCertificate(certPath, keyPath string) error {
	return DevCertificateValid(certPath, keyPath, time.Now().Add(-time.Minute), time.Now().Add(7*24*time.Hour))
}

// DevCertificateValid is DevCertificate with an explicit validity window, so
// a test receiver can present a certificate that has expired or is not yet
// valid and the sender's refusal can be shown to name that cause.
func DevCertificateValid(certPath, keyPath string, notBefore, notAfter time.Time) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return err
	}
	template := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "freightctl loopback development"}, NotBefore: notBefore, NotAfter: notAfter, IPAddresses: []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}, DNSNames: []string{"localhost"}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return err
	}
	k, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	defer Clear(k)
	for _, v := range []struct {
		path, kind string
		data       []byte
	}{{keyPath, "PRIVATE KEY", k}, {certPath, "CERTIFICATE", der}} {
		f, e := protectedfs.CreateExclusive(v.path)
		if e != nil {
			return errors.New("certificate target already exists or cannot be created")
		}
		e = pem.Encode(f, &pem.Block{Type: v.kind, Bytes: v.data})
		if e == nil {
			e = f.Sync()
		}
		closeErr := f.Close()
		if e != nil {
			return e
		}
		if closeErr != nil {
			return closeErr
		}
	}
	return nil
}
