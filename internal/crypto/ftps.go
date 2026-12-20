package crypto

import (
	"crypto/rand"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"os"
	"sync/atomic"
	"time"

	"github.com/ctlplne/freightctl/internal/protectedfs"
)

// TLSConfiguration keeps protocol adapters inside the cryptographic boundary.
// Adapters consume the configuration; they must not relax or mutate its policy.
type TLSConfiguration = tls.Config

// FTPSIdentity owns the parsed server key inside the cryptographic boundary.
// TLS makes its own key objects; clearing the PEM buffer cannot erase those
// library-owned objects. A server retains this identity for its bounded
// lifetime. Reload swaps in a renewed certificate from the same paths
// without a restart, like changing the name plate on a shop door while
// customers are inside: each FTPS control session keeps the certificate it
// started with for itself and its data connections, and the implicit TLS
// listeners (SMTPS, OFTP2, PeSIT) read the current one at each handshake.
type FTPSIdentity struct {
	certFile, keyFile string
	current           atomic.Pointer[tls.Certificate]
}

var errFTPSIdentity = errors.New("invalid FTPS certificate or protected key reference")
var errFTPSBinding = errors.New("FTPS data connection is not bound to an authenticated control session")

// LoadFTPSIdentity accepts a bounded regular certificate file and a protected
// key reference. Neither pathname nor library parsing error reaches the peer.
func LoadFTPSIdentity(certFile, keyFile string) (*FTPSIdentity, error) {
	pair, err := loadFTPSPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	i := &FTPSIdentity{certFile: certFile, keyFile: keyFile}
	i.current.Store(pair)
	return i, nil
}

// Reload reads the same two paths again with the same rules and, if they
// hold a matching pair that is valid now, presents it from the next
// session on. Otherwise it returns ErrServingCertificate and the current
// certificate stays.
func (i *FTPSIdentity) Reload() error {
	pair, err := loadFTPSPair(i.certFile, i.keyFile)
	if err != nil {
		return ErrServingCertificate
	}
	if now := time.Now(); now.Before(pair.Leaf.NotBefore) || now.After(pair.Leaf.NotAfter) {
		return ErrServingCertificate
	}
	i.current.Store(pair)
	return nil
}

// Fingerprint is the SHA-256 of the presented certificate, for logs.
func (i *FTPSIdentity) Fingerprint() string { return Digest(i.current.Load().Leaf.Raw) }

// NotAfter is when the presented certificate stops being valid.
func (i *FTPSIdentity) NotAfter() time.Time { return i.current.Load().Leaf.NotAfter }

// ImplicitTLSListener wraps a TCP listener in TLS 1.3 from the first byte
// (SMTPS, OFTP2, PeSIT), presenting the current certificate at each
// handshake. No session tickets, so a resumed connection cannot skip the
// full handshake.
func (i *FTPSIdentity) ImplicitTLSListener(inner net.Listener) net.Listener {
	c := TLSConfig()
	c.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return i.current.Load(), nil }
	c.SessionTicketsDisabled = true
	return tls.NewListener(inner, c)
}

func loadFTPSPair(certFile, keyFile string) (*tls.Certificate, error) {
	info, err := os.Lstat(certFile)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > 128<<10 {
		return nil, errFTPSIdentity
	}
	f, err := os.Open(certFile)
	if err != nil {
		return nil, errFTPSIdentity
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) || !opened.Mode().IsRegular() || opened.Size() != info.Size() {
		return nil, errFTPSIdentity
	}
	if err = protectedfs.ValidatePublicFile(f); err != nil {
		return nil, errFTPSIdentity
	}
	cert, err := io.ReadAll(io.LimitReader(f, (128<<10)+1))
	if err != nil || int64(len(cert)) != info.Size() {
		return nil, errFTPSIdentity
	}
	key, err := ReadSecret(keyFile, 128<<10)
	if err != nil {
		return nil, errFTPSIdentity
	}
	defer key.Close()
	pair, err := tls.X509KeyPair(cert, key.Bytes)
	if err != nil || len(pair.Certificate) > 8 || pair.Leaf == nil {
		return nil, errFTPSIdentity
	}
	return &pair, nil
}

// FTPSChannelBinding gives exactly one control connection its own unpredictable
// ticket key. A data connection must resume a TLS1.3 session using that key.
// Clients sharing an IP address therefore cannot exchange data-channel tickets.
// This proves TLS channel continuity, not account authority or file acceptance;
// the adapter must still reauthorize each operation through the custody service.
type FTPSChannelBinding struct {
	config *tls.Config
	phase  atomic.Uint32 // 0: control only, 1: authenticated, 2: permanently closed
}

// BindFTPSControl must be called once for each accepted control connection,
// before its explicit AUTH TLS or implicit TLS handshake. The same immutable
// configuration is used for that control connection and its data connections.
func (i *FTPSIdentity) BindFTPSControl(local net.Addr) (*FTPSChannelBinding, error) {
	tcp, ok := local.(*net.TCPAddr)
	if i == nil || i.current.Load() == nil || !ok || tcp == nil || tcp.IP == nil || tcp.Port < 1 || tcp.Port > 65535 {
		return nil, errFTPSBinding
	}
	controlAddress := tcp.String()
	key := ProtectBytes(make([]byte, 32))
	defer key.Close()
	if _, err := io.ReadFull(rand.Reader, key.Bytes); err != nil {
		return nil, errFTPSBinding
	}
	var tickets [1][32]byte
	copy(tickets[0][:], key.Bytes)
	defer Clear(tickets[0][:])
	b := &FTPSChannelBinding{}
	// The session keeps the certificate current at its start for its control
	// connection and every data connection, even if a reload follows.
	certificate := *i.current.Load()
	control := TLSConfig()
	control.Certificates = []tls.Certificate{certificate}
	control.SetSessionTicketKeys(tickets[:])
	control.VerifyConnection = func(state tls.ConnectionState) error {
		if b.phase.Load() == 2 || state.Version != tls.VersionTLS13 || state.DidResume {
			return errFTPSBinding
		}
		return nil
	}
	data := TLSConfig()
	data.Certificates = []tls.Certificate{certificate}
	data.SetSessionTicketKeys(tickets[:])
	data.VerifyConnection = func(state tls.ConnectionState) error {
		if b.phase.Load() != 1 || state.Version != tls.VersionTLS13 || !state.DidResume {
			return errFTPSBinding
		}
		return nil
	}
	b.config = TLSConfig()
	b.config.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if hello == nil || hello.Conn == nil || b.phase.Load() == 2 {
			return nil, errFTPSBinding
		}
		if hello.Conn.LocalAddr().String() == controlAddress {
			return control, nil
		}
		return data, nil
	}
	return b, nil
}

func (b *FTPSChannelBinding) TLSConfig() *TLSConfiguration { return b.config }

// FTPSImplicitServer wraps the already accepted control socket. Explicit FTPS
// uses the protocol library's AUTH TLS with the same immutable configuration.
func (b *FTPSChannelBinding) FTPSImplicitServer(conn net.Conn) net.Conn {
	return tls.Server(conn, b.config)
}

// FTPSDataResumed exposes only the completed TLS channel observation. It grants
// no application authority; protocol code must keep its ordinary live checks.
func FTPSDataResumed(conn net.Conn) bool {
	c, ok := conn.(*tls.Conn)
	if !ok {
		return false
	}
	s := c.ConnectionState()
	return s.HandshakeComplete && s.Version == tls.VersionTLS13 && s.DidResume
}

// AllowData follows successful application authentication and its audit commit.
// Closing a binding is irreversible, even if authentication races with shutdown.
func (b *FTPSChannelBinding) AllowData() error {
	if !b.phase.CompareAndSwap(0, 1) {
		return errFTPSBinding
	}
	return nil
}

// Close rejects subsequent handshakes. The adapter also closes established
// streams and cancels their custody contexts; a ticket is not a revocation lease.
func (b *FTPSChannelBinding) Close() { b.phase.Store(2) }
