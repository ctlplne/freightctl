package crypto

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ctlplne/freightctl/internal/egress"
	"golang.org/x/crypto/ssh"
)

var sshUserPattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$`)

// The server's existing identity is tenant.partner.actor, each a canonical
// UUID. Accept that exact account shape in addition to the short peer profile;
// neither syntax grants authority or replaces the registered-key check.
const sshParticipantID = `[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`

var sshParticipantPattern = regexp.MustCompile(`^` + sshParticipantID + `(?:\.` + sshParticipantID + `){2}$`)

type SSHDestination struct {
	Address        string    `json:"address"`
	User           string    `json:"user"`
	Host           SSHPublic `json:"host"`
	KeyFile        string    `json:"key_reference"`
	KeyFingerprint string    `json:"key_fingerprint"`
}

func ValidateSSHDestination(d SSHDestination) error {
	if err := ValidateSSHDestinationPublic(d); err != nil {
		return err
	}
	_, err := clientSigner(d)
	return err
}

// ValidateSSHDestinationPublic checks the endpoint and public pin without
// opening the private identity. It permits inspecting archived metadata.
func ValidateSSHDestinationPublic(d SSHDestination) error {
	if !egress.ValidAddress(d.Address) || (!sshUserPattern.MatchString(d.User) && !sshParticipantPattern.MatchString(d.User)) {
		return errors.New("an SFTP destination needs host:port, with an IP address or a DNS name in lower case, and a bounded SSH username")
	}
	_, err := ValidateSSHPublic(d.Host)
	return err
}
func clientSigner(d SSHDestination) (ssh.Signer, error) {
	secret, err := ReadSecret(d.KeyFile, 16384)
	if err != nil {
		return nil, err
	}
	defer secret.Close()
	signer, err := ssh.ParsePrivateKey(secret.Bytes)
	if err != nil || publicPolicy(signer.PublicKey()) != nil || ssh.FingerprintSHA256(signer.PublicKey()) != d.KeyFingerprint {
		return nil, errors.New("SSH client identity differs from its approved reference")
	}
	return signer, nil
}

type sshClientStream struct {
	io.Reader
	io.Writer
	raw     net.Conn
	client  *ssh.Client
	session *ssh.Session
	once    sync.Once
	stop    chan struct{}
	done    chan struct{}
}

func (s *sshClientStream) Close() error {
	s.once.Do(func() { close(s.stop); _ = s.raw.Close(); _ = s.session.Close(); _ = s.client.Close(); <-s.done })
	return nil
}

// pinnedHostAlgorithms offers the server only the signature algorithms of
// the pinned host key. A server with several host keys (RSA, ECDSA and
// Ed25519 is common) presents the first one the client offers; offering
// every algorithm would make it present a key other than the pinned one,
// which the pin then (correctly) refuses.
func pinnedHostAlgorithms(host SSHPublic) ([]string, error) {
	key, err := ssh.ParsePublicKey(host.Wire)
	if err != nil || publicPolicy(key) != nil {
		return nil, errors.New("pinned SSH host key is unusable")
	}
	switch key.Type() {
	case ssh.KeyAlgoRSA:
		return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}, nil
	default:
		return []string{key.Type()}, nil
	}
}

// scanHostKey reads the host key an SSH server shows, as type and SHA-256
// fingerprint, and stops at the host key check, before any sign-in, as
// ssh-keyscan does: one bounded connection to the pinned address that
// sends nothing but the key exchange. It answers "" when no key is read.
func scanHostKey(ctx context.Context, address string, deadline time.Time) string {
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	raw, err := egress.Dial(ctx, address, 5*time.Second)
	if err != nil {
		return ""
	}
	defer raw.Close()
	if limit := time.Now().Add(15 * time.Second); limit.Before(deadline) {
		deadline = limit
	}
	_ = raw.SetDeadline(deadline)
	a := ssh.SupportedAlgorithms()
	shown := make(chan string, 1)
	_, _, _, _ = ssh.NewClientConn(raw, address, &ssh.ClientConfig{Config: ssh.Config{KeyExchanges: a.KeyExchanges, Ciphers: a.Ciphers, MACs: a.MACs},
		User: "host-key-scan", HostKeyAlgorithms: a.HostKeys, HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
			select {
			case shown <- k.Type() + " " + ssh.FingerprintSHA256(k):
			default:
			}
			return errors.New("host key read; no sign-in")
		}})
	select {
	case key := <-shown:
		return key
	default:
		return ""
	}
}

// peerSilence is how long a partner's server may say nothing before a
// connection is given up, whatever the protocol. It may be bringing a large
// file safely onto a slow disk, or opening a large message before it signs the
// receipt.
const peerSilence = time.Minute

// peerDeadline is when a connection to a partner ends in any case: when the
// caller's time is up, which depends on the size of the file, or after 90
// seconds if the caller set no time.
func peerDeadline(ctx context.Context) time.Time {
	if deadline, ok := ctx.Deadline(); ok {
		return deadline
	}
	return time.Now().Add(90 * time.Second)
}

// DialSFTP uses only the explicit key and pinned host wire. No SSH config, agent,
// password, command execution or forwarding is consulted. A DNS name says only
// where to knock; who opens is decided by the pinned host key.
func DialSFTP(ctx context.Context, d SSHDestination) (io.ReadWriteCloser, error) {
	if err := ValidateSSHDestination(d); err != nil {
		return nil, err
	}
	signer, err := clientSigner(d)
	if err != nil {
		return nil, err
	}
	raw, err := egress.Dial(ctx, d.Address, 5*time.Second)
	if err != nil {
		return nil, fmt.Errorf("SFTP receiver unavailable: %w", err)
	}
	success := false
	defer func() {
		if !success {
			raw.Close()
		}
	}()
	deadline := peerDeadline(ctx)
	wrapped := &idleConn{Conn: raw, deadline: deadline, idle: peerSilence}
	wrapped.active.Store(true)
	wrapped.touch()
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		select {
		case <-ctx.Done():
			raw.Close()
		case <-stop:
		}
	}()
	defer func() {
		if !success {
			close(stop)
			<-done
		}
	}()
	a := ssh.SupportedAlgorithms()
	hostAlgorithms, err := pinnedHostAlgorithms(d.Host)
	if err != nil {
		return nil, err
	}
	// The callback runs on the handshake's goroutine; the flag tells the
	// refusal of a different host key apart from any other failure, and
	// presented keeps the key that was shown instead.
	var hostRefused atomic.Bool
	presented := make(chan string, 1)
	cfg := &ssh.ClientConfig{Config: ssh.Config{KeyExchanges: a.KeyExchanges, Ciphers: a.Ciphers, MACs: a.MACs}, User: d.User, Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, HostKeyAlgorithms: hostAlgorithms, HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
		if publicPolicy(k) != nil || !bytes.Equal(k.Marshal(), d.Host.Wire) {
			hostRefused.Store(true)
			select {
			case presented <- k.Type() + " " + ssh.FingerprintSHA256(k):
			default:
			}
			return errors.New("receiver host identity differs")
		}
		return nil
	}}
	connection, channels, requests, err := ssh.NewClientConn(wrapped, d.Address, cfg)
	if err != nil {
		var negotiation *ssh.AlgorithmNegotiationError
		switch {
		case hostRefused.Load():
			changed := &PeerHostKeyChanged{}
			select {
			case changed.Presented = <-presented:
			default:
			}
			return nil, changed
		case errors.As(err, &negotiation) && negotiation.What == "host key":
			// The receiver no longer offers the pinned key's type at all,
			// for example an RSA pin and a server rebuilt with Ed25519
			// only: its host key changed too. One more handshake, which
			// accepts any type, reads the key it shows now.
			return nil, &PeerHostKeyChanged{Presented: scanHostKey(ctx, d.Address, deadline)}
		}
		return nil, errors.New("receiver identity or SSH negotiation failed")
	}
	client := ssh.NewClient(connection, channels, requests)
	session, err := client.NewSession()
	if err != nil {
		client.Close()
		return nil, errors.New("SFTP session denied")
	}
	input, err := session.StdinPipe()
	if err != nil {
		session.Close()
		client.Close()
		return nil, err
	}
	output, err := session.StdoutPipe()
	if err != nil {
		session.Close()
		client.Close()
		return nil, err
	}
	session.Stderr = io.Discard // Server text is untrusted and never becomes operator evidence or policy.
	if err = session.RequestSubsystem("sftp"); err != nil {
		session.Close()
		client.Close()
		return nil, errors.New("SFTP subsystem denied")
	}
	success = true
	return &sshClientStream{Reader: output, Writer: input, raw: raw, client: client, session: session, stop: stop, done: done}, nil
}
