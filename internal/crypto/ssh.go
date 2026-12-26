package crypto

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
)

type SSHPublic struct {
	Wire        []byte
	Fingerprint string
}
type SSHPrincipal struct {
	Tenant, Partner, Actor, Fingerprint string
	AuthorityRevision                   int64
}
type SSHOptions struct {
	HostKeyFile string
	// TransitionHostKeyFiles are an earlier server's other host keys, served
	// beside the Ed25519 host key while partners move: an ECDSA P-256 key
	// and an RSA key of 3072 to 8192 bits, at most one of each, so a client
	// that pinned either still finds it (docs/sftpgo-migration.md).
	TransitionHostKeyFiles []string
	// AnnouncedHostKeyFiles are host keys the server will serve later, such
	// as the next Ed25519 key. After sign-in it tells OpenSSH clients every
	// key it holds, these included (hostkeys-00@openssh.com), and proves it
	// holds each one when asked (hostkeys-prove-00@openssh.com), so a client
	// with UpdateHostKeys learns the next key before the switch. At most
	// three; nothing is announced when there are none.
	AnnouncedHostKeyFiles   []string
	MaxConnections          int
	SessionLimit, IdleLimit time.Duration
	// Admit, when set, decides instead of MaxConnections whether a peer may
	// come in, before a byte is read from it. leave is called when its
	// connection has ended.
	Admit func(peer net.Addr) (leave func(), ok bool)
	// Nil preserves the subsystem-only default. A configured selector parses
	// one literal legacy protocol request;it must never launch a shell/process.
	LegacySCP SSHCommandSelector
}

// SSHNotice is a reason to end a session that its client may read: its SSH
// program shows it to the person or writes it to the job's log.
type SSHNotice string

func (n SSHNotice) Error() string { return string(n) }

type SSHAuthorizer func(context.Context, string, SSHPublic) (SSHPrincipal, error)
type SSHSubsystem func(context.Context, SSHPrincipal, io.ReadWriteCloser) error
type SSHCommandSelector func(string) (SSHSubsystem, error)

func selectSSHSession(kind string, payload []byte, subsystem SSHSubsystem, commands SSHCommandSelector) (SSHSubsystem, bool) {
	var selected struct{ Name string }
	switch kind {
	case "subsystem":
		if len(payload) <= 128 && ssh.Unmarshal(payload, &selected) == nil && selected.Name == "sftp" {
			return subsystem, subsystem != nil
		}
	case "exec":
		if commands != nil && len(payload) <= 2052 && ssh.Unmarshal(payload, &selected) == nil && len(selected.Name) <= 2048 {
			handler, err := commands(selected.Name)
			return handler, err == nil && handler != nil
		}
	}
	return nil, false
}

func ValidateSSHPublic(public SSHPublic) (SSHPublic, error) {
	if len(public.Wire) < 16 || len(public.Wire) > 16384 {
		return SSHPublic{}, errors.New("invalid SSH public wire length")
	}
	key, err := ssh.ParsePublicKey(public.Wire)
	if err != nil {
		return SSHPublic{}, errors.New("invalid SSH public wire")
	}
	if err = publicPolicy(key); err != nil {
		return SSHPublic{}, err
	}
	fingerprint := ssh.FingerprintSHA256(key)
	if public.Fingerprint != fingerprint {
		return SSHPublic{}, errors.New("SSH public fingerprint differs")
	}
	return SSHPublic{Wire: key.Marshal(), Fingerprint: fingerprint}, nil
}

// publicKeyText reads one public key and what stands beside it: the line that
// ssh-keygen writes, or the block that PuTTY and other programs write (RFC 4716).
// Options before the key are refused, because they would be policy carried in from
// outside.
func publicKeyText(data []byte) (ssh.PublicKey, string, error) {
	const begin, end = "---- BEGIN SSH2 PUBLIC KEY ----", "---- END SSH2 PUBLIC KEY ----"
	refused := errors.New("one SSH public key without options is required")
	lines := strings.Split(strings.ReplaceAll(string(bytes.TrimSpace(data)), "\r\n", "\n"), "\n")
	if lines[0] != begin {
		key, comment, options, rest, err := ssh.ParseAuthorizedKey(data)
		if err != nil || len(options) != 0 || len(bytes.TrimSpace(rest)) != 0 {
			return nil, "", refused
		}
		return key, comment, nil
	}
	if lines[len(lines)-1] != end {
		return nil, "", refused
	}
	var body, comment string
	header := false
	for _, line := range lines[1 : len(lines)-1] {
		name, value, named := strings.Cut(line, ":")
		switch {
		case header: // a header goes on in the next line after a backslash
		case !named:
			body += strings.TrimSpace(line)
			continue
		case strings.EqualFold(name, "Comment"):
			comment = strings.Trim(strings.TrimSpace(value), `"`)
		}
		header = strings.HasSuffix(line, "\\")
	}
	wire, err := base64.StdEncoding.DecodeString(body)
	if err != nil {
		return nil, "", refused
	}
	key, err := ssh.ParsePublicKey(wire)
	if err != nil {
		return nil, "", refused
	}
	return key, comment, nil
}

// ErrSSHKeyKind says that a public key is one, but not of a kind that may sign in.
var ErrSSHKeyKind = errors.New("an SSH key must be Ed25519, ECDSA P-256, or RSA of 3072 to 8192 bits")

func publicPolicy(key ssh.PublicKey) error {
	switch key.Type() {
	case ssh.KeyAlgoED25519:
		return nil
	case ssh.KeyAlgoECDSA256:
		if k, ok := key.(ssh.CryptoPublicKey); ok {
			if _, ok = k.CryptoPublicKey().(*ecdsa.PublicKey); ok {
				return nil
			}
		}
	case ssh.KeyAlgoRSA:
		if k, ok := key.(ssh.CryptoPublicKey); ok {
			if r, ok := k.CryptoPublicKey().(*rsa.PublicKey); ok && r.N.BitLen() >= 3072 && r.N.BitLen() <= 8192 {
				return nil
			}
		}
	}
	return ErrSSHKeyKind
}

// transitionHostKeys reads an earlier server's other host keys. Each must
// meet the same policy as account keys and be ECDSA P-256 or RSA; an SSH
// server shows one key per type, so each type appears at most once and
// Ed25519 stays the host key itself.
func transitionHostKeys(files []string) ([]ssh.Signer, error) {
	if len(files) > 2 {
		return nil, errors.New("at most two SSH transition host keys: one ECDSA P-256 and one RSA")
	}
	seen := map[string]bool{}
	signers := make([]ssh.Signer, 0, len(files))
	for _, file := range files {
		secret, err := ReadSecret(file, 16384)
		if err != nil {
			return nil, err
		}
		signer, err := ssh.ParsePrivateKey(secret.Bytes)
		secret.Close()
		if err != nil {
			return nil, errors.New("cannot parse an SSH transition host key")
		}
		kind := signer.PublicKey().Type()
		if kind != ssh.KeyAlgoECDSA256 && kind != ssh.KeyAlgoRSA || publicPolicy(signer.PublicKey()) != nil {
			return nil, errors.New("an SSH transition host key must be ECDSA P-256 or RSA of 3072 to 8192 bits")
		}
		if seen[kind] {
			return nil, errors.New("only one SSH transition host key of each type")
		}
		seen[kind] = true
		if signer, err = sha2HostKey(signer); err != nil {
			return nil, err
		}
		signers = append(signers, signer)
	}
	return signers, nil
}

// sha2HostKey keeps an RSA host key to SHA-2 signatures (rsa-sha2-512 and
// rsa-sha2-256). Left alone, the server would also offer ssh-rsa, whose
// SHA-1 signatures account keys are already refused. Other keys pass
// through unchanged.
func sha2HostKey(signer ssh.Signer) (ssh.Signer, error) {
	if signer.PublicKey().Type() != ssh.KeyAlgoRSA {
		return signer, nil
	}
	algorithmSigner, ok := signer.(ssh.AlgorithmSigner)
	if !ok {
		return nil, errors.New("an RSA host key must sign with SHA-2")
	}
	return ssh.NewSignerWithAlgorithms(algorithmSigner, []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256})
}

// announcedHostKeys reads the keys to announce before they are served. Each
// meets the account key policy (Ed25519, ECDSA P-256 or RSA of 3072 to 8192
// bits) and none repeats a served key or another announced one. Three at
// most keep the announcement and its proofs small.
func announcedHostKeys(files []string, served []ssh.Signer) ([]ssh.Signer, error) {
	if len(files) > 3 {
		return nil, errors.New("at most three announced SSH host keys")
	}
	seen := map[string]bool{}
	for _, key := range served {
		seen[string(key.PublicKey().Marshal())] = true
	}
	signers := make([]ssh.Signer, 0, len(files))
	for _, file := range files {
		secret, err := ReadSecret(file, 16384)
		if err != nil {
			return nil, err
		}
		signer, err := ssh.ParsePrivateKey(secret.Bytes)
		secret.Close()
		if err != nil {
			return nil, errors.New("cannot parse an announced SSH host key")
		}
		if publicPolicy(signer.PublicKey()) != nil {
			return nil, errors.New("an announced SSH host key must be Ed25519, ECDSA P-256 or RSA of 3072 to 8192 bits")
		}
		wire := string(signer.PublicKey().Marshal())
		if seen[wire] {
			return nil, errors.New("an announced SSH host key repeats a served or announced key")
		}
		seen[wire] = true
		if signer, err = sha2HostKey(signer); err != nil {
			return nil, err
		}
		signers = append(signers, signer)
	}
	return signers, nil
}

// answerHostKeyProofs answers a signed-in client's connection requests.
// While keys are announced, an OpenSSH client asks the server to prove it
// holds the keys it has not seen (hostkeys-prove-00@openssh.com): the
// server signs this connection's session identifier with each, which a
// replayed answer or another server could not do. Two proofs per
// connection keep RSA signing bounded; anything else is refused, as before.
func answerHostKeyProofs(requests <-chan *ssh.Request, conn ssh.Conn, keys []ssh.Signer, announcing bool) {
	proofs := 0
	for request := range requests {
		if announcing && request.Type == "hostkeys-prove-00@openssh.com" && request.WantReply && proofs < 2 {
			proofs++
			signatures, ok := proveHostKeys(conn, keys, request.Payload)
			_ = request.Reply(ok, signatures)
			continue
		}
		if request.WantReply {
			_ = request.Reply(false, nil)
		}
	}
}

// proveHostKeys signs, for each host key the request names, the string
// "hostkeys-prove-00@openssh.com", the session identifier and the key, as
// OpenSSH's PROTOCOL file defines. An RSA key signs with the RSA algorithm
// the key exchange used, or rsa-sha2-512 when the exchange used another
// type, which is what OpenSSH checks. A key the server does not hold, or a
// malformed request, refuses the whole proof.
func proveHostKeys(conn ssh.Conn, keys []ssh.Signer, payload []byte) ([]byte, bool) {
	if len(payload) == 0 || len(payload) > 65536 {
		return nil, false
	}
	negotiated := ""
	if metadata, ok := conn.(ssh.AlgorithmsConnMetadata); ok {
		negotiated = metadata.Algorithms().HostKey
	}
	var reply []byte
	for count := 0; len(payload) > 0; count++ {
		var named struct {
			Key  []byte
			Rest []byte `ssh:"rest"`
		}
		if count >= len(keys) || ssh.Unmarshal(payload, &named) != nil {
			return nil, false
		}
		payload = named.Rest
		var signer ssh.Signer
		for _, key := range keys {
			if bytes.Equal(key.PublicKey().Marshal(), named.Key) {
				signer = key
				break
			}
		}
		algorithmSigner, ok := signer.(ssh.AlgorithmSigner)
		if !ok {
			return nil, false
		}
		algorithm := signer.PublicKey().Type()
		if algorithm == ssh.KeyAlgoRSA {
			algorithm = ssh.KeyAlgoRSASHA512
			if negotiated == ssh.KeyAlgoRSASHA256 || negotiated == ssh.KeyAlgoRSASHA512 {
				algorithm = negotiated
			}
		}
		signature, err := algorithmSigner.SignWithAlgorithm(rand.Reader, ssh.Marshal(struct {
			Purpose      string
			Session, Key []byte
		}{"hostkeys-prove-00@openssh.com", conn.SessionID(), named.Key}), algorithm)
		if err != nil {
			return nil, false
		}
		reply = append(reply, ssh.Marshal(struct{ Signature []byte }{ssh.Marshal(signature)})...)
	}
	return reply, true
}

// HostKeyFingerprints names the SHA-256 fingerprints of the host key and any
// transition keys, so an operator can compare them with the old server's.
func HostKeyFingerprints(options SSHOptions) ([]string, error) {
	return keyFingerprints(append([]string{options.HostKeyFile}, options.TransitionHostKeyFiles...))
}

// AnnouncedHostKeyFingerprints names the announced keys' SHA-256
// fingerprints, so an operator can check what clients are about to learn.
func AnnouncedHostKeyFingerprints(options SSHOptions) ([]string, error) {
	return keyFingerprints(options.AnnouncedHostKeyFiles)
}

func keyFingerprints(files []string) ([]string, error) {
	out := make([]string, 0, len(files))
	for _, file := range files {
		secret, err := ReadSecret(file, 16384)
		if err != nil {
			return nil, err
		}
		signer, err := ssh.ParsePrivateKey(secret.Bytes)
		secret.Close()
		if err != nil {
			return nil, errors.New("cannot parse an SSH host key")
		}
		out = append(out, signer.PublicKey().Type()+" "+ssh.FingerprintSHA256(signer.PublicKey()))
	}
	return out, nil
}

func ReadSSHPublic(path string) (SSHPublic, error) {
	public, _, err := ReadSSHPublicComment(path)
	return public, err
}

// ReadSSHPublicComment also gives what stands behind the key, where ssh-keygen
// writes whose it is.
func ReadSSHPublicComment(path string) (SSHPublic, string, error) {
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() < 1 || st.Size() > 16384 {
		return SSHPublic{}, "", errors.New("SSH public reference must be a bounded regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return SSHPublic{}, "", errors.New("cannot open SSH public reference")
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 16385))
	if err != nil || len(data) > 16384 {
		return SSHPublic{}, "", errors.New("SSH public reference exceeds its bound")
	}
	key, comment, err := publicKeyText(data)
	if err != nil {
		return SSHPublic{}, "", err
	}
	if err = publicPolicy(key); err != nil {
		return SSHPublic{}, "", err
	}
	return SSHPublic{Wire: key.Marshal(), Fingerprint: ssh.FingerprintSHA256(key)}, comment, nil
}
func GenerateSSHHostIdentity(privatePath, publicPath string) error {
	if privatePath == publicPath {
		return errors.New("SSH identity paths must differ")
	}
	for _, path := range []string{privatePath, publicPath} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			return errors.New("SSH identity targets must be new files")
		}
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	defer Clear(private)
	der, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		return err
	}
	defer Clear(der)
	encoded := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	defer Clear(encoded)
	pub, err := ssh.NewPublicKey(public)
	if err != nil {
		return err
	}
	if err = writeExclusive(privatePath, encoded); err != nil {
		return err
	}
	return writeExclusive(publicPath, ssh.MarshalAuthorizedKey(pub))
}

type idleConn struct {
	net.Conn
	deadline time.Time
	idle     time.Duration
	active   atomic.Bool
}

func (c *idleConn) touch() {
	next := time.Now().Add(c.idle)
	if next.After(c.deadline) {
		next = c.deadline
	}
	_ = c.Conn.SetDeadline(next)
}
func (c *idleConn) Read(p []byte) (int, error) {
	if c.active.Load() {
		c.touch()
	}
	return c.Conn.Read(p)
}
func (c *idleConn) Write(p []byte) (int, error) {
	if c.active.Load() {
		c.touch()
	}
	return c.Conn.Write(p)
}

// ServeSFTP owns SSH cryptography and allows exactly one artifact channel per
// connection. Only SFTP is enabled by default;the optional legacy selector
// supplies a typed protocol handler. No shell,environment,forwarding or agent.
func ServeSFTP(ctx context.Context, listener net.Listener, options SSHOptions, authorize SSHAuthorizer, subsystem SSHSubsystem) error {
	address, ok := listener.Addr().(*net.TCPAddr)
	if !ok || !address.IP.IsLoopback() {
		return errors.New("development SSH listener must be loopback")
	}
	secret, err := ReadSecret(options.HostKeyFile, 16384)
	if err != nil {
		return err
	}
	defer secret.Close()
	signer, err := ssh.ParsePrivateKey(secret.Bytes)
	if err != nil {
		return errors.New("cannot parse SSH host identity")
	}
	if signer.PublicKey().Type() != ssh.KeyAlgoED25519 {
		return errors.New("initial SSH host identity policy requires Ed25519")
	}
	transition, err := transitionHostKeys(options.TransitionHostKeyFiles)
	if err != nil {
		return err
	}
	served := append([]ssh.Signer{signer}, transition...)
	announced, err := announcedHostKeys(options.AnnouncedHostKeyFiles, served)
	if err != nil {
		return err
	}
	// hostKeys are all the keys a client may be told about. The
	// announcement naming them goes out only while some key is announced
	// ahead of being served: served keys first, then the announced ones.
	hostKeys, announcement := served, []byte(nil)
	if len(announced) > 0 {
		hostKeys = append(append([]ssh.Signer{}, served...), announced...)
		for _, key := range hostKeys {
			announcement = append(announcement, ssh.Marshal(struct{ Key []byte }{key.PublicKey().Marshal()})...)
		}
	}
	admit := options.Admit
	if admit == nil {
		if options.MaxConnections < 1 || options.MaxConnections > 1024 {
			return errors.New("invalid SSH connection budget")
		}
		slots := make(chan struct{}, options.MaxConnections)
		admit = func(net.Addr) (func(), bool) {
			select {
			case slots <- struct{}{}:
				return func() { <-slots }, true
			default:
				return nil, false
			}
		}
	}
	if options.SessionLimit <= 0 {
		options.SessionLimit = 5 * time.Minute
	}
	if options.IdleLimit <= 0 {
		options.IdleLimit = 30 * time.Second
	}
	algorithms := ssh.SupportedAlgorithms()
	config := &ssh.ServerConfig{Config: ssh.Config{KeyExchanges: algorithms.KeyExchanges, Ciphers: algorithms.Ciphers, MACs: algorithms.MACs}, MaxAuthTries: 3, PublicKeyAuthAlgorithms: algorithms.PublicKeyAuths, ServerVersion: "SSH-2.0-freightctl"}
	config.AddHostKey(signer)
	for _, key := range transition {
		config.AddHostKey(key)
	}
	config.PublicKeyCallback = func(metadata ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if len(metadata.User()) > 128 {
			return nil, errors.New("SSH identity denied")
		}
		if err := publicPolicy(key); err != nil {
			return nil, errors.New("SSH identity denied")
		}
		authCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		principal, err := authorize(authCtx, metadata.User(), SSHPublic{Wire: key.Marshal(), Fingerprint: ssh.FingerprintSHA256(key)})
		if err != nil {
			return nil, errors.New("SSH identity denied")
		}
		return &ssh.Permissions{ExtraData: map[any]any{"freightctl": principal}}, nil
	}
	var workers sync.WaitGroup
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-ctx.Done():
			listener.Close()
		case <-stop:
		}
	}()
	for {
		connection, err := listener.Accept()
		if err != nil {
			workers.Wait()
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		leave, ok := admit(connection.RemoteAddr())
		if !ok {
			connection.Close()
			continue
		}
		workers.Add(1)
		go func(raw net.Conn) {
			defer workers.Done()
			defer leave()
			defer raw.Close()
			sessionCtx, cancel := context.WithTimeout(ctx, options.SessionLimit)
			defer cancel()
			connectionStop := make(chan struct{})
			defer close(connectionStop)
			go func() {
				select {
				case <-sessionCtx.Done():
					raw.Close()
				case <-connectionStop:
				}
			}()
			_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
			deadline, _ := sessionCtx.Deadline()
			wrapped := &idleConn{Conn: raw, deadline: deadline, idle: options.IdleLimit}
			secure, channels, requests, err := ssh.NewServerConn(wrapped, config)
			if err != nil {
				return
			}
			var children sync.WaitGroup
			defer func() { cancel(); _ = secure.Close(); children.Wait() }()
			if secure.Permissions == nil {
				return
			}
			principal, ok := secure.Permissions.ExtraData["freightctl"].(SSHPrincipal)
			if !ok {
				return
			}
			wrapped.active.Store(true)
			wrapped.touch()
			if announcement != nil {
				// Every host key, the coming ones included, so an OpenSSH
				// client with UpdateHostKeys learns them now and the later
				// switch needs no new pin.
				_, _, _ = secure.SendRequest("hostkeys-00@openssh.com", false, announcement)
			}
			go answerHostKeyProofs(requests, secure.Conn, hostKeys, announcement != nil)
			used := false
			for incoming := range channels {
				if used || incoming.ChannelType() != "session" {
					_ = incoming.Reject(ssh.Prohibited, "only one artifact session is permitted")
					continue
				}
				used = true
				channel, channelRequests, err := incoming.Accept()
				if err != nil {
					return
				}
				children.Add(1)
				go func() {
					defer children.Done()
					defer channel.Close()
					for request := range channelRequests {
						selected, allowed := selectSSHSession(request.Type, request.Payload, subsystem, options.LegacySCP)
						if !allowed {
							_ = request.Reply(false, nil)
							continue
						}
						_ = request.Reply(true, nil)
						go func() {
							for extra := range channelRequests {
								_ = extra.Reply(false, nil)
							}
						}()
						err := selected(sessionCtx, principal, channel)
						var notice SSHNotice
						if errors.As(err, &notice) {
							_, _ = io.WriteString(channel.Stderr(), "freightctl: "+string(notice)+"\r\n")
						}
						status := uint32(0)
						if err != nil && !errors.Is(err, io.EOF) {
							status = 1
						}
						_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{status}))
						_ = channel.CloseWrite()
						return
					}
				}()
			}
		}(connection)
	}
}

// ParseSSHAuthorizedKey reads exactly one public key in authorized-keys
// form, as an incumbent server exports it. Options (forced commands, source
// restrictions) are refused: they would be policy carried in from outside.
func ParseSSHAuthorizedKey(line []byte) (SSHPublic, error) {
	if len(line) < 1 || len(line) > 16384 {
		return SSHPublic{}, errors.New("SSH public key exceeds its bound")
	}
	key, _, err := publicKeyText(line)
	if err != nil {
		return SSHPublic{}, err
	}
	if err = publicPolicy(key); err != nil {
		return SSHPublic{}, err
	}
	return SSHPublic{Wire: key.Marshal(), Fingerprint: ssh.FingerprintSHA256(key)}, nil
}
