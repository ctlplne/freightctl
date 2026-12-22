// Package ftpsd maps authenticated FTP-over-TLS sessions to shared custody.
// The pinned protocol engine owns FTP framing and internally uses Go TLS;
// identity loading and channel-binding policy remain in internal/crypto.
package ftpsd

import (
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/ctlplne/freightctl/internal/admission"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/gateway"
	"github.com/ctlplne/freightctl/internal/proxyhdr"
	"github.com/ctlplne/freightctl/internal/store"
	ftp "github.com/fclairamb/ftpserverlib"
)

type Options struct {
	Identity                   *secure.FTPSIdentity
	Implicit, EnableActive     bool
	MaxConnections, MaxWriters int
	ListLimit                  int
	SessionLimit, IdleLimit    time.Duration
	// Plain enables the ftp-plain-compat-v1 profile. Nil (the default) keeps
	// every session encrypted.
	Plain *PlainPolicy
	// AS3 makes route folders AS3 receiving points. Plain sessions may never
	// use them: RFC 4823 requires AUTH TLS.
	AS3 []AS3Route
	// Passive, when set, fixes the passive data ports so a firewall or the
	// gateway can carry them (docs/gateway.md). Nil keeps ephemeral ports.
	Passive *PassiveRange
	// ProxyFrom lists the forwarders (such as the gateway link) whose
	// connections begin with a PROXY protocol version 2 header naming the
	// real client. Their control and data connections must carry one, and
	// the client it names is the session's address for every rule that
	// reads it (plain FTP networks, active-mode destinations, logs). From
	// any other peer the same bytes are never read as a header.
	ProxyFrom []*net.IPNet
	// ActiveRelay is the gateway link's active_listen for this server's
	// route (an IP literal and port). When set, an active-mode data
	// connection is asked of the link, whose edge dials the client back,
	// because behind a DMZ gateway only the edge can reach the client; the
	// server never dials the client itself. It needs EnableActive and
	// ProxyFrom, so the PORT/EPRT address is checked against the real client.
	ActiveRelay string
}

// PassiveRange is a run of passive data ports. The server listens on
// Listened..Listened+Count-1 and tells clients Host and the same position in
// Exposed..Exposed+Count-1, like a hotel switchboard that gives callers the
// public extension and rings the matching room inside. EPSV replies carry
// only the port, so clients reuse the address they reached the control
// connection on.
type PassiveRange struct {
	Host              string
	Exposed, Listened int
	Count             int
}

// MaxPassivePorts bounds a passive range.
const MaxPassivePorts = 64

func (r *PassiveRange) valid() bool {
	ip := net.ParseIP(r.Host)
	return ip != nil && ip.To4() != nil && r.Count >= 1 && r.Count <= MaxPassivePorts &&
		r.Exposed >= 1024 && r.Exposed+r.Count-1 <= 65535 && r.Listened >= 1024 && r.Listened+r.Count-1 <= 65535
}

// PlainPolicy is the explicit opt-in for plain FTP: a session that skips AUTH
// TLS sends its password and file bytes as readable text, like a postcard
// instead of a sealed letter. It is allowed only from the listed client
// networks, only for a credential confined to one folder with transfer-only
// permissions, and every session says so. AUTH TLS still works on the same
// listener and then the ordinary encrypted rules apply.
type PlainPolicy struct {
	Networks []*net.IPNet
}

// PlainProfile names the compatibility profile in events and documentation.
const PlainProfile = "ftp-plain-compat-v1"

// A password that crosses the network readable may only move files inside
// its own folder: no administration, delivery, workflow, key or AI rights.
var plainPermissions = map[string]bool{"read": true, "list": true, "write": true, "manage_paths": true}

const plainBanner = "freightctl WARNING: plain FTP compatibility. Without AUTH TLS your password and files cross the network unencrypted, and a dropped connection can look like a finished file. Use AUTH TLS if your client supports it."

type Server struct {
	custody *custody.Service
	options Options
	// Who is connected, who is signed in, and which files are open for
	// upload. None of them holds a lock or a database connection while its
	// client is slow, so there can be many; shares keep one address, one
	// account or one tenant from taking them all.
	connections, sessions, writers *admission.Door
	// as3 is what AS3 messages hold between them as they arrive: each stays
	// in memory until it is complete and verified.
	as3 *admission.Memory
}

// as3Memory is enough for eight of the largest AS3 messages, or for many
// small and slow ones.
const as3Memory = 8 * maxAS3Message

var errSession = errors.New("FTPS session refused")

// Refusals a person can act on; clients show the text after the reply code.
// 450 is "not now": the same upload may work in a moment.
var (
	errSessionShare = errors.New("this account or its tenant has as many FTPS sessions open as it may; end one and sign in again")
	errUploadShare  = storageReply{code: 450, text: "this account or its tenant has as many uploads open as it may; finish one and try again"}
	errUploadsFull  = storageReply{code: 450, text: "the server has as many uploads open as it takes; try again in a moment"}
)

func New(service *custody.Service, options Options) (*Server, error) {
	if service == nil || service.DB == nil || service.Disk == nil || service.MaxFile < 1 || service.MaxStored < service.MaxFile || service.NamespaceMaxEntries < 1 || options.Identity == nil {
		return nil, errSession
	}
	if options.MaxConnections < 1 || options.MaxConnections > 1024 || options.MaxWriters < 1 || options.MaxWriters > 1024 || options.ListLimit < 1 || options.ListLimit > 10000 {
		return nil, errSession
	}
	if options.SessionLimit < time.Second || options.SessionLimit > 24*time.Hour || options.IdleLimit < time.Second || options.IdleLimit > options.SessionLimit {
		return nil, errSession
	}
	if !ValidAS3Routes(options.AS3) {
		return nil, errSession
	}
	if options.Passive != nil && !options.Passive.valid() {
		return nil, errSession
	}
	if len(options.ProxyFrom) > 16 {
		return nil, errSession
	}
	if options.ActiveRelay != "" {
		host, port, err := net.SplitHostPort(options.ActiveRelay)
		n, perr := strconv.Atoi(port)
		if err != nil || perr != nil || n < 1 || n > 65535 || net.ParseIP(host) == nil || !options.EnableActive || len(options.ProxyFrom) == 0 {
			return nil, errSession
		}
	}
	for _, n := range options.ProxyFrom {
		if n == nil || n.IP == nil || n.Mask == nil {
			return nil, errSession
		}
	}
	if options.Plain != nil {
		// Implicit FTPS has no unencrypted phase, so the two cannot combine.
		if options.Implicit || len(options.Plain.Networks) < 1 || len(options.Plain.Networks) > 16 {
			return nil, errSession
		}
		for _, n := range options.Plain.Networks {
			if n == nil || n.IP == nil || n.Mask == nil {
				return nil, errSession
			}
		}
	}
	return &Server{custody: service, options: options, connections: admission.NewDoor(options.MaxConnections), sessions: admission.NewDoor(options.MaxConnections),
		writers: admission.NewDoor(options.MaxWriters), as3: admission.NewMemory(as3Memory)}, nil
}

// openUpload counts one more file open for upload.
func (s *Server) openUpload(tenant, actor string) (func(), error) {
	leave, full := s.writers.Enter(s.writers.Account(tenant, actor)...)
	switch {
	case leave != nil:
		return leave, nil
	case full == admission.Full:
		return nil, errUploadsFull
	}
	return nil, errUploadShare
}

// Serve owns the supplied loopback listener and waits for its task-owned
// sessions to cancel and close their handles before returning.
func (s *Server) Serve(ctx context.Context, listener net.Listener) error {
	addr, ok := listener.Addr().(*net.TCPAddr)
	if !ok || addr == nil || !addr.IP.IsLoopback() || addr.Port < 1 {
		return errSession
	}
	if len(s.options.ProxyFrom) > 0 {
		listener = &proxyhdr.Listener{Listener: listener, Trusted: s.options.ProxyFrom, Timeout: proxyHeaderTimeout}
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer listener.Close()
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = listener.Close()
		case <-done:
		}
	}()
	var sessions sync.WaitGroup
	defer sessions.Wait()
	defer cancel()
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return errSession
		}
		leave, _ := s.connections.Enter(s.connections.Peer(conn.RemoteAddr().String()))
		if leave == nil {
			_ = conn.Close()
			continue
		}
		sessions.Add(1)
		go func() {
			defer sessions.Done()
			defer leave()
			s.session(ctx, conn)
		}()
	}
}

func (s *Server) session(parent context.Context, raw net.Conn) {
	defer raw.Close()
	ctx, cancel := context.WithTimeout(parent, s.options.SessionLimit)
	defer cancel()
	binding, err := s.options.Identity.BindFTPSControl(raw.LocalAddr())
	if err != nil {
		return
	}
	defer binding.Close()
	end, _ := ctx.Deadline()
	conn := net.Conn(&deadlineConn{Conn: raw, end: end, idle: s.options.IdleLimit})
	if s.options.Implicit {
		conn = binding.FTPSImplicitServer(conn)
	}
	l := &singleListener{conn: conn, raw: raw, done: make(chan struct{})}
	d := &sessionDriver{server: s, ctx: ctx, cancel: cancel, binding: binding, listener: l, end: end,
		passive: make(map[*passiveListener]struct{}), data: make(map[*deadlineConn]struct{}), departed: make(chan struct{})}
	defer d.stop()
	watchDone := make(chan struct{})
	defer close(watchDone)
	go func() {
		select {
		case <-ctx.Done():
			d.stop()
		case <-watchDone:
		}
	}()
	engine := ftp.NewFtpServer(d) // Upstream's default logger discards all output.
	_ = engine.ListenAndServe()
	_ = engine.Stop()
	d.stop()
	if l.wasAccepted() {
		<-d.departed
	}
}

type sessionDriver struct {
	server     *Server
	ctx        context.Context
	cancel     context.CancelFunc
	binding    *secure.FTPSChannelBinding
	listener   *singleListener
	end        time.Time
	mu         sync.Mutex
	closed     bool
	fs         *filesystem
	passive    map[*passiveListener]struct{}
	data       map[*deadlineConn]struct{}
	pbsz, prot bool
	plain      bool // authenticated without AUTH TLS under PlainPolicy
	stopOnce   sync.Once
	departed   chan struct{}
	signedIn   func() // ends the account's share of sessions
}

func (d *sessionDriver) GetSettings() (*ftp.Settings, error) {
	local := d.listener.Addr().(*net.TCPAddr)
	mode := ftp.MandatoryEncryption
	if d.server.options.Implicit {
		mode = ftp.ImplicitEncryption
	} else if d.server.options.Plain != nil {
		// The engine lets USER through without TLS; BeforeCommand, PreAuthUser
		// and AuthUser still apply the plain network and credential policy.
		mode = ftp.ClearOrEncrypted
	}
	public := ""
	if local.IP.To4() != nil {
		public = local.IP.String()
	}
	var passive ftp.PasvPortGetter
	if r := d.server.options.Passive; r != nil {
		public = r.Host
		passive = ftp.PortMappingRange{ExposedStart: r.Exposed, ListenedStart: r.Listened, Count: r.Count}
	}
	return &ftp.Settings{Listener: d.listener, PublicHost: public, PassiveTransferListenIP: local.IP.String(), PassiveTransferPortRange: passive, Banner: "freightctl custody",
		TLSRequired: mode, IdleTimeout: int(d.server.options.IdleLimit / time.Second), ConnectionTimeout: 5,
		DisableSite: true, DisableSTAT: true, DisableMFMT: true, DisableLISTArgs: true, DisableActiveMode: !d.server.options.EnableActive,
		DefaultTransferType: ftp.TransferTypeBinary, ActiveTransferPortNon20: true,
		ActiveTransferLocalIPResolver: func(ftp.ClientContext) net.IP { return local.IP }}, nil
}

func (d *sessionDriver) GetTLSConfig() (*secure.TLSConfiguration, error) {
	return d.binding.TLSConfig(), nil
}
func (d *sessionDriver) ClientConnected(cc ftp.ClientContext) (string, error) {
	if d.ctx.Err() != nil {
		return "", errSession
	}
	if d.server.options.Plain != nil {
		return plainBanner, nil
	}
	return "freightctl: encrypted commands and session-bound encrypted data required", nil
}

// plainPeer reports whether this control connection may continue without
// TLS: the profile is enabled and the peer's numeric address is listed.
func (d *sessionDriver) plainPeer(cc ftp.ClientContext) bool {
	if d.server.options.Plain == nil || cc.HasTLSForControl() {
		return false
	}
	peer, ok := cc.RemoteAddr().(*net.TCPAddr)
	if !ok || peer == nil || peer.IP == nil {
		return false
	}
	for _, n := range d.server.options.Plain.Networks {
		if n.Contains(peer.IP) {
			return true
		}
	}
	return false
}
func (d *sessionDriver) ClientDisconnected(ftp.ClientContext) {
	d.stop()
	close(d.departed)
}
func (d *sessionDriver) PreAuthUser(cc ftp.ClientContext, user string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed || d.fs != nil || !(cc.HasTLSForControl() || d.plainPeer(cc)) || len(user) != 73 {
		return errSession
	}
	return nil
}
func (d *sessionDriver) AuthUser(cc ftp.ClientContext, user, pass string) (ftp.ClientDriver, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	plain := d.plainPeer(cc)
	if d.closed || d.fs != nil || !(cc.HasTLSForControl() || plain) || len(user) != 73 || user[36] != '/' || !store.ValidID(user[:36]) || !store.ValidID(user[37:]) || len(pass) != 64 {
		return nil, errSession
	}
	for _, c := range pass {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return nil, errSession
		}
	}
	secret := secure.ProtectBytes([]byte(pass))
	defer secret.Close()
	scope := store.Scope{Tenant: user[:36], Partner: user[37:], TokenHash: secure.Digest(secret.Bytes), SessionID: secure.NewID()}
	ctx, cancel := context.WithTimeout(d.ctx, 5*time.Second)
	defer cancel()
	t, err := d.server.custody.DB.Begin(ctx, scope)
	if err != nil {
		return nil, errSession
	}
	defer t.Tx.Rollback(ctx)
	leave, _ := d.server.sessions.Enter(d.server.sessions.Account(scope.Tenant, t.Actor)...)
	if leave == nil {
		return nil, errSessionShare
	}
	admitted := false
	defer func() {
		if !admitted {
			leave()
		}
	}()
	protocol := "ftps-explicit"
	if d.server.options.Implicit {
		protocol = "ftps-implicit"
	}
	session := map[string]any{"protocol": protocol, "authority_revision": t.AuthorityRevision, "tls_profile": "tls13-resumed-data-v1"}
	if plain {
		// Checked against the credential's current policy in the same
		// transaction that records the session, so a later grant change
		// cannot slip a broader credential through a stale decision.
		if t.Root == "/" || len(t.Permissions) == 0 {
			return nil, errSession
		}
		for _, p := range t.Permissions {
			if !plainPermissions[p] {
				return nil, errSession
			}
		}
		protocol = "ftp-plain"
		session = map[string]any{"protocol": protocol, "authority_revision": t.AuthorityRevision, "tls_profile": "none", "compatibility_profile": PlainProfile,
			"warning": "credential_and_payload_unencrypted; end_of_file_is_connection_close"}
	}
	_, err = t.Append(ctx, "ProtocolSessionStarted", scope.SessionID, session)
	if err == nil {
		err = t.Reauthorize(ctx)
	}
	if err == nil {
		err = t.Tx.Commit(ctx)
	}
	if err != nil || (!plain && d.binding.AllowData() != nil) {
		return nil, errSession
	}
	d.plain = plain
	d.signedIn = leave
	admitted = true
	scope.AuthorityRevision = t.AuthorityRevision
	as3, inside := sessionAS3(d.server.options.AS3, t.Root)
	d.fs = &filesystem{driver: d, scope: scope, actor: t.Actor, context: cc, open: make(map[*transfer]struct{}), as3: as3, as3Inside: inside}
	return d.fs, nil
}

func (d *sessionDriver) stop() {
	d.stopOnce.Do(func() {
		d.cancel()
		d.binding.Close()
		_ = d.listener.Close()
		d.mu.Lock()
		d.closed = true
		var listeners []*passiveListener
		var data []*deadlineConn
		for l := range d.passive {
			listeners = append(listeners, l)
		}
		for c := range d.data {
			data = append(data, c)
		}
		fs, signedIn := d.fs, d.signedIn
		d.mu.Unlock()
		if signedIn != nil {
			defer signedIn()
		}
		for _, l := range listeners {
			_ = l.Close()
		}
		for _, c := range data {
			_ = c.Close()
		}
		if fs != nil {
			fs.abort()
		}
	})
}

func (d *sessionDriver) WrapPassiveListener(l net.Listener) (net.Listener, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed || len(d.passive) >= 2 || !l.Addr().(*net.TCPAddr).IP.IsLoopback() {
		_ = l.Close()
		return nil, errSession
	}
	p := &passiveListener{Listener: l, driver: d}
	d.passive[p] = struct{}{}
	return p, nil
}

type passiveListener struct {
	net.Listener
	driver *sessionDriver
	once   sync.Once
}

func (p *passiveListener) Accept() (net.Conn, error) {
	c, err := p.Listener.Accept()
	if err != nil {
		return nil, err
	}
	// A data connection through a trusted forwarder names its client too.
	if trusted := p.driver.server.options.ProxyFrom; len(trusted) > 0 {
		if c, err = proxyhdr.Accept(c, trusted, proxyHeaderTimeout); err != nil {
			return nil, err
		}
	}
	return p.driver.WrapActiveConnection(c)
}

// proxyHeaderTimeout bounds how long a trusted forwarder may take to send
// its PROXY header.
const proxyHeaderTimeout = 5 * time.Second

// DialActive opens an active-mode data connection for the protocol engine.
// Without a relay it dials the client from the control connection's local
// address, as the engine would; with Options.ActiveRelay it asks the gateway
// link, whose edge dials the client back, and never dials directly.
func (d *sessionDriver) DialActive(raddr *net.TCPAddr, timeout time.Duration) (net.Conn, error) {
	if relay := d.server.options.ActiveRelay; relay != "" {
		return gateway.DialRelay(d.ctx, relay, raddr, timeout)
	}
	local := d.listener.Addr().(*net.TCPAddr)
	dialer := net.Dialer{Timeout: timeout, LocalAddr: &net.TCPAddr{IP: local.IP}}
	return dialer.DialContext(d.ctx, "tcp", raddr.String())
}

// Both data directions use the same bounded socket owner; the method name
// also satisfies the protocol engine's active-connection wrapper extension.
func (d *sessionDriver) WrapActiveConnection(c net.Conn) (net.Conn, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed || len(d.data) >= 2 {
		_ = c.Close()
		return nil, errSession
	}
	w := &deadlineConn{Conn: c, end: d.end, idle: d.server.options.IdleLimit, plainEOF: d.plain}
	w.release = func() { d.mu.Lock(); delete(d.data, w); d.mu.Unlock() }
	d.data[w] = struct{}{}
	return w, nil
}
func (p *passiveListener) Close() error {
	err := p.Listener.Close()
	p.once.Do(func() { p.driver.mu.Lock(); delete(p.driver.passive, p); p.driver.mu.Unlock() })
	return err
}

type singleListener struct {
	conn, raw        net.Conn
	mu               sync.Mutex
	accepted, closed bool
	done             chan struct{}
}

func (l *singleListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil, net.ErrClosed
	}
	if !l.accepted {
		l.accepted = true
		l.mu.Unlock()
		return l.conn, nil
	}
	l.mu.Unlock()
	<-l.done
	return nil, net.ErrClosed
}
func (l *singleListener) Addr() net.Addr    { return l.conn.LocalAddr() }
func (l *singleListener) wasAccepted() bool { l.mu.Lock(); defer l.mu.Unlock(); return l.accepted }
func (l *singleListener) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil
	}
	l.closed = true
	close(l.done)
	return l.raw.Close()
}

type deadlineConn struct {
	net.Conn
	end     time.Time
	idle    time.Duration
	once    sync.Once
	release func()
	// plainEOF is set only for data sockets of a plain FTP session, where
	// stream mode has no other end-of-file marker than the client closing.
	plainEOF bool
}

func (c *deadlineConn) bound(t time.Time) time.Time {
	if t.IsZero() || t.After(c.end) {
		return c.end
	}
	return t
}
func (c *deadlineConn) SetDeadline(t time.Time) error     { return c.Conn.SetDeadline(c.bound(t)) }
func (c *deadlineConn) SetReadDeadline(t time.Time) error { return c.Conn.SetReadDeadline(c.bound(t)) }
func (c *deadlineConn) SetWriteDeadline(t time.Time) error {
	return c.Conn.SetWriteDeadline(c.bound(t))
}
func (c *deadlineConn) Read(p []byte) (int, error) {
	if err := c.SetReadDeadline(time.Now().Add(c.idle)); err != nil {
		return 0, err
	}
	n, err := c.Conn.Read(p)
	// TLS close_notify is processed inside tls.Conn before a raw socket EOF.
	// An unnotified EOF must remain a transfer error; Go TLS otherwise accepts
	// a record-boundary TCP EOF for compatibility, which can seal a short file.
	if err == io.EOF && !c.plainEOF {
		err = errors.New("FTPS transport closed without TLS completion")
	}
	return n, err
}
func (c *deadlineConn) Write(p []byte) (int, error) {
	if err := c.SetWriteDeadline(time.Now().Add(c.idle)); err != nil {
		return 0, err
	}
	return c.Conn.Write(p)
}
func (c *deadlineConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() {
		if c.release != nil {
			c.release()
		}
	})
	return err
}
