package smtpd

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ctlplne/freightctl/internal/admission"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

// Server accepts mail only after TLS and AUTH PLAIN with a partner
// credential: the user name is "<tenant UUID>/<partner UUID>" and the
// password is the partner's 64-character token. Each message must name one
// configured route and carry a Message-ID; its attachments are written to
// <route folder>/mail-<id hash>/ and a ready.json manifest is written last.
// "250" means durable custody acceptance of all of them. It does not mean a
// person or system has read the files, and it is not a business
// acknowledgment; both are separate, later events.
type Server struct {
	cfg       *Config
	custody   *custody.Service
	log       *slog.Logger
	routes    map[string]string
	as1       map[string]*AS1Route
	door      *admission.Door // sessions; a quarter at most from one address
	refusing  chan struct{}
	memory    *admission.Memory // what messages hold between them, as they arrive
	reconcile Reconciler
}

// Reconciler completes the sent delivery that a filed AS1 receipt names and
// reports its state. It runs after the receipt is durable, so a failure
// changes nothing the partner was told: reconcile can simply run again.
type Reconciler func(ctx context.Context, deliveryID string) (string, error)

// SetReconciler installs the reconciler. Call it before Serve.
func (s *Server) SetReconciler(r Reconciler) { s.reconcile = r }

func New(cfg *Config, service *custody.Service, log *slog.Logger) (*Server, error) {
	if cfg == nil || service == nil || service.DB == nil || service.Disk == nil || service.MaxFile < 1 || log == nil {
		return nil, ErrConfiguration
	}
	s := &Server{cfg: cfg, custody: service, log: log, routes: map[string]string{}, as1: map[string]*AS1Route{},
		door: admission.NewDoor(cfg.MaxSessions), refusing: make(chan struct{}, 64), memory: admission.NewMemory(int64(cfg.MaxReceiving) * cfg.MaxMessageBytes)}
	for _, r := range cfg.Routes {
		s.routes[r.Name] = r.Directory
		if r.AS1 != nil {
			s.as1[r.Name] = r.AS1
		}
	}
	return s, nil
}

func take(c chan struct{}) bool {
	select {
	case c <- struct{}{}:
		return true
	default:
		return false
	}
}

// Serve accepts connections from an implicit-TLS listener until ctx ends,
// then waits for open sessions to finish their current command.
func (s *Server) Serve(ctx context.Context, l net.Listener) error {
	stop := context.AfterFunc(ctx, func() { l.Close() })
	defer stop()
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		c, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			return err
		}
		leave, _ := s.door.Enter(s.door.Peer(c.RemoteAddr().String()))
		if leave == nil {
			s.log.Warn("mail drop at capacity", "event", "mail_capacity")
			if !take(s.refusing) {
				c.Close()
				continue
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { <-s.refusing }()
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				fmt.Fprintf(c, "421 4.3.2 %s mail drop busy, try again later\r\n", s.cfg.Domain)
			}()
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer leave()
			sess := &session{s: s, c: c, r: bufio.NewReaderSize(c, 4096), w: bufio.NewWriter(c), id: secure.NewID()}
			stop := context.AfterFunc(ctx, func() { c.SetDeadline(time.Now()) })
			defer stop()
			sess.run(ctx)
			c.Close()
		}()
	}
}

type session struct {
	s     *Server
	c     net.Conn
	r     *bufio.Reader
	w     *bufio.Writer
	id    string
	greet bool
	scope *store.Scope
	actor string
	// The current transaction: a drop route, or one secure-mail recipient.
	mail     bool
	from     string
	route    string
	secureTo []string
	// Bad commands and failed sign-ins end the session after a few tries.
	errors, authFailures int
}

func (ss *session) reply(code int, status, text string) error {
	if status != "" {
		text = status + " " + text
	}
	ss.c.SetWriteDeadline(time.Now().Add(time.Duration(ss.s.cfg.CommandTimeoutSeconds) * time.Second))
	fmt.Fprintf(ss.w, "%d %s\r\n", code, text)
	return ss.w.Flush()
}

func (ss *session) refused(r *refusal) error { return ss.reply(r.code, r.status, r.text) }

// readLine reads one CRLF-terminated command line of at most limit octets.
func (ss *session) readLine(limit int) (string, error) {
	ss.c.SetReadDeadline(time.Now().Add(time.Duration(ss.s.cfg.CommandTimeoutSeconds) * time.Second))
	line, err := ss.r.ReadSlice('\n')
	if err == bufio.ErrBufferFull || (err == nil && len(line) > limit) {
		for err == bufio.ErrBufferFull {
			_, err = ss.r.ReadSlice('\n')
		}
		if err != nil {
			return "", err
		}
		return "", errLineTooLong
	}
	if err != nil {
		return "", err
	}
	if len(line) < 2 || line[len(line)-2] != '\r' || bytes.IndexByte(line[:len(line)-2], '\r') >= 0 {
		return "", errCommandLine
	}
	return string(line[:len(line)-2]), nil
}

var (
	errLineTooLong = errors.New("command line too long")
	errCommandLine = errors.New("command line must end with CRLF")
)

func (ss *session) run(ctx context.Context) {
	// The TLS handshake happens here, bounded like any other read.
	ss.c.SetDeadline(time.Now().Add(10 * time.Second))
	if hs, ok := ss.c.(interface{ HandshakeContext(context.Context) error }); ok {
		hctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		err := hs.HandshakeContext(hctx)
		cancel()
		if err != nil {
			ss.s.log.Warn("mail drop TLS handshake failed", "event", "mail_tls_failed")
			return
		}
	}
	ss.c.SetDeadline(time.Time{})
	if ss.reply(220, "", ss.s.cfg.Domain+" ESMTP freightctl mail drop") != nil {
		return
	}
	for ctx.Err() == nil {
		line, err := ss.readLine(1024)
		if errors.Is(err, errLineTooLong) || errors.Is(err, errCommandLine) {
			if ss.bad("5.5.2", err.Error()) != nil {
				return
			}
			continue
		}
		if err != nil {
			return
		}
		verb, arg, _ := strings.Cut(line, " ")
		switch strings.ToUpper(verb) {
		case "EHLO", "HELO":
			if strings.TrimSpace(arg) == "" {
				err = ss.reply(501, "5.5.4", "domain required")
				break
			}
			ss.greet, ss.mail, ss.route, ss.secureTo = true, false, "", nil
			if strings.ToUpper(verb) == "HELO" {
				err = ss.reply(250, "", ss.s.cfg.Domain)
				break
			}
			fmt.Fprintf(ss.w, "250-%s\r\n250-SIZE %d\r\n250-8BITMIME\r\n250-ENHANCEDSTATUSCODES\r\n", ss.s.cfg.Domain, ss.s.cfg.MaxMessageBytes)
			err = ss.reply(250, "", "AUTH PLAIN")
		case "AUTH":
			err = ss.auth(ctx, arg)
		case "MAIL":
			err = ss.mailFrom(arg)
		case "RCPT":
			err = ss.rcptTo(arg)
		case "DATA":
			err = ss.data(ctx, arg)
		case "RSET":
			ss.mail, ss.route, ss.secureTo = false, "", nil
			err = ss.reply(250, "2.0.0", "reset")
		case "NOOP":
			err = ss.reply(250, "2.0.0", "ok")
		case "QUIT":
			ss.reply(221, "2.0.0", "bye")
			return
		case "STARTTLS":
			err = ss.reply(502, "5.5.1", "this listener is TLS from the first byte")
		default:
			err = ss.bad("5.5.2", "command not recognized")
		}
		if err != nil {
			return
		}
	}
}

// bad counts protocol errors; the tenth ends the session.
func (ss *session) bad(status, text string) error {
	ss.errors++
	if ss.errors >= 10 {
		ss.reply(421, "4.7.0", "too many errors")
		return errors.New("too many errors")
	}
	return ss.reply(500, status, text)
}

func (ss *session) auth(ctx context.Context, arg string) error {
	if !ss.greet {
		return ss.reply(503, "5.5.1", "EHLO first")
	}
	if ss.scope != nil {
		return ss.reply(503, "5.5.1", "already authenticated")
	}
	mechanism, initial, _ := strings.Cut(arg, " ")
	if !strings.EqualFold(mechanism, "PLAIN") {
		return ss.reply(504, "5.5.4", "only AUTH PLAIN is offered")
	}
	if initial == "" {
		if err := ss.reply(334, "", ""); err != nil {
			return err
		}
		line, err := ss.readLine(1024)
		if err != nil {
			return err
		}
		initial = line
	}
	if initial == "*" {
		return ss.reply(501, "5.0.0", "authentication cancelled")
	}
	scope, ok := plainScope(initial)
	var actor string
	if ok {
		actx, cancel := context.WithTimeout(ctx, 15*time.Second)
		var err error
		actor, err = ss.checkWriter(actx, scope)
		ok = err == nil
		cancel()
	}
	if !ok {
		ss.authFailures++
		ss.s.log.Warn("mail drop sign-in refused", "event", "mail_auth_failed", "session", ss.id)
		if ss.authFailures >= 3 {
			ss.reply(421, "4.7.0", "too many failed sign-ins")
			return errors.New("too many failed sign-ins")
		}
		return ss.reply(535, "5.7.8", "authentication credentials invalid")
	}
	ss.scope, ss.actor = scope, actor
	return ss.reply(235, "2.7.0", "authenticated")
}

// plainScope decodes RFC 4616 PLAIN: [authzid] NUL authcid NUL password.
// The decoded buffer, which holds the token, is cleared before returning.
func plainScope(initial string) (*store.Scope, bool) {
	raw := make([]byte, base64.StdEncoding.DecodedLen(len(initial)))
	defer secure.Clear(raw)
	n, err := base64.StdEncoding.Decode(raw, []byte(initial))
	if err != nil {
		return nil, false
	}
	parts := bytes.Split(raw[:n], []byte{0})
	if len(parts) != 3 || len(parts[2]) != 64 {
		return nil, false
	}
	user := string(parts[1])
	if len(parts[0]) != 0 && string(parts[0]) != user {
		return nil, false
	}
	tenant, partner, ok := strings.Cut(user, "/")
	if !ok || !store.ValidID(tenant) || !store.ValidID(partner) {
		return nil, false
	}
	return &store.Scope{Tenant: tenant, Partner: partner, TokenHash: secure.Digest(parts[2])}, true
}

func (ss *session) checkWriter(ctx context.Context, scope *store.Scope) (string, error) {
	t, err := ss.s.custody.DB.Begin(ctx, *scope)
	if err != nil {
		return "", err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.Require("write"); err != nil {
		return "", err
	}
	return t.Actor, t.Tx.Commit(ctx)
}

func (ss *session) mailFrom(arg string) error {
	if ss.scope == nil {
		return ss.reply(530, "5.7.0", "authentication required")
	}
	if ss.mail {
		return ss.reply(503, "5.5.1", "nested MAIL command")
	}
	if len(arg) < 5 || !strings.EqualFold(arg[:5], "FROM:") {
		return ss.reply(501, "5.5.4", "syntax: MAIL FROM:<address>")
	}
	address, params, ok := pathAndParams(arg[5:])
	if !ok || len(address) > 254 {
		return ss.reply(501, "5.1.7", "bad sender address syntax")
	}
	for _, p := range params {
		key, value, _ := strings.Cut(p, "=")
		switch strings.ToUpper(key) {
		case "SIZE":
			n, err := strconv.ParseInt(value, 10, 64)
			if err != nil || n < 0 {
				return ss.reply(501, "5.5.4", "bad SIZE parameter")
			}
			if n > ss.s.cfg.MaxMessageBytes {
				return ss.reply(552, "5.3.4", "message exceeds the mail drop size limit")
			}
		case "BODY":
			if !strings.EqualFold(value, "7BIT") && !strings.EqualFold(value, "8BITMIME") {
				return ss.reply(501, "5.5.4", "bad BODY parameter")
			}
		default:
			return ss.reply(555, "5.5.4", "unsupported MAIL parameter")
		}
	}
	ss.mail, ss.route, ss.secureTo, ss.from = true, "", nil, address
	if local, domain, ok := strings.Cut(address, "@"); ok {
		ss.from = local + "@" + strings.ToLower(domain)
	}
	return ss.reply(250, "2.1.0", "sender ok")
}

func (ss *session) rcptTo(arg string) error {
	if !ss.mail {
		return ss.reply(503, "5.5.1", "MAIL first")
	}
	if len(arg) < 3 || !strings.EqualFold(arg[:3], "TO:") {
		return ss.reply(501, "5.5.4", "syntax: RCPT TO:<address>")
	}
	address, params, ok := pathAndParams(arg[3:])
	if !ok || len(params) != 0 {
		return ss.reply(501, "5.1.3", "bad recipient address syntax")
	}
	local, domain, ok := strings.Cut(address, "@")
	outside := ok && ss.s.cfg.SecureMail != nil && !strings.EqualFold(domain, ss.s.cfg.Domain)
	// A drop takes one recipient; secure mail takes several outside
	// recipients; the two never share a message.
	if ss.route != "" || !outside && len(ss.secureTo) > 0 {
		return ss.reply(452, "4.5.3", "one recipient per message; send the rest separately")
	}
	if outside {
		to, verdict := ss.secureRecipient(address)
		if verdict != nil {
			ss.s.log.Warn("secure mail recipient refused", "event", "secure_mail_refused", "session", ss.id, "reason", verdict.reason)
			return ss.refused(verdict)
		}
		if slices.Contains(ss.secureTo, to) {
			return ss.reply(250, "2.1.5", "secure mail recipient already named")
		}
		if len(ss.secureTo) >= maxSecureRecipients {
			return ss.reply(452, "4.5.3", "at most 8 secure mail recipients per message; send the rest separately")
		}
		ss.secureTo = append(ss.secureTo, to)
		return ss.reply(250, "2.1.5", "secure mail recipient ok")
	}
	if _, known := ss.s.routes[strings.ToLower(local)]; !ok || !known || !strings.EqualFold(domain, ss.s.cfg.Domain) {
		return ss.reply(550, "5.1.1", "no such mail drop")
	}
	ss.route = strings.ToLower(local)
	return ss.reply(250, "2.1.5", "mail drop ok")
}

// pathAndParams splits "<address> PARAM=VALUE ..." as used by MAIL and RCPT.
func pathAndParams(s string) (string, []string, bool) {
	s = strings.TrimLeft(s, " ")
	if !strings.HasPrefix(s, "<") {
		return "", nil, false
	}
	end := strings.IndexByte(s, '>')
	if end < 0 {
		return "", nil, false
	}
	address := s[1:end]
	if strings.ContainsAny(address, "<> \t") {
		return "", nil, false
	}
	return address, strings.Fields(s[end+1:]), true
}

func (ss *session) data(ctx context.Context, arg string) error {
	if strings.TrimSpace(arg) != "" {
		return ss.reply(501, "5.5.4", "DATA takes no argument")
	}
	if ss.route == "" && len(ss.secureTo) == 0 {
		return ss.reply(503, "5.5.1", "RCPT first")
	}
	held := ss.s.memory.Hold()
	defer held.Release()
	route, secureTo := ss.route, ss.secureTo
	ss.mail, ss.route, ss.secureTo = false, "", nil
	if err := ss.reply(354, "", "end data with <CRLF>.<CRLF>"); err != nil {
		return err
	}
	ss.c.SetReadDeadline(time.Now().Add(time.Duration(ss.s.cfg.DataTimeoutSeconds) * time.Second))
	raw, verdict, err := readData(ss.r, ss.s.cfg.MaxMessageBytes, held.Take)
	if err != nil {
		if errors.Is(err, errDrain) {
			ss.reply(552, "5.3.4", "message exceeds the mail drop size limit")
		}
		return err
	}
	defer secure.Clear(raw)
	if verdict == errMemoryFull {
		ss.s.log.Warn("mail drop memory full", "event", "mail_capacity", "session", ss.id)
		return ss.refused(verdict)
	}
	if verdict == nil && len(secureTo) > 0 {
		var m *message
		if m, verdict = parseMessage(raw, ss.s.cfg.MaxAttachments, ss.s.custody.MaxFile); verdict == nil {
			sctx, cancel := context.WithTimeout(ctx, secureSendWindow)
			defer cancel()
			var text string
			if text, verdict = ss.secureSend(sctx, secureTo, m); verdict == nil {
				return ss.reply(250, "2.0.0", text)
			}
		}
		ss.s.log.Warn("secure mail refused", "event", "secure_mail_refused", "session", ss.id, "reason", verdict.reason)
		return ss.refused(verdict)
	}
	if verdict == nil {
		var m *message
		as1 := ss.s.as1[route]
		if as1 != nil {
			m, verdict = parseAS1(raw, route, ss.s.cfg.Domain, as1, ss.s.custody.MaxFile, time.Now())
		} else {
			m, verdict = parseMessage(raw, ss.s.cfg.MaxAttachments, ss.s.custody.MaxFile)
		}
		if verdict == nil {
			sctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
			defer cancel()
			var batch string
			var stored, replayed int
			var size int64
			batch, stored, replayed, size, verdict = ss.store(sctx, route, m)
			if verdict == nil {
				ss.s.log.Info("mail accepted", "event", "mail_accepted", "session", ss.id, "route", route, "batch", batch,
					"attachments", stored, "replayed", replayed, "bytes", size, "as1", as1 != nil, "as1_receipt", m.receipt)
				if m.receipt {
					// The outcome is logged, never told to the sender: a receipt
					// may name any delivery, and its state is not theirs to see.
					ss.reconcileReceipt(ctx, m.id)
					return ss.reply(250, "2.0.0", "accepted signed AS1 receipt as "+batch)
				}
				if as1 != nil {
					return ss.reply(250, "2.0.0", "accepted verified AS1 message as "+batch)
				}
				return ss.reply(250, "2.0.0", fmt.Sprintf("accepted %d attachment(s) as %s", stored, batch))
			}
		}
	}
	ss.s.log.Warn("mail refused", "event", "mail_refused", "session", ss.id, "route", route, "reason", verdict.reason)
	return ss.refused(verdict)
}

// reconcileReceipt asks the delivery service to check the receipt just
// filed against the delivery it names (our Message-ID is <delivery id@our
// domain>) and logs the outcome. Without a reconciler, an operator or
// scheduler reconciles later.
func (ss *session) reconcileReceipt(ctx context.Context, originalID string) {
	if ss.s.reconcile == nil || !ourMessageID.MatchString(originalID) {
		return
	}
	rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	state, err := ss.s.reconcile(rctx, originalID[1:37])
	if err != nil {
		ss.s.log.Warn("AS1 receipt reconcile unavailable", "event", "as1_reconcile", "session", ss.id, "outcome", "unavailable")
		return
	}
	ss.s.log.Info("AS1 receipt reconciled", "event", "as1_reconcile", "session", ss.id, "outcome", state)
}

// readyManifest uses the collection ready-manifest fields: a reader checks
// every file's length and SHA-256 against it before using any of them.
type readyManifest struct {
	Schema int                       `json:"schema_version"`
	Batch  string                    `json:"batch_id"`
	Files  []workflow.CollectionFile `json:"files"`
}

// store writes each attachment, then the manifest. Keys derive from the
// route, the Message-ID and the position, so a client that resends after
// losing the 250 replays the same files instead of making copies, and a
// different message reusing a Message-ID is refused rather than mixed in.
// Publication never replaces an existing path: only the original key can
// have put a file there.
func (ss *session) store(ctx context.Context, route string, m *message) (string, int, int, int64, *refusal) {
	batch, stored, replayed, size, _, verdict := ss.storeIn(ctx, ss.s.routes[route], secure.Digest([]byte(route+"\n"+m.id)), m)
	return batch, stored, replayed, size, verdict
}

// storeIn writes one message's attachments under root/mail-<identity>/ and
// returns the files it holds, in attachment order.
func (ss *session) storeIn(ctx context.Context, root, identity string, m *message) (string, int, int, int64, []*store.File, *refusal) {
	batch := "mail-" + identity[:24]
	folder := root + "/" + batch
	var files []*store.File
	manifest := readyManifest{Schema: 1, Batch: batch}
	replayed := 0
	var total int64
	if _, err := ss.s.custody.PathCommand(ctx, *ss.scope, "mail:"+secure.Digest([]byte(identity+"\nfolder")), store.PathCommand{Operation: "mkdir", Path: folder}); err != nil {
		return "", 0, 0, 0, nil, storeRefusal(err)
	}
	for i, a := range m.attachments {
		digest := secure.Digest(a.data)
		key := "mail:" + secure.Digest([]byte(identity+"\n"+strconv.Itoa(i)))
		f, replay, err := ss.s.custody.AcceptAt(ctx, *ss.scope, key, int64(len(a.data)), digest, bytes.NewReader(a.data),
			custody.UploadTarget{Path: folder + "/" + a.name})
		if err != nil {
			return "", 0, 0, 0, nil, storeRefusal(err)
		}
		if replay {
			replayed++
		}
		files = append(files, f)
		total += int64(len(a.data))
		manifest.Files = append(manifest.Files, workflow.CollectionFile{Name: a.name, Size: int64(len(a.data)), SHA256: digest})
	}
	body, err := json.Marshal(manifest)
	if err != nil {
		return "", 0, 0, 0, nil, storeRefusal(err)
	}
	key := "mail:" + secure.Digest([]byte(identity+"\nready"))
	if _, _, err = ss.s.custody.AcceptAt(ctx, *ss.scope, key, int64(len(body)), secure.Digest(body), bytes.NewReader(body),
		custody.UploadTarget{Path: folder + "/ready.json"}); err != nil {
		return "", 0, 0, 0, nil, storeRefusal(err)
	}
	return batch, len(m.attachments), replayed, total, files, nil
}

func storeRefusal(err error) *refusal {
	switch {
	case errors.Is(err, store.ErrConflict), errors.Is(err, store.ErrExists):
		return refuse(554, "5.6.0", "this Message-ID was already accepted with different content", "message_id_conflict")
	case errors.Is(err, store.ErrUnauthorized), errors.Is(err, store.ErrForbidden):
		return refuse(550, "5.7.1", "credential no longer allows writing to this mail drop", "not_authorized")
	case errors.Is(err, store.ErrNotFound), errors.Is(err, store.ErrState), errors.Is(err, custody.ErrNamespaceParent):
		return refuse(451, "4.3.5", "mail drop folder is not ready, try again later", "route_folder_unavailable")
	case errors.Is(err, custody.ErrFileLimit):
		return refuse(552, "5.3.4", "an attachment exceeds the custody file limit", "attachment_too_big")
	case errors.Is(err, custody.ErrStorageFull), store.IsDatabaseFull(err):
		return refuse(452, "4.3.1", "storage is full, try again later", "storage_full")
	case errors.Is(err, custody.ErrCapacity), errors.Is(err, store.ErrLimit):
		return refuse(452, "4.3.1", "custody storage is full, try again later", "storage_quota_reached")
	case errors.Is(err, custody.ErrInput):
		return refuse(552, "5.3.4", "an attachment exceeds the custody file limit", "attachment_too_big")
	default:
		return refuse(451, "4.3.0", "durable acceptance unavailable, try again later", "acceptance_unavailable")
	}
}
