package pesit

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"time"
)

// The server side of a PeSIT connection, write transfers only: a partner
// connects, announces files and sends them; freightctl keeps them. Each
// promise freightctl makes is only made once it is true:
//
//   - ACK(SYN) n: everything up to synchronisation point n is on disk, so
//     a restarted transfer may resume there;
//   - ACK(TRANS.END) with diagnostic 0: the file is accepted durably (in
//     custody and in PostgreSQL), with the byte and article counts the
//     partner announced checked against what arrived.
//
// Anything else the partner asks for that this server does not do (read
// transfers, messages, compression, resynchronisation) is refused with a
// diagnostic before any data moves.

// Announcement is what a CREATE says about the file to come.
type Announcement struct {
	Requester, Server string
	FileName          string
	FileType          uint16
	// TransferID is the requester's id for this transfer (PI 13); a
	// restarted transfer keeps it.
	TransferID uint32
	Restarted  bool
	// DataCode: 0 ASCII, 1 EBCDIC, 2 binary (PI 16).
	DataCode byte
	Priority byte
	// ArticleFormat 0x00 fixed or 0x80 variable (PI 31); ArticleLength is
	// the (maximum) record length (PI 32).
	ArticleFormat byte
	ArticleLength int
	Organisation  byte
	// Reservation is the space the requester announced (PI 42), in
	// kilobytes (ReservationUnit 0) or articles (1).
	Reservation     uint64
	ReservationUnit byte
	// Created is PI 51 as sent (AAMMJJhhmmss), empty when absent.
	Created         string
	Customer, Bank  string
	FreeText        string
	ConnectFreeText string
	MaxEntity       int
	SyncIntervalKB  int
	SyncWindow      int
}

// Transfer receives one file's articles.
type Transfer interface {
	// Write takes one complete article.
	Write(article []byte) error
	// Sync makes everything written so far (articles records in all)
	// durable before ACK(SYN).
	Sync(point uint32, articles uint64) error
	// End accepts the file durably; bytes and articles are what arrived
	// (already checked against the partner's counts).
	End(ctx context.Context, bytes, articles uint64) error
	// Abort discards an unfinished transfer.
	Abort()
}

// Resumer is a Transfer that can continue a restarted transfer: Resume
// names the last checkpoint it holds durably (0: none) and the bytes and
// records up to it. The responder answers ACK(WRITE) with that restart
// point and counts on from there. Rewind discards what arrived after that
// checkpoint (resynchronisation, RESYN).
type Resumer interface {
	Resume() (point uint32, bytes, articles uint64)
	Rewind() error
}

// Refusal is a diagnostic answer to a CREATE.
type Refusal struct{ Diagnostic Diagnostic }

func (r *Refusal) Error() string { return "PeSIT transfer refused: " + r.Diagnostic.String() }

// Receiver decides on announced files.
type Receiver interface {
	// Create is asked before any data: a *Refusal refuses the file with
	// its diagnostic; another error refuses it as a system error.
	Create(ctx context.Context, a Announcement) (Transfer, error)
}

// ResponderPartner is one requester this server knows.
type ResponderPartner struct {
	// Password checks PI 5's first 8 bytes (trailing spaces removed).
	Password func(offered []byte) bool
	Receiver Receiver
	// Sender serves the partner's reads (SELECT/READ); nil refuses them.
	Sender Sender
	// Messages takes the partner's messages (MSG, or MSGDM/MSGMM/MSGFM
	// segments), such as end-to-end acknowledgements; nil refuses them.
	Messages MessageSink
}

// InboundMessage is one message a partner sent (PeSIT E 4.4.31): the file
// it is about (PGI 9), the transfer number (PI 13), the stamp (PI 51) and
// the text (PI 91, segments joined).
type InboundMessage struct {
	Requester, Server string
	FileName          string
	// FileType is PI 11: FFFF a message, FFFE a reply, any other value an
	// acknowledgement of a file's reception.
	FileType   uint16
	TransferID uint32
	Created    string
	Text       []byte
	// WantsReply is PI 14 = 1: the sender expects a message in ACK(MSG).
	WantsReply bool
}

// MaxMessage bounds a message's text, segments joined.
const MaxMessage = 64 << 10

// MessageSink records a message durably before ACK(MSG) 0; a *Refusal
// answers with its diagnostic.
type MessageSink interface {
	Message(ctx context.Context, m InboundMessage) error
}

// Outgoing is a file this server lets a partner read.
type Outgoing struct {
	// TransferID is this server's number for the read (PI 13, nonzero).
	TransferID uint32
	Size       int64
	// Created is PI 51 (AAMMJJhhmmss).
	Created       string
	ArticleLength int
	// Open returns the file's bytes from the beginning.
	Open func(offset int64) io.Reader
	// Collected records, durably, that the partner received exactly bytes
	// in articles records (its TRANS.END counts matched); only then is it
	// told the read is complete.
	Collected func(ctx context.Context, bytes, articles uint64) error
	Close     func()
}

// Sender decides on a partner's read before any data: a *Refusal refuses
// it with its diagnostic (for example 2 205, no such file).
type Sender interface {
	Select(ctx context.Context, a Announcement) (*Outgoing, error)
}

// ResponderConfig configures one connection.
type ResponderConfig struct {
	// ServerID is the identity requesters must call (PI 4).
	ServerID string
	// Partners finds a requester by its identity (PI 3).
	Partners func(requester string) (*ResponderPartner, bool)
	// MaxEntity is the largest element accepted (PI 25), 512..65535.
	MaxEntity int
	// SyncIntervalKB and SyncWindow are the largest synchronisation
	// interval (kilobytes, 4..65534) and window (1..16) accepted; the
	// requester's smaller values win.
	SyncIntervalKB, SyncWindow int
	// Timeout bounds each wait for the requester inside a transfer (Tp);
	// Idle bounds the wait between transfers (Td).
	Timeout, Idle time.Duration
	// MaxArticles bounds the articles of one transfer.
	MaxArticles uint64
	// Restart offers restarting (PI 23 = 1, when the requester asks): a
	// restarted transfer resumes after the receiver's last durable
	// checkpoint, and RESYN rewinds to it. Its transfers must be Resumers.
	Restart bool
}

// ErrAborted reports a connection the partner or this server aborted.
var ErrAborted = errors.New("PeSIT connection aborted")

type session struct {
	cfg     ResponderConfig
	conn    net.Conn
	pending []*FPDU
	mine    byte // Y: this server's connection id
	theirs  byte // X: the requester's
	// reading: this side is the requester of a read transfer, receiving the
	// server's records; the data phase ends at DTF.END with what arrived,
	// and TRANS.END is this side's to send.
	reading               bool
	endBytes, endArticles uint64
}

func (s *session) read(limit time.Duration) (*FPDU, error) {
	if len(s.pending) == 0 {
		if err := s.conn.SetReadDeadline(time.Now().Add(limit)); err != nil {
			return nil, err
		}
		unit, err := ReadNSDU(s.conn)
		if err != nil {
			return nil, err
		}
		if s.pending, err = SplitNSDU(unit); err != nil {
			return nil, err
		}
	}
	f := s.pending[0]
	s.pending = s.pending[1:]
	if f.Type == ABORT {
		d, _ := DiagnosticOf(f)
		return nil, fmt.Errorf("%w by the partner (%s)", ErrAborted, d)
	}
	return f, nil
}

func (s *session) send(t byte, params ...Param) error {
	if err := s.conn.SetWriteDeadline(time.Now().Add(s.cfg.Timeout)); err != nil {
		return err
	}
	src := byte(0)
	if phaseOf(t) == PhaseConnection {
		src = s.mine
	}
	return WriteNSDU(s.conn, New(t, s.theirs, src, params...))
}

// abort sends ABORT with a diagnostic and ends the connection.
func (s *session) abort(d Diagnostic, cause error) error {
	_ = s.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_ = WriteNSDU(s.conn, &FPDU{Phase: PhaseConnection, Type: ABORT, Dst: s.theirs, Src: s.mine, Params: []Param{d.Param()}})
	if cause == nil {
		cause = errors.New("refused")
	}
	return fmt.Errorf("%w (%s): %v", ErrAborted, d, cause)
}

func text(v []byte, max int) (string, bool) {
	s := strings.TrimRight(string(v), " ")
	if len(v) > max {
		return "", false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7E {
			return "", false
		}
	}
	return s, true
}

func (c ResponderConfig) valid() bool {
	return c.ServerID != "" && len(c.ServerID) <= 24 && c.Partners != nil && c.MaxEntity >= 512 && c.MaxEntity <= MaxFPDU &&
		c.SyncIntervalKB >= 4 && c.SyncIntervalKB <= 65534 && c.SyncWindow >= 1 && c.SyncWindow <= 16 &&
		c.Timeout > 0 && c.Idle > 0 && c.MaxArticles > 0
}

// Serve runs one server connection to its end.
func Serve(ctx context.Context, conn net.Conn, cfg ResponderConfig) error {
	if !cfg.valid() {
		return errors.New("invalid PeSIT responder configuration")
	}
	s := &session{cfg: cfg, conn: conn, mine: 1}
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Now()) })
	defer stop()

	// Pre-connection (optional) then CONNECT.
	if err := conn.SetReadDeadline(time.Now().Add(cfg.Timeout)); err != nil {
		return err
	}
	unit, err := ReadNSDU(conn)
	if err != nil {
		return err
	}
	if IsPreconnect(unit) {
		if _, _, ok := ParsePreconnect(unit); !ok {
			return WriteUnit(conn, PreconnectAnswer(false))
		}
		if err = WriteUnit(conn, PreconnectAnswer(true)); err != nil {
			return err
		}
		if unit, err = ReadNSDU(conn); err != nil {
			return err
		}
	}
	elements, err := SplitNSDU(unit)
	if err != nil || len(elements) != 1 || elements[0].Type != CONNECT {
		return s.abort(DiagProtocol, fmt.Errorf("first element is not CONNECT: %v", err))
	}
	partner, sync, free, refusal := s.connect(elements[0])
	if refusal != nil {
		_ = s.send(RCONNECT, refusal.Param())
		return fmt.Errorf("PeSIT connection refused (%s)", refusal)
	}
	accepted := []Param{NumParam(PIVersion, Version2)}
	accepted = append(accepted, Param{Code: PISyncOptions, Value: []byte{byte(sync[0] >> 8), byte(sync[0]), byte(sync[1])}})
	resync := uint64(0)
	if v, ok := elements[0].Get(PIResync); ok && cfg.Restart && len(v) == 1 && v[0] == 1 {
		resync = 1
	}
	accepted = append(accepted, NumParam(PIResync, resync))
	if err = s.send(ACONNECT, accepted...); err != nil {
		return err
	}
	requester, _ := text(must(elements[0].Get(PIRequester)), 24)
	for {
		f, err := s.read(cfg.Idle)
		if err != nil {
			return err
		}
		switch f.Type {
		case RELEASE:
			return s.send(RELCONF)
		case CREATE:
			if err = s.create(ctx, f, partner, requester, sync, free); err != nil {
				return err
			}
		case SELECT:
			if partner.Sender == nil {
				// Reads are not served to this partner: refuse the file, keep
				// the connection.
				if err = s.send(AckSelect, DiagRefused.Param()); err != nil {
					return err
				}
				continue
			}
			if err = s.serveRead(ctx, f, partner, requester, sync); err != nil {
				return err
			}
		case MSG, MSGDM:
			if err = s.message(ctx, f, partner, requester); err != nil {
				return err
			}
		default:
			return s.abort(DiagProtocol, fmt.Errorf("unexpected element %02X between transfers", f.Type))
		}
	}
}

func must(v []byte, _ bool) []byte { return v }

// connect checks CONNECT and returns the partner, the negotiated
// synchronisation interval (KB) and window, and the free text (PI 99).
func (s *session) connect(f *FPDU) (*ResponderPartner, [2]int, string, *Diagnostic) {
	refuse := func(d Diagnostic) (*ResponderPartner, [2]int, string, *Diagnostic) { return nil, [2]int{}, "", &d }
	if f.Dst != 0 || f.Src == 0 {
		return refuse(DiagProtocol)
	}
	s.theirs = f.Src
	if v, ok := f.Get(PIVersion); !ok || len(v) != 1 || v[0] != Version2 {
		return refuse(DiagVersion)
	}
	if v, ok := f.Get(PICRC); ok && (len(v) != 1 || v[0] != 0) {
		return refuse(DiagNegotiation)
	}
	requester, ok1 := text(must(f.Get(PIRequester)), 24)
	server, ok2 := text(must(f.Get(PIServer)), 24)
	if !ok1 || !ok2 || requester == "" {
		return refuse(DiagBadParameter)
	}
	if server != s.cfg.ServerID {
		return refuse(DiagUnknownServer)
	}
	partner, known := s.cfg.Partners(requester)
	access, hasAccess := f.Get(PIAccessControl)
	// Bytes 9-16 would change the password: not accepted.
	if !known || !hasAccess || len(access) > 8 || partner.Password == nil ||
		!partner.Password([]byte(strings.TrimRight(string(access), " "))) {
		return refuse(DiagUnauthorized)
	}
	if v, ok := f.Get(PIAccessType); ok && (len(v) != 1 || v[0] > 2 || v[0] == 1 && partner.Sender == nil) {
		// Read-only access only for a partner this server serves reads to.
		return refuse(DiagNegotiation)
	}
	interval, window := s.cfg.SyncIntervalKB, s.cfg.SyncWindow
	if v, ok := f.Get(PISyncOptions); ok {
		if len(v) != 3 {
			return refuse(DiagBadParameter)
		}
		asked := int(v[0])<<8 | int(v[1])
		switch {
		case asked == 0:
			interval, window = 0, 0
		case asked == 0xFFFF:
		case asked < interval:
			interval = asked
		}
		if interval > 0 {
			if int(v[2]) < window {
				window = int(v[2])
			}
			if window == 0 {
				// No acknowledgements at all would let restart points go
				// unconfirmed: require at least a window of 1.
				window = 1
			}
		}
	}
	free, _ := text(must(f.Get(PIFreeText)), 254)
	return partner, [2]int{interval, window}, free, nil
}

func (s *session) create(ctx context.Context, f *FPDU, partner *ResponderPartner, requester string, sync [2]int, connectText string) error {
	if f.Dst != s.mine {
		return s.abort(DiagProtocol, errors.New("CREATE for another connection"))
	}
	a, d := s.announcement(f, requester)
	if d != nil {
		return s.send(AckCreate, d.Param())
	}
	a.ConnectFreeText, a.SyncIntervalKB, a.SyncWindow = connectText, sync[0], sync[1]
	if a.MaxEntity > s.cfg.MaxEntity {
		a.MaxEntity = s.cfg.MaxEntity
	}
	transfer, err := partner.Receiver.Create(ctx, a)
	if err != nil {
		var r *Refusal
		if !errors.As(err, &r) {
			r = &Refusal{Diagnostic: DiagSystem}
		}
		return s.send(AckCreate, r.Diagnostic.Param())
	}
	done := false
	defer func() {
		if !done {
			transfer.Abort()
		}
	}()
	if err = s.send(AckCreate, Success.Param(), NumParam(PITransferID, uint64(a.TransferID)), FixedParam(PIMaxEntity, uint64(a.MaxEntity), 2)); err != nil {
		return err
	}
	// ORF: open the file. Compression is not offered.
	g, err := s.read(s.cfg.Timeout)
	if err != nil {
		return err
	}
	switch g.Type {
	case ORF:
		if v, ok := g.Get(PICompression); ok && (len(v) < 1 || v[0] != 0) {
			if err = s.send(AckORF, Diagnostic{2, 210}.Param()); err != nil {
				return err
			}
			return s.closeOut(nil)
		}
		if err = s.send(AckORF, Success.Param()); err != nil {
			return err
		}
	case DESELECT:
		return s.send(AckDeselct, Success.Param())
	default:
		return s.abort(DiagProtocol, fmt.Errorf("expected ORF, got %02X", g.Type))
	}
	if g, err = s.read(s.cfg.Timeout); err != nil {
		return err
	}
	switch g.Type {
	case WRITE:
	case CRF:
		if err = s.send(AckCRF, Success.Param()); err != nil {
			return err
		}
		return s.closeOut(nil)
	default:
		return s.abort(DiagProtocol, fmt.Errorf("expected WRITE, got %02X", g.Type))
	}
	// A new transfer starts at the beginning; a restarted one after the
	// last checkpoint the transfer holds durably.
	var resume [3]uint64
	if r, ok := transfer.(Resumer); ok && a.Restarted {
		point, bytes, articles := r.Resume()
		resume = [3]uint64{uint64(point), bytes, articles}
	}
	if err = s.send(AckWrite, Success.Param(), NumParam(PIRestartPoint, resume[0])); err != nil {
		return err
	}
	ended, err := s.receive(ctx, a, transfer, resume)
	if err != nil {
		return err
	}
	done = ended
	return s.closeOut(nil)
}

// closeOut finishes a file: CRF then DESELECT, each acknowledged.
func (s *session) closeOut(_ error) error {
	for _, want := range []byte{CRF, DESELECT} {
		g, err := s.read(s.cfg.Timeout)
		if err != nil {
			return err
		}
		if want == CRF && g.Type == DESELECT {
			return s.send(AckDeselct, Success.Param())
		}
		if g.Type != want {
			return s.abort(DiagProtocol, fmt.Errorf("expected %02X, got %02X", want, g.Type))
		}
		ack := byte(AckCRF)
		if want == DESELECT {
			ack = AckDeselct
		}
		if err = s.send(ack, Success.Param()); err != nil {
			return err
		}
	}
	return nil
}

// receive takes the data phase: articles and synchronisation points until
// DTF.END, then TRANS.END. It reports whether the file was accepted.
func (s *session) receive(ctx context.Context, a Announcement, t Transfer, resume [3]uint64) (bool, error) {
	var sinceSync uint64
	point, bytes, articles := uint32(resume[0]), resume[1], resume[2]
	var segment []byte
	segmenting := false
	limit := uint64(a.SyncIntervalKB)*1024 + uint64(a.ArticleLength)
	article := func(b []byte) error {
		if len(b) > a.ArticleLength {
			return &Refusal{Diagnostic: DiagArticleTooLong}
		}
		articles++
		bytes += uint64(len(b))
		sinceSync += uint64(len(b))
		if articles > s.cfg.MaxArticles {
			return &Refusal{Diagnostic: DiagSystem}
		}
		if a.SyncIntervalKB > 0 && sinceSync > limit {
			return &Refusal{Diagnostic: DiagTooMuchData}
		}
		return t.Write(b)
	}
	fail := func(err error) (bool, error) {
		var r *Refusal
		if errors.As(err, &r) {
			return false, s.abort(r.Diagnostic, err)
		}
		return false, s.abort(DiagSystem, err)
	}
	for {
		f, err := s.read(s.cfg.Timeout)
		if err != nil {
			return false, err
		}
		if f.Dst != s.mine {
			return fail(&Refusal{Diagnostic: DiagProtocol})
		}
		switch f.Type {
		case DTF:
			if segmenting {
				return fail(&Refusal{Diagnostic: DiagProtocol})
			}
			if f.Src <= 1 {
				if err = article(f.Data); err != nil {
					return fail(err)
				}
				continue
			}
			rest := f.Data
			for i := 0; i < int(f.Src); i++ {
				if len(rest) < 2 {
					return fail(&Refusal{Diagnostic: DiagProtocol})
				}
				n := int(rest[0])<<8 | int(rest[1])
				if n > len(rest)-2 {
					return fail(&Refusal{Diagnostic: DiagProtocol})
				}
				if err = article(rest[2 : 2+n]); err != nil {
					return fail(err)
				}
				rest = rest[2+n:]
			}
			if len(rest) != 0 {
				return fail(&Refusal{Diagnostic: DiagProtocol})
			}
		case DTFDA, DTFMA, DTFFA:
			if (f.Type == DTFDA) == segmenting {
				return fail(&Refusal{Diagnostic: DiagProtocol})
			}
			if len(segment)+len(f.Data) > a.ArticleLength {
				return fail(&Refusal{Diagnostic: DiagArticleTooLong})
			}
			segment, segmenting = append(segment, f.Data...), true
			if f.Type == DTFFA {
				if err = article(segment); err != nil {
					return fail(err)
				}
				segment, segmenting = segment[:0], false
			}
		case SYN:
			v, ok := f.Get(PISyncNumber)
			n, ok2 := Num(v)
			if !ok || !ok2 || a.SyncIntervalKB == 0 || segmenting || n != uint64(point)+1 {
				return fail(&Refusal{Diagnostic: DiagProtocol})
			}
			if err = t.Sync(uint32(n), articles); err != nil {
				return fail(err)
			}
			point, sinceSync = uint32(n), 0
			if err = s.send(AckSyn, NumParam(PISyncNumber, n)); err != nil {
				return false, err
			}
		case DTFEnd:
			if segmenting {
				return fail(&Refusal{Diagnostic: DiagProtocol})
			}
			if d, ok := DiagnosticOf(f); !ok || d != Success {
				// The sender gave up: nothing is kept.
				t.Abort()
				if s.reading {
					return false, fmt.Errorf("%w: the server ended the data with %s", ErrRefused, d)
				}
				return false, s.finishFailed()
			}
			if s.reading {
				s.endBytes, s.endArticles = bytes, articles
				return true, nil
			}
			return s.transEnd(ctx, t, bytes, articles, [2]uint64{resume[1], resume[2]})
		case RESYN:
			// The sender asks to resume from checkpoint p. This receiver keeps
			// only its last durable checkpoint: it goes back to it when p is
			// at or after it, and refuses (2 218) a point before it.
			v, _ := f.Get(PIRestartPoint)
			p, ok := Num(v)
			r, resumable := t.(Resumer)
			if !ok || !resumable || !s.cfg.Restart || segmenting || p < uint64(point) {
				return fail(&Refusal{Diagnostic: Diagnostic{2, 218}})
			}
			if err = r.Rewind(); err != nil {
				return fail(err)
			}
			kept, b, n := r.Resume()
			point, bytes, articles, sinceSync = kept, b, n, 0
			if err = s.send(AckResyn, NumParam(PIRestartPoint, uint64(point))); err != nil {
				return false, err
			}
		case IDT:
			t.Abort()
			if err = s.send(AckIDT); err != nil {
				return false, err
			}
			return false, nil
		default:
			return fail(&Refusal{Diagnostic: DiagProtocol})
		}
	}
}

// finishFailed answers TRANS.END after a sender-side failure.
func (s *session) finishFailed() error {
	f, err := s.read(s.cfg.Timeout)
	if err != nil {
		return err
	}
	if f.Type != TransEnd {
		return s.abort(DiagProtocol, fmt.Errorf("expected TRANS.END, got %02X", f.Type))
	}
	return s.send(AckTransEn, DiagAbnormalEnd.Param())
}

// transEnd checks the requester's counts. After a restart (base: the
// bytes and records held before it) a requester may count the whole file
// or only what it sent since the restart, and implementations differ even
// between the two counts (stock Waarp Gateway counts all bytes but only the
// records since the restart): PeSIT E does not say. Each count is accepted
// when it is exactly one of the two, and the acknowledgement echoes it.
func (s *session) transEnd(ctx context.Context, t Transfer, bytes, articles uint64, base [2]uint64) (bool, error) {
	f, err := s.read(s.cfg.Timeout)
	if err != nil {
		return false, err
	}
	if f.Type != TransEnd {
		return false, s.abort(DiagProtocol, fmt.Errorf("expected TRANS.END, got %02X", f.Type))
	}
	total := [2]uint64{bytes, articles}
	echo := total
	for i, code := range []byte{PIByteCount, PIArticleCount} {
		v, ok := f.Get(code)
		if !ok {
			continue
		}
		n, ok := Num(v)
		if ok && (n == total[i] || base[i] > 0 && n == total[i]-base[i]) {
			echo[i] = n
			continue
		}
		announced := [2]string{"-", "-"}
		for k, c := range []byte{PIByteCount, PIArticleCount} {
			if v, ok := f.Get(c); ok {
				if m, ok := Num(v); ok {
					announced[k] = fmt.Sprint(m)
				}
			}
		}
		log.Printf("PeSIT end of transfer refused: the requester counted %s bytes and %s records, %d bytes and %d records arrived (%d and %d held before a restart)",
			announced[0], announced[1], bytes, articles, base[0], base[1])
		t.Abort()
		return false, s.send(AckTransEn, DiagCounts.Param(), NumParam(PIByteCount, total[0]), NumParam(PIArticleCount, total[1]))
	}
	counts := []Param{NumParam(PIByteCount, echo[0]), NumParam(PIArticleCount, echo[1])}
	if bytes == 0 {
		t.Abort()
		return false, s.send(AckTransEn, append([]Param{DiagFileCharacteristics.Param()}, counts...)...)
	}
	if err = t.End(ctx, bytes, articles); err != nil {
		var r *Refusal
		d := DiagSystem
		if errors.As(err, &r) {
			d = r.Diagnostic
		}
		return false, s.send(AckTransEn, append([]Param{d.Param()}, counts...)...)
	}
	return true, s.send(AckTransEn, append([]Param{Success.Param()}, counts...)...)
}

// announcement reads a CREATE; a diagnostic refuses the file.
func (s *session) announcement(f *FPDU, requester string) (Announcement, *Diagnostic) {
	bad := func(d Diagnostic) (Announcement, *Diagnostic) { return Announcement{}, &d }
	a := Announcement{Requester: requester, Server: s.cfg.ServerID, DataCode: 0, Priority: 0, ArticleFormat: 0}
	id, err := f.Group(PGIFileID)
	if err != nil || id == nil {
		return bad(DiagBadParameter)
	}
	var ok bool
	if v, has := Lookup(id, PIRequester); has {
		if r, ok := text(v, 24); !ok || r != requester {
			return bad(DiagBadParameter)
		}
	}
	if v, has := Lookup(id, PIServer); has {
		if r, ok := text(v, 24); !ok || r != s.cfg.ServerID {
			return bad(DiagBadParameter)
		}
	}
	if v, has := Lookup(id, PIFileType); has {
		n, ok := Num(v)
		if !ok || len(v) > 2 {
			return bad(DiagBadParameter)
		}
		a.FileType = uint16(n)
	}
	if a.FileName, ok = text(must(Lookup(id, PIFileName)), 76); !ok || a.FileName == "" {
		return bad(DiagBadParameter)
	}
	v, has := f.Get(PITransferID)
	n, ok := Num(v)
	if !has || !ok || len(v) > 3 || n == 0 {
		return bad(DiagBadParameter)
	}
	a.TransferID = uint32(n)
	if v, has := f.Get(PIRestarted); has {
		if len(v) != 1 || v[0] > 1 {
			return bad(DiagBadParameter)
		}
		a.Restarted = v[0] == 1
	}
	if v, has := f.Get(PIDataCode); has {
		if len(v) != 1 || v[0] > 2 {
			return bad(DiagBadParameter)
		}
		a.DataCode = v[0]
	}
	if v, has := f.Get(PIPriority); has {
		if len(v) != 1 || v[0] > 2 {
			return bad(DiagBadParameter)
		}
		a.Priority = v[0]
	}
	v, has = f.Get(PIMaxEntity)
	if n, ok = Num(v); !has || !ok || len(v) > 2 || n < 64 {
		return bad(DiagBadParameter)
	}
	a.MaxEntity = int(n)
	logical, err := f.Group(PGILogical)
	if err != nil {
		return bad(DiagBadParameter)
	}
	if v, has := Lookup(logical, PIArticleFormat); has {
		if len(v) != 1 || v[0] != 0 && v[0] != 0x80 {
			return bad(DiagBadParameter)
		}
		a.ArticleFormat = v[0]
	}
	v, has = Lookup(logical, PIArticleLength)
	if n, ok = Num(v); !has || !ok || len(v) > 2 || n == 0 && !s.reading {
		return bad(DiagBadParameter)
	}
	a.ArticleLength = int(n)
	if n == 0 {
		// A server describing a file it reads from disk may state no record
		// length (stock Waarp Gateway says 0): records are then bounded by
		// the element size.
		a.ArticleLength = MaxFPDU - 8
	}
	if v, has := Lookup(logical, PIOrganisation); has {
		if len(v) != 1 || v[0] != 0 {
			// Only sequential files.
			return bad(DiagFileCharacteristics)
		}
	}
	for _, p := range logical {
		switch p.Code {
		case PIArticleFormat, PIArticleLength, PIOrganisation, PILabel:
		default:
			return bad(DiagFileCharacteristics)
		}
	}
	physical, err := f.Group(PGIPhysical)
	if err != nil {
		return bad(DiagBadParameter)
	}
	if v, has := Lookup(physical, PIReservationUnit); has {
		if len(v) != 1 || v[0] > 1 {
			return bad(DiagBadParameter)
		}
		a.ReservationUnit = v[0]
	}
	if v, has := Lookup(physical, PIReservationMax); has {
		if a.Reservation, ok = Num(v); !ok || len(v) > 4 {
			return bad(DiagBadParameter)
		}
	}
	history, err := f.Group(PGIHistory)
	if err != nil {
		return bad(DiagBadParameter)
	}
	if v, has := Lookup(history, PICreated); has {
		if len(v) != 12 || strings.Trim(string(v), "0123456789") != "" {
			return bad(DiagBadParameter)
		}
		a.Created = string(v)
	}
	if a.Customer, ok = text(must(f.Get(PICustomer)), 24); !ok {
		return bad(DiagBadParameter)
	}
	if a.Bank, ok = text(must(f.Get(PIBank)), 24); !ok {
		return bad(DiagBadParameter)
	}
	if a.FreeText, ok = text(must(f.Get(PIFreeText)), 254); !ok {
		return bad(DiagBadParameter)
	}
	return a, nil
}

// serveRead serves one read: SELECT, ORF, READ from the beginning, the
// file's records with checkpoints, DTF.END, then the requester's
// TRANS.END. Its counts must equal what was sent exactly; the collection
// is recorded durably before ACK(TRANS.END) 0.
func (s *session) serveRead(ctx context.Context, f *FPDU, partner *ResponderPartner, caller string, sync [2]int) error {
	if f.Dst != s.mine {
		return s.abort(DiagProtocol, errors.New("SELECT for another connection"))
	}
	a := Announcement{Requester: caller, Server: s.cfg.ServerID, SyncIntervalKB: sync[0], SyncWindow: sync[1], MaxEntity: s.cfg.MaxEntity}
	id, err := f.Group(PGIFileID)
	if err != nil || id == nil {
		return s.send(AckSelect, DiagBadParameter.Param())
	}
	if v, has := Lookup(id, PIRequester); has {
		if r, ok := text(v, 24); !ok || r != caller {
			return s.send(AckSelect, DiagBadParameter.Param())
		}
	}
	if v, has := Lookup(id, PIServer); has {
		if r, ok := text(v, 24); !ok || r != s.cfg.ServerID {
			return s.send(AckSelect, DiagBadParameter.Param())
		}
	}
	if v, has := Lookup(id, PIFileType); has {
		n, ok := Num(v)
		if !ok || len(v) > 2 {
			return s.send(AckSelect, DiagBadParameter.Param())
		}
		a.FileType = uint16(n)
	}
	var ok bool
	if a.FileName, ok = text(must(Lookup(id, PIFileName)), 76); !ok || a.FileName == "" {
		return s.send(AckSelect, DiagBadParameter.Param())
	}
	if v, has := f.Get(PIRestarted); has && (len(v) != 1 || v[0] != 0) {
		// Reads start from the beginning.
		return s.send(AckSelect, Diagnostic{2, 214}.Param())
	}
	if v, has := f.Get(PIMaxEntity); has {
		n, ok := Num(v)
		if !ok || len(v) > 2 || n < 64 {
			return s.send(AckSelect, DiagBadParameter.Param())
		}
		if int(n) < a.MaxEntity {
			a.MaxEntity = int(n)
		}
	}
	out, err := partner.Sender.Select(ctx, a)
	if err != nil {
		var r *Refusal
		if !errors.As(err, &r) {
			r = &Refusal{Diagnostic: DiagSystem}
		}
		return s.send(AckSelect, r.Diagnostic.Param())
	}
	defer out.Close()
	if out.TransferID == 0 || out.TransferID > 1<<24-1 || out.Size < 1 || len(out.Created) != 12 || out.ArticleLength < 1 || out.ArticleLength > a.MaxEntity-8 {
		return s.send(AckSelect, DiagSystem.Param())
	}
	ident, _ := EncodeParams([]Param{
		{Code: PIRequester, Value: []byte(caller)}, {Code: PIServer, Value: []byte(s.cfg.ServerID)},
		NumParam(PIFileType, uint64(a.FileType)), {Code: PIFileName, Value: []byte(a.FileName)},
	})
	logical, _ := EncodeParams([]Param{{Code: PIArticleFormat, Value: []byte{0x80}}, NumParam(PIArticleLength, uint64(out.ArticleLength))})
	physical, _ := EncodeParams([]Param{NumParam(PIReservationUnit, 0), NumParam(PIReservationMax, uint64((out.Size+1023)/1024))})
	history, _ := EncodeParams([]Param{{Code: PICreated, Value: []byte(out.Created)}})
	if err = s.send(AckSelect, Success.Param(), Param{Code: PGIFileID, Value: ident}, NumParam(PITransferID, uint64(out.TransferID)),
		NumParam(PIDataCode, 2), FixedParam(PIMaxEntity, uint64(a.MaxEntity), 2),
		Param{Code: PGILogical, Value: logical}, Param{Code: PGIPhysical, Value: physical}, Param{Code: PGIHistory, Value: history}); err != nil {
		return err
	}
	g, err := s.read(s.cfg.Timeout)
	if err != nil {
		return err
	}
	switch g.Type {
	case ORF:
		if v, ok := g.Get(PICompression); ok && (len(v) < 1 || v[0] != 0) {
			if err = s.send(AckORF, Diagnostic{2, 210}.Param()); err != nil {
				return err
			}
			return s.closeOut(nil)
		}
		if err = s.send(AckORF, Success.Param()); err != nil {
			return err
		}
	case DESELECT:
		return s.send(AckDeselct, Success.Param())
	default:
		return s.abort(DiagProtocol, fmt.Errorf("expected ORF, got %02X", g.Type))
	}
	if g, err = s.read(s.cfg.Timeout); err != nil {
		return err
	}
	switch g.Type {
	case READ:
	case CRF:
		if err = s.send(AckCRF, Success.Param()); err != nil {
			return err
		}
		return s.closeOut(nil)
	default:
		return s.abort(DiagProtocol, fmt.Errorf("expected READ, got %02X", g.Type))
	}
	if v, ok := g.Get(PIRestartPoint); ok {
		if n, ok := Num(v); !ok || n != 0 {
			if err = s.send(AckRead, Diagnostic{2, 214}.Param()); err != nil {
				return err
			}
			return s.closeOut(nil)
		}
	}
	if err = s.send(AckRead, Success.Param()); err != nil {
		return err
	}
	// The data phase is the requester's sending loop with the roles of the
	// connection ids as they are here.
	q := &requester{cfg: InitiatorConfig{Timeout: s.cfg.Timeout}, conn: s.conn, pending: s.pending, mine: s.mine, theirs: s.theirs}
	sent := &SendResult{}
	err = q.data(OutboundFile{ArticleLength: out.ArticleLength, Size: out.Size, Open: out.Open}, a.MaxEntity, sync[0], max(sync[1], 1), sent, 0)
	s.pending = q.pending
	if err != nil {
		return s.abort(DiagSystem, err)
	}
	if err = s.send(DTFEnd, Success.Param()); err != nil {
		return err
	}
	e, err := s.read(s.cfg.Timeout)
	if err != nil {
		return err
	}
	if e.Type != TransEnd {
		return s.abort(DiagProtocol, fmt.Errorf("expected TRANS.END, got %02X", e.Type))
	}
	counts := []Param{NumParam(PIByteCount, sent.Bytes), NumParam(PIArticleCount, sent.Articles)}
	for _, c := range []struct {
		code byte
		n    uint64
	}{{PIByteCount, sent.Bytes}, {PIArticleCount, sent.Articles}} {
		v, ok := e.Get(c.code)
		n, ok2 := Num(v)
		if !ok || !ok2 || n != c.n {
			// Without matching counts the read is not recorded as collected.
			if err = s.send(AckTransEn, append([]Param{DiagCounts.Param()}, counts...)...); err != nil {
				return err
			}
			return s.closeOut(nil)
		}
	}
	if err = out.Collected(ctx, sent.Bytes, sent.Articles); err != nil {
		if err = s.send(AckTransEn, append([]Param{DiagSystem.Param()}, counts...)...); err != nil {
			return err
		}
		return s.closeOut(nil)
	}
	if err = s.send(AckTransEn, append([]Param{Success.Param()}, counts...)...); err != nil {
		return err
	}
	return s.closeOut(nil)
}

// message takes one message: a single MSG, or MSGDM, MSGMM... and MSGFM
// whose PI 91 segments are joined (at most MaxMessage bytes in all). It is
// recorded by the partner's sink before ACK(MSG) 0.
func (s *session) message(ctx context.Context, f *FPDU, partner *ResponderPartner, caller string) error {
	if f.Dst != s.mine {
		return s.abort(DiagProtocol, errors.New("MSG for another connection"))
	}
	m := InboundMessage{Requester: caller, Server: s.cfg.ServerID}
	bad := func() error { return s.send(AckMsg, DiagBadParameter.Param()) }
	id, err := f.Group(PGIFileID)
	if err != nil {
		return bad()
	}
	if v, has := Lookup(id, PIRequester); has {
		if r, ok := text(v, 24); !ok || r != caller {
			return bad()
		}
	}
	if v, has := Lookup(id, PIServer); has {
		if r, ok := text(v, 24); !ok || r != s.cfg.ServerID {
			return bad()
		}
	}
	if v, has := Lookup(id, PIFileType); has {
		n, ok := Num(v)
		if !ok || len(v) > 2 {
			return bad()
		}
		m.FileType = uint16(n)
	}
	var ok bool
	if m.FileName, ok = text(must(Lookup(id, PIFileName)), 76); !ok {
		return bad()
	}
	if v, has := f.Get(PITransferID); has {
		n, ok := Num(v)
		if !ok || len(v) > 3 {
			return bad()
		}
		m.TransferID = uint32(n)
	}
	if v, has := f.Get(PIRequestedAttrs); has {
		if len(v) != 1 || v[0] > 1 {
			return bad()
		}
		m.WantsReply = v[0] == 1
	}
	history, err := f.Group(PGIHistory)
	if err != nil {
		return bad()
	}
	if v, has := Lookup(history, PICreated); has {
		if len(v) != 12 || strings.Trim(string(v), "0123456789") != "" {
			return bad()
		}
		m.Created = string(v)
	}
	part, _ := f.Get(PIMessage)
	m.Text = append(m.Text, part...)
	// Segments: MSGMM ... MSGFM carry only PI 91.
	for f.Type == MSGDM || f.Type == MSGMM {
		if f, err = s.read(s.cfg.Timeout); err != nil {
			return err
		}
		if f.Type != MSGMM && f.Type != MSGFM || f.Dst != s.mine {
			return s.abort(DiagProtocol, fmt.Errorf("expected a message segment, got %02X", f.Type))
		}
		part, _ = f.Get(PIMessage)
		if len(m.Text)+len(part) > MaxMessage {
			return s.abort(DiagBadParameter, errors.New("message too long"))
		}
		m.Text = append(m.Text, part...)
	}
	if partner.Messages == nil {
		return s.send(AckMsg, DiagRefused.Param())
	}
	if err = partner.Messages.Message(ctx, m); err != nil {
		var r *Refusal
		if !errors.As(err, &r) {
			r = &Refusal{Diagnostic: DiagSystem}
		}
		return s.send(AckMsg, r.Diagnostic.Param())
	}
	return s.send(AckMsg, Success.Param())
}
