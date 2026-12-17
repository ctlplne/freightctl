package oftp

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

// ESID reason codes used by the responder.
const (
	ReasonNormal           = 0
	ReasonUnknownCommand   = 1
	ReasonProtocol         = 2
	ReasonUnknownUser      = 3
	ReasonPassword         = 4
	ReasonInvalidData      = 6
	ReasonBufferSize       = 7
	ReasonResources        = 8
	ReasonTimeout          = 9
	ReasonModeIncompatible = 10
	ReasonAuthIncompatible = 12
	ReasonUnspecified      = 99
)

// SFNA/EFNA reason codes used by the responder.
const (
	FileInvalidName        = 1
	FileInvalidDestination = 2
	FileInvalidOrigin      = 3
	FileFormat             = 4
	FileTooBig             = 6
	FileRecordLength       = 5
	FileInvalidRecordCount = 10
	FileInvalidByteCount   = 11
	FileAccessFailure      = 12
	FileDuplicate          = 13
	FileCipherSuite        = 15
	FileEncryptedRefused   = 16
	FileCompressionRefused = 18
	FileSignedRefused      = 19
	FileUnspecified        = 99
)

// ResponderConfig is one partner agreement as the responder sees it.
type ResponderConfig struct {
	// OwnCode and OwnPassword are what this side sends in its SSID.
	OwnCode     string
	OwnPassword []byte
	// PartnerCode is the only initiator accepted. PartnerPassword checks
	// the password it offers (in constant time, outside this package).
	PartnerCode     string
	PartnerPassword func(offered []byte) bool
	BufferSize      int
	Credit          int
	// Timeout bounds each wait for the partner's next command.
	Timeout time.Duration
	// Restart offers restarting an interrupted file (SSIDREST Y) when the
	// partner offers it too; transfers that implement Restartable decide
	// where (RFC 5024 §1.5.4, §4.3.3).
	Restart bool
	// Auth, when set, requires secure authentication (SSIDAUTH Y); the
	// partner must require it too.
	Auth Authenticator
	// Partners, when set, serves several partners on one listener: it is
	// asked for the partner whose SSID code arrived, and that partner's
	// password check, authentication and receiver replace PartnerCode,
	// PartnerPassword, Auth and the Serve receiver for the session. An
	// unknown code ends the session (ESID 03) before anything else.
	Partners func(code string) (*ResponderPartner, bool)
}

// ResponderPartner is one partner of a listener that serves several.
type ResponderPartner struct {
	Password func(offered []byte) bool
	Auth     Authenticator
	Receiver Receiver
}

// Restartable is a Transfer that can continue an interrupted virtual
// file. RestartAt is called before SFPA with the partner's SFIDREST (1K
// blocks for U and T files; 0 for a fresh start) and returns the blocks
// it durably holds, never more than asked: the partner resends from there.
type Restartable interface {
	RestartAt(ctx context.Context, requested int64) (int64, error)
}

// Receiver is what the session needs from custody.
type Receiver interface {
	// StartFile decides on an SFID. A nil Answer accepts the file and
	// returns the transfer that will receive its octets.
	StartFile(ctx context.Context, f *SFID) (Transfer, *Answer)
	// Responses returns the end-to-end responses owed to the partner,
	// ready to send, at most limit of them.
	Responses(ctx context.Context, limit int) ([]Response, error)
}

// Transfer receives one file.
type Transfer interface {
	// Receive reads the file's octets until data ends and must call
	// finish after the last octet and before durably accepting it: finish
	// reports whether the partner's end-of-file counts match. A nil error
	// means the file is durably accepted (EFPA); an *Answer is an EFNA;
	// any other error ends the session with "resources not available"
	// and nothing accepted.
	Receive(ctx context.Context, data io.Reader, finish func() error) error
}

// Response is an EERP or NERP owed to the partner. Delivered is called
// after the partner's RTR acknowledged it.
type Response struct {
	Command   []byte
	Delivered func(ctx context.Context) error
}

// ErrSession is a session that ended without a normal release.
var ErrSession = errors.New("OFTP session ended abnormally")

type responder struct {
	conn     net.Conn
	r        *bufio.Reader
	cfg      ResponderConfig
	recv     Receiver
	buffer   int
	credit   int
	compress bool
	restart  bool
}

// Serve runs one responder session on an accepted connection: greet, check
// the partner's identity, then receive files and answer them with the
// responses owed. It returns nil after a normal release.
func Serve(ctx context.Context, conn net.Conn, cfg ResponderConfig, recv Receiver) (err error) {
	s := &responder{conn: conn, r: bufio.NewReaderSize(conn, 64<<10), cfg: cfg, recv: recv}
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Now()) })
	defer stop()
	if err = s.send(SSRM()); err != nil {
		return err
	}
	if err = s.startSession(); err != nil {
		return err
	}
	return s.listen(ctx, false)
}

func (s *responder) send(b []byte) error {
	s.conn.SetWriteDeadline(time.Now().Add(s.cfg.Timeout))
	return WriteBuffer(s.conn, b)
}

func (s *responder) read(limit int) ([]byte, error) {
	s.conn.SetReadDeadline(time.Now().Add(s.cfg.Timeout))
	b, err := ReadBuffer(s.r, limit)
	if err != nil {
		if errors.Is(err, ErrProtocol) {
			return nil, s.abort(ReasonBufferSize, "invalid stream buffer")
		}
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return nil, s.abort(ReasonTimeout, "no command within the timeout")
		}
		return nil, err
	}
	return b, nil
}

// abort sends an ESID with an error reason and ends the session.
func (s *responder) abort(reason int, text string) error {
	_ = s.send(ESID(Answer{Reason: reason, Text: text}))
	return fmt.Errorf("%w: ESID %02d %s", ErrSession, reason, text)
}

func (s *responder) startSession() error {
	b, err := s.read(256)
	if err != nil {
		return err
	}
	if len(b) > 0 && b[0] == CmdESID {
		return fmt.Errorf("%w: partner ended the session before identifying", ErrSession)
	}
	peer, err := ParseSSID(b)
	if err != nil {
		return s.abort(ReasonInvalidData, "invalid SSID")
	}
	defer clear(peer.Password)
	if s.cfg.Partners != nil {
		p, ok := s.cfg.Partners(peer.Code)
		if !ok || p == nil || p.Receiver == nil {
			return s.abort(ReasonUnknownUser, "unknown identification code")
		}
		s.cfg.PartnerCode, s.cfg.PartnerPassword, s.cfg.Auth, s.recv = peer.Code, p.Password, p.Auth, p.Receiver
	}
	if peer.Code != s.cfg.PartnerCode {
		return s.abort(ReasonUnknownUser, "unknown identification code")
	}
	if s.cfg.PartnerPassword == nil || !s.cfg.PartnerPassword(peer.Password) {
		return s.abort(ReasonPassword, "invalid password")
	}
	if peer.Level < 5 {
		return s.abort(ReasonModeIncompatible, "OFTP 2.0 is required")
	}
	if peer.Mode == 'R' {
		return s.abort(ReasonModeIncompatible, "this station only receives files")
	}
	if peer.Auth != (s.cfg.Auth != nil) {
		return s.abort(ReasonAuthIncompatible, "secure authentication requirements differ")
	}
	s.buffer = min(peer.BufferSize, s.cfg.BufferSize)
	s.credit = min(peer.Credit, s.cfg.Credit)
	s.compress = peer.Compression
	s.restart = s.cfg.Restart && peer.Restart
	own, err := (&SSID{Level: 5, Code: s.cfg.OwnCode, Password: s.cfg.OwnPassword, BufferSize: s.buffer, Mode: 'R',
		Compression: s.compress, Restart: s.restart, Credit: s.credit, Auth: s.cfg.Auth != nil}).Marshal()
	if err != nil {
		return err
	}
	err = s.send(own)
	clear(own)
	if err != nil || s.cfg.Auth == nil {
		return err
	}
	return responderAuthenticate(authSide{auth: s.cfg.Auth, send: s.send, read: s.read, abort: s.abort})
}

// listen is the listener role. solicited reports that this side asked
// for the turn in its last EFPA.
func (s *responder) listen(ctx context.Context, solicited bool) error {
	for {
		b, err := s.read(s.buffer)
		if err != nil {
			return err
		}
		switch b[0] {
		case CmdSFID:
			solicited, err = s.file(ctx, b)
			if err != nil {
				return err
			}
		case CmdCD:
			if len(b) != 1 {
				return s.abort(ReasonInvalidData, "invalid CD")
			}
			done, err := s.speak(ctx, solicited)
			if err != nil || done {
				return err
			}
			solicited = false
		case CmdESID:
			a, err := ParseESID(b)
			if err != nil {
				return fmt.Errorf("%w: invalid ESID", ErrSession)
			}
			if a.Reason != ReasonNormal {
				return fmt.Errorf("%w: partner ended with ESID %02d %s", ErrSession, a.Reason, a.Text)
			}
			return nil
		case CmdEERP, CmdNERP:
			// This station sends no files, so no response is owed to it;
			// acknowledge to keep the partner's flow moving.
			if err = s.send(RTR()); err != nil {
				return err
			}
		case CmdSECD, CmdAUCH, CmdAURP, CmdDATA, CmdEFID, CmdCDT, CmdSFPA, CmdSFNA, CmdEFPA, CmdEFNA, CmdRTR, CmdSSID, CmdSSRM:
			return s.abort(ReasonProtocol, "command not valid for a listener")
		default:
			return s.abort(ReasonUnknownCommand, "command not recognised")
		}
	}
}

// speak is the speaker role after a CD: send the responses owed, each
// acknowledged by RTR, then hand the turn back, or release the session if
// the partner gave up the turn unasked and nothing was owed.
func (s *responder) speak(ctx context.Context, solicited bool) (bool, error) {
	sent := 0
	for round := 0; round < 64; round++ {
		owed, err := s.recv.Responses(ctx, 16)
		if err != nil {
			return true, s.abort(ReasonResources, "responses unavailable")
		}
		if len(owed) == 0 {
			break
		}
		for _, r := range owed {
			if err = s.send(r.Command); err != nil {
				return true, err
			}
			b, err := s.read(s.buffer)
			if err != nil {
				return true, err
			}
			if len(b) != 1 || b[0] != CmdRTR {
				return true, s.abort(ReasonProtocol, "expected RTR")
			}
			if err = r.Delivered(ctx); err != nil {
				return true, s.abort(ReasonResources, "response record unavailable")
			}
			sent++
		}
	}
	if sent == 0 && !solicited {
		// The partner has nothing more to send and neither has this side.
		return true, s.send(ESID(Answer{Reason: ReasonNormal}))
	}
	return false, s.send(CD())
}

// file handles one SFID through to EFPA or EFNA. It returns whether the
// EFPA asked for the turn.
func (s *responder) file(ctx context.Context, b []byte) (bool, error) {
	f, err := ParseSFID(b)
	if err != nil {
		return false, s.abort(ReasonInvalidData, "invalid SFID")
	}
	transfer, refusal := s.recv.StartFile(ctx, f)
	if refusal != nil {
		return false, s.send(SFNA(*refusal))
	}
	// Restart: the answer count is at most the partner's, and 0 when
	// restart was not agreed or the transfer cannot continue.
	var restart int64
	if r, ok := transfer.(Restartable); ok && s.restart {
		if f.Restart > 0 && (f.Format == 'U' || f.Format == 'T') {
			restart = f.Restart
		}
		if restart, err = r.RestartAt(ctx, restart); err != nil {
			return false, s.abort(ReasonResources, "file could not be prepared; retry later")
		}
		if restart < 0 || restart > f.Restart {
			return false, s.abort(ReasonResources, "invalid restart position")
		}
	}
	if err = s.send(SFPA(restart)); err != nil {
		return false, err
	}
	// EFIDUCNT is always the whole file's count, even after a restart.
	data := &dataReader{s: s, decoder: DataDecoder{Compression: s.compress}, credit: s.credit, base: restart * 1024}
	// F and V files without file services keep their records.
	if (f.Format == 'F' || f.Format == 'V') && f.Compression == 0 && f.Security == 0 && f.Envelope == 0 {
		data.decoder.Format, data.decoder.MaxRecord = f.Format, int(f.RecordLength)
	}
	err = transfer.Receive(ctx, data, data.finish)
	var answer *Answer
	switch {
	case errors.As(err, &answer):
		if !data.ended {
			// Refused before the partner finished sending (the file grew
			// past the limit): nothing more can be said in this session.
			return false, s.abort(ReasonUnspecified, answer.Text)
		}
		return false, s.send(EFNA(*answer))
	case data.err != nil:
		return false, data.err
	case err != nil:
		return false, s.abort(ReasonResources, "file could not be stored; retry later")
	}
	return true, s.send(EFPA(true))
}

// dataReader yields a file's octets from DATA buffers, granting credit as
// it goes, and stops at EFID.
type dataReader struct {
	s        *responder
	decoder  DataDecoder
	pending  []byte
	credit   int
	received int
	ended    bool
	end      *EFID
	err      error
	base     int64 // octets held before a restart
}

type sliceWriter struct{ b *[]byte }

func (w sliceWriter) Write(p []byte) (int, error) { *w.b = append(*w.b, p...); return len(p), nil }

func (d *dataReader) Read(p []byte) (int, error) {
	for len(d.pending) == 0 {
		if d.ended {
			return 0, io.EOF
		}
		if d.err != nil {
			return 0, d.err
		}
		b, err := d.s.read(d.s.buffer)
		if err != nil {
			// The connection ending before EFID is a broken transfer, not the
			// end of the file.
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			d.err = err
			return 0, err
		}
		switch b[0] {
		case CmdDATA:
			// Each buffer spends one credit; the last one of the window is
			// answered with CDT at once (RFC 5024 §9.4 actions 7-8), so the
			// window never runs below zero on this side.
			d.received++
			if err = d.decoder.Decode(sliceWriter{&d.pending}, b); err != nil {
				d.err = d.s.abort(ReasonInvalidData, "invalid data buffer")
				return 0, d.err
			}
			if d.received == d.credit {
				if err = d.s.send(CDT()); err != nil {
					d.err = err
					return 0, err
				}
				d.received = 0
			}
		case CmdEFID:
			e, err := ParseEFID(b)
			if err != nil {
				d.err = d.s.abort(ReasonInvalidData, "invalid EFID")
				return 0, d.err
			}
			d.end, d.ended = e, true
		default:
			d.err = d.s.abort(ReasonProtocol, "expected data or end of file")
			return 0, d.err
		}
	}
	n := copy(p, d.pending)
	d.pending = d.pending[n:]
	return n, nil
}

// finish checks the partner's counts against what arrived.
func (d *dataReader) finish() error {
	if !d.ended || len(d.pending) != 0 {
		return ErrProtocol
	}
	if d.end.Units != d.base+d.decoder.Units {
		return &Answer{Reason: FileInvalidByteCount, Text: "unit count differs from the octets received"}
	}
	if d.decoder.Format == 'F' || d.decoder.Format == 'V' {
		switch {
		case d.decoder.Violation != "":
			return &Answer{Reason: FileUnspecified, Text: d.decoder.Violation}
		case d.decoder.RecordOpen():
			return &Answer{Reason: FileInvalidRecordCount, Text: "the last record has no end-of-record flag"}
		case d.end.Records != d.decoder.Records:
			return &Answer{Reason: FileInvalidRecordCount, Text: fmt.Sprintf("record count %d differs from the %d records received", d.end.Records, d.decoder.Records)}
		}
		return nil
	}
	if d.end.Records != 0 {
		return &Answer{Reason: FileInvalidRecordCount, Text: "unstructured files carry no record count"}
	}
	return nil
}
