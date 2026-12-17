package oftp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
	"unicode/utf8"
)

// InitiatorConfig is one partner agreement as the calling side sees it.
type InitiatorConfig struct {
	// OwnCode and OwnPassword are what this side sends in its SSID.
	OwnCode     string
	OwnPassword []byte
	// PartnerCode is the only responder accepted. PartnerPassword checks
	// the password the responder offers (in constant time, outside this
	// package).
	PartnerCode     string
	PartnerPassword func(offered []byte) bool
	BufferSize      int
	Credit          int
	// Timeout bounds each wait for the partner's next command.
	Timeout time.Duration
	// Restart offers restarting (SSIDREST Y); an Offer's ResumeFrom is
	// used only when the partner offers it too.
	Restart bool
	// Auth, when set, requires secure authentication (SSIDAUTH Y); the
	// partner must require it too.
	Auth Authenticator
}

// Offer is one virtual file to send: its start-file command and exactly
// Units octets of an unstructured (U) file, always from octet 0 (restart
// is not offered).
type Offer struct {
	SFID  *SFID
	Data  io.Reader
	Units int64
	// ResumeFrom is how many octets of this virtual file an earlier
	// attempt sent. When restart is agreed the SFID asks to restart at its
	// whole 1K blocks; the partner answers with at most that, and the
	// octets it already holds are skipped (RFC 5024 §4.3.3).
	ResumeFrom int64
}

// Outcome is what the partner said about the offered file. At most one of
// Refused, Failed and Accepted is set; none is set when the session ended
// before the partner answered.
type Outcome struct {
	// Refused is the SFNA: the partner refused the file before any octet.
	Refused *Answer
	// Failed is the EFNA: the partner refused the file after its octets.
	Failed *Answer
	// Accepted is the EFPA: the partner holds the file.
	Accepted bool
	// Sent counts the octets written in DATA buffers in this session.
	Sent int64
	// Restarted is where this session started, in octets (0 unless the
	// partner agreed to restart).
	Restarted int64
	// Released reports a normal end of session.
	Released bool
	// Authenticated reports that both sides passed secure authentication.
	Authenticated bool
}

// ResponseHandler decides on one EERP or NERP the partner sends while it
// is the speaker. raw is the exact exchange buffer. Returning true sends
// RTR (the partner then considers the response delivered); false ends the
// session without RTR, so the partner keeps the response owed.
type ResponseHandler func(ctx context.Context, raw []byte) (bool, error)

// ErrResponseDeclined ends a session whose response handler declined an
// EERP or NERP: the partner still owes it.
var ErrResponseDeclined = errors.New("OFTP response not acknowledged")

type caller struct {
	conn     net.Conn
	r        *bufio.Reader
	cfg      InitiatorConfig
	buffer   int
	credit   int
	outcome  Outcome
	handle   ResponseHandler
	speaking bool
	restart  bool
}

// Send runs one initiator session on a connected stream: identify, offer
// at most one file, then hand over the turn so the partner can send the
// end-to-end responses it owes, each passed to handle. With a nil offer it
// only collects responses. The outcome is meaningful even when an error is
// returned: a file the partner accepted stays accepted.
func Send(ctx context.Context, conn net.Conn, cfg InitiatorConfig, offer *Offer, handle ResponseHandler) (*Outcome, error) {
	s := &caller{conn: conn, r: bufio.NewReaderSize(conn, 64<<10), cfg: cfg, handle: handle}
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Now()) })
	defer stop()
	if err := s.startSession(); err != nil {
		return &s.outcome, err
	}
	if offer != nil {
		if err := s.file(offer); err != nil {
			return &s.outcome, err
		}
	}
	err := s.handOver(ctx)
	return &s.outcome, err
}

func (s *caller) send(b []byte) error {
	s.conn.SetWriteDeadline(time.Now().Add(s.cfg.Timeout))
	return WriteBuffer(s.conn, b)
}

func (s *caller) read(limit int) ([]byte, error) {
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
	// The partner may end the session at any point.
	if b[0] == CmdESID {
		a, err := ParseESID(b)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid ESID", ErrSession)
		}
		if a.Reason == ReasonNormal && s.speaking {
			return nil, fmt.Errorf("%w: partner ended the session while this side was speaking", ErrSession)
		}
		if a.Reason == ReasonNormal {
			s.outcome.Released = true
			return nil, errReleased
		}
		return nil, fmt.Errorf("%w: partner ended with ESID %02d %s", ErrSession, a.Reason, a.Text)
	}
	return b, nil
}

var errReleased = errors.New("released")

func (s *caller) abort(reason int, text string) error {
	_ = s.send(ESID(Answer{Reason: reason, Text: text}))
	return fmt.Errorf("%w: ESID %02d %s", ErrSession, reason, text)
}

func (s *caller) startSession() error {
	b, err := s.read(64)
	if err != nil {
		return err
	}
	if ParseSSRM(b) != nil {
		return s.abort(ReasonProtocol, "expected the ready message")
	}
	own, err := (&SSID{Level: 5, Code: s.cfg.OwnCode, Password: s.cfg.OwnPassword, BufferSize: s.cfg.BufferSize, Mode: 'S',
		Credit: s.cfg.Credit, Restart: s.cfg.Restart, Auth: s.cfg.Auth != nil}).Marshal()
	if err != nil {
		return err
	}
	err = s.send(own)
	clear(own)
	if err != nil {
		return err
	}
	if b, err = s.read(256); err != nil {
		return err
	}
	peer, err := ParseSSID(b)
	if err != nil {
		return s.abort(ReasonInvalidData, "invalid SSID")
	}
	defer clear(peer.Password)
	switch {
	case peer.Code != s.cfg.PartnerCode:
		return s.abort(ReasonUnknownUser, "unknown identification code")
	case s.cfg.PartnerPassword == nil || !s.cfg.PartnerPassword(peer.Password):
		return s.abort(ReasonPassword, "invalid password")
	case peer.Level < 5:
		return s.abort(ReasonModeIncompatible, "OFTP 2.0 is required")
	case peer.Mode == 'S':
		return s.abort(ReasonModeIncompatible, "the partner does not receive files")
	case peer.Auth != (s.cfg.Auth != nil):
		return s.abort(ReasonAuthIncompatible, "secure authentication requirements differ")
	case peer.Compression:
		// The responder may only agree to what was offered.
		return s.abort(ReasonInvalidData, "buffer compression was not offered")
	case peer.BufferSize > s.cfg.BufferSize || peer.Credit > s.cfg.Credit:
		return s.abort(ReasonBufferSize, "the partner raised the buffer size or credit")
	}
	s.buffer, s.credit = peer.BufferSize, peer.Credit
	s.restart = s.cfg.Restart && peer.Restart
	if s.cfg.Auth != nil {
		if err := initiatorAuthenticate(authSide{auth: s.cfg.Auth, send: s.send, read: s.read, abort: s.abort}); err != nil {
			return err
		}
		s.outcome.Authenticated = true
	}
	s.speaking = true
	return nil
}

// file offers one virtual file and sends its octets under credit.
func (s *caller) file(offer *Offer) error {
	records := offer.SFID.Format == 'F' || offer.SFID.Format == 'V'
	if offer.SFID.Format != 'U' && offer.SFID.Format != 'T' && !records || offer.SFID.Restart != 0 || offer.ResumeFrom < 0 || offer.ResumeFrom > offer.Units ||
		records && (offer.SFID.RecordLength < 1 || offer.SFID.RecordLength > 65535) {
		return s.abort(ReasonUnspecified, "only U, T, F and V files are sent, restarting only where agreed")
	}
	f := *offer.SFID
	// Restart is offered for U and T files only.
	if s.restart && !records {
		f.Restart = offer.ResumeFrom / 1024
	}
	sfid, err := f.Marshal()
	if err != nil {
		return s.abort(ReasonUnspecified, "invalid start file")
	}
	if len(sfid) > s.buffer {
		return s.abort(ReasonBufferSize, "start file exceeds the buffer size")
	}
	if err = s.send(sfid); err != nil {
		return err
	}
	b, err := s.read(s.buffer)
	if err != nil {
		return err
	}
	switch b[0] {
	case CmdSFNA:
		a, err := ParseSFNA(b)
		if err != nil {
			return s.abort(ReasonInvalidData, "invalid SFNA")
		}
		s.outcome.Refused = a
		return nil
	case CmdSFPA:
		count, err := ParseSFPA(b)
		if err != nil || count < 0 || count > f.Restart {
			return s.abort(ReasonInvalidData, "restart beyond what was asked")
		}
		// Skip what the partner already holds.
		if s.outcome.Restarted = count * 1024; s.outcome.Restarted > 0 {
			if _, err = io.CopyN(io.Discard, offer.Data, s.outcome.Restarted); err != nil {
				return s.abort(ReasonResources, "file could not be read")
			}
		}
	default:
		return s.abort(ReasonProtocol, "expected SFPA or SFNA")
	}
	if records {
		return s.recordFile(offer)
	}
	// Fill one buffer's worth of octets, send it as one DATA buffer, and
	// after every credit-th buffer wait for the partner's CDT (it sends
	// one right after the last buffer of each window). An empty file has
	// no DATA buffer at all.
	window, pending := 0, 0
	chunk := make([]byte, s.buffer)
	var readErr error
	for {
		for pending < len(chunk) && readErr == nil {
			var n int
			n, readErr = offer.Data.Read(chunk[pending:])
			pending += n
		}
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return s.abort(ReasonResources, "file could not be read")
		}
		if pending == 0 {
			break
		}
		b, used := EncodeData(chunk[:pending], s.buffer, false)
		if used == 0 {
			return s.abort(ReasonBufferSize, "buffer too small for data")
		}
		if s.outcome.Restarted+s.outcome.Sent+int64(used) > offer.Units {
			return s.abort(ReasonResources, "file is larger than announced")
		}
		if err = s.send(b); err != nil {
			return err
		}
		s.outcome.Sent += int64(used)
		pending = copy(chunk, chunk[used:pending])
		if window++; window == s.credit {
			if b, err = s.read(s.buffer); err != nil {
				return err
			}
			if ParseCDT(b) != nil {
				return s.abort(ReasonProtocol, "expected CDT")
			}
			window = 0
		}
	}
	if s.outcome.Restarted+s.outcome.Sent != offer.Units {
		return s.abort(ReasonResources, "file size differs from what was announced")
	}
	return s.endFile(EFID{Units: offer.Units})
}

// recordFile sends an F or V file record by record (see recordStream)
// under credit, then EFID with the exact record count.
func (s *caller) recordFile(offer *Offer) error {
	rs := newRecordStream(offer.Data, offer.SFID.Format, offer.SFID.RecordLength, offer.Units)
	window := 0
	for {
		b, err := rs.buffer(s.buffer)
		if err != nil {
			return s.abort(ReasonResources, "the record file does not match its format")
		}
		if len(b) == 1 {
			break
		}
		if err = s.send(b); err != nil {
			return err
		}
		s.outcome.Sent = rs.units
		if window++; window == s.credit {
			if b, err = s.read(s.buffer); err != nil {
				return err
			}
			if ParseCDT(b) != nil {
				return s.abort(ReasonProtocol, "expected CDT")
			}
			window = 0
		}
	}
	if rs.units != offer.Units {
		return s.abort(ReasonResources, "record octets differ from what was announced")
	}
	return s.endFile(EFID{Records: rs.records, Units: offer.Units})
}

// endFile sends EFID and reads the partner's EFPA or EFNA.
func (s *caller) endFile(end EFID) error {
	if err := s.send(end.Marshal()); err != nil {
		return err
	}
	b, err := s.read(s.buffer)
	if err != nil {
		return err
	}
	switch b[0] {
	case CmdEFPA:
		if _, err = ParseEFPA(b); err != nil {
			return s.abort(ReasonInvalidData, "invalid EFPA")
		}
		s.outcome.Accepted = true
	case CmdEFNA:
		a, err := ParseEFNA(b)
		if err != nil {
			return s.abort(ReasonInvalidData, "invalid EFNA")
		}
		s.outcome.Failed = a
	default:
		return s.abort(ReasonProtocol, "expected EFPA or EFNA")
	}
	return nil
}

// handOver gives the turn to the partner and acknowledges the responses it
// sends, until it gives the turn back (this side then releases the
// session, having nothing more to send) or ends the session.
func (s *caller) handOver(ctx context.Context) error {
	if err := s.send(CD()); err != nil {
		return err
	}
	s.speaking = false
	for {
		b, err := s.read(s.buffer)
		if errors.Is(err, errReleased) {
			return nil
		}
		if err != nil {
			return err
		}
		switch b[0] {
		case CmdEERP, CmdNERP:
			ok, err := s.handle(ctx, b)
			if err != nil {
				return s.abort(ReasonResources, "response could not be recorded")
			}
			if !ok {
				_ = s.abort(ReasonResources, "response not acknowledged")
				return ErrResponseDeclined
			}
			if err = s.send(RTR()); err != nil {
				return err
			}
		case CmdCD:
			if len(b) != 1 {
				return s.abort(ReasonInvalidData, "invalid CD")
			}
			if err = s.send(ESID(Answer{Reason: ReasonNormal})); err != nil {
				return err
			}
			s.outcome.Released = true
			return nil
		case CmdSFID:
			// This station only sends; the partner should not offer files.
			return s.abort(ReasonModeIncompatible, "this station only sends files")
		default:
			return s.abort(ReasonProtocol, "command not valid for a listener")
		}
	}
}

// NERP is a negative end-to-end response: the final recipient could not
// deliver the virtual file.
type NERP struct {
	Dataset     string
	Date        string
	Time        string
	Destination string
	Originator  string
	Creator     string
	Reason      int
	Text        string
	Hash        []byte
	Signature   []byte
}

func ParseNERP(b []byte) (*NERP, error) {
	f := command(b, CmdNERP)
	n := &NERP{}
	n.Dataset = f.str(26, false)
	f.take(6) // NERPRSV1 is X(6) (RFC 5024 §5.3.14), unlike the EERP's X(3)
	n.Date, n.Time = string(f.take(8)), string(f.take(10))
	n.Destination = f.str(25, false)
	n.Originator = f.str(25, false)
	n.Creator = f.str(25, false)
	n.Reason = int(f.num(2))
	n.Text = f.text(3)
	if f.err == nil && (!validDate(n.Date) || !validTime(n.Time)) {
		f.err = fmt.Errorf("%w: invalid NERP date or time", ErrProtocol)
	}
	if v := f.take(2); f.err == nil {
		n.Hash = bytes.Clone(f.take(int(binary.BigEndian.Uint16(v))))
	}
	if v := f.take(2); f.err == nil {
		n.Signature = bytes.Clone(f.take(int(binary.BigEndian.Uint16(v))))
	}
	return n, f.end()
}

// SignedContent is what NERPSIG signs (RFC 5024 §5.3.14): NERPDSN,
// NERPDATE, NERPTIME, NERPDEST, NERPORIG, NERPCREA and NERPHSH, each in its
// entirety including padding. The reason code and text are not signed.
func (n *NERP) SignedContent() ([]byte, error) {
	var b bytes.Buffer
	if err := putString(&b, n.Dataset, 26, false); err != nil {
		return nil, err
	}
	if !validDate(n.Date) || !validTime(n.Time) {
		return nil, ErrProtocol
	}
	b.WriteString(n.Date + n.Time)
	for _, field := range []string{n.Destination, n.Originator, n.Creator} {
		if err := putString(&b, field, 25, false); err != nil {
			return nil, err
		}
	}
	b.Write(n.Hash)
	return b.Bytes(), nil
}

// Marshal builds the NERP command.
func (n *NERP) Marshal() ([]byte, error) {
	var b bytes.Buffer
	b.WriteByte(CmdNERP)
	if err := putString(&b, n.Dataset, 26, false); err != nil {
		return nil, err
	}
	if !validDate(n.Date) || !validTime(n.Time) || len(n.Hash) > 0xffff || len(n.Signature) > 0xffff ||
		len(n.Text) > 999 || !utf8.ValidString(n.Text) {
		return nil, ErrProtocol
	}
	b.WriteString("      " + n.Date + n.Time)
	for _, field := range []string{n.Destination, n.Originator, n.Creator} {
		if err := putString(&b, field, 25, false); err != nil {
			return nil, err
		}
	}
	if err := putNumber(&b, int64(n.Reason), 2); err != nil {
		return nil, err
	}
	if err := putNumber(&b, int64(len(n.Text)), 3); err != nil {
		return nil, err
	}
	b.WriteString(n.Text)
	_ = binary.Write(&b, binary.BigEndian, uint16(len(n.Hash)))
	b.Write(n.Hash)
	_ = binary.Write(&b, binary.BigEndian, uint16(len(n.Signature)))
	b.Write(n.Signature)
	if b.Len() > MaxExchangeBuffer {
		return nil, ErrProtocol
	}
	return b.Bytes(), nil
}
