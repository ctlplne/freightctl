// Package oftp speaks ODETTE FTP 2.0 (RFC 5024) over a byte stream.
//
// OFTP2 is a conversation of short fixed-layout commands, like forms passed
// across a counter. Each form starts with a one-letter code ('X' start
// session, 'H' start file, 'D' data, 'T' end file, 'E' end-to-end
// response ...) and every field has a fixed width, padded with spaces or
// zeros. Over TCP each form travels inside a Stream Transmission Buffer: a
// 4-octet header carrying the version and the buffer's total length, so the
// reader knows where one form ends and the next begins.
//
// This package only frames, parses and builds those forms and decodes file
// data; it holds no keys and touches no storage.
package oftp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strconv"
	"unicode/utf8"
)

// ErrProtocol is a malformed or out-of-place exchange buffer.
var ErrProtocol = errors.New("OFTP protocol error")

const (
	// MaxExchangeBuffer is the largest exchange buffer RFC 5024 allows.
	MaxExchangeBuffer = 99999
	// MinExchangeBuffer is the smallest buffer size a peer may offer.
	MinExchangeBuffer = 128
	sthVersion        = 0x10
)

// ReadBuffer reads one Stream Transmission Buffer and returns its exchange
// buffer. limit bounds the exchange buffer (the negotiated size, or the
// largest command before negotiation).
func ReadBuffer(r io.Reader, limit int) ([]byte, error) {
	var h [4]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, err
	}
	if h[0] != sthVersion {
		return nil, fmt.Errorf("%w: stream header version/flags %#x", ErrProtocol, h[0])
	}
	n := int(h[1])<<16 | int(h[2])<<8 | int(h[3])
	if n < 5 || n-4 > limit {
		return nil, fmt.Errorf("%w: stream buffer length %d", ErrProtocol, n)
	}
	b := make([]byte, n-4)
	if _, err := io.ReadFull(r, b); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	return b, nil
}

// WriteBuffer writes one exchange buffer behind its stream header.
func WriteBuffer(w io.Writer, b []byte) error {
	if len(b) < 1 || len(b) > MaxExchangeBuffer {
		return ErrProtocol
	}
	n := len(b) + 4
	out := make([]byte, 0, n)
	out = append(out, sthVersion, byte(n>>16), byte(n>>8), byte(n))
	out = append(out, b...)
	_, err := w.Write(out)
	return err
}

// Command identifiers.
const (
	CmdSSRM = 'I'
	CmdSSID = 'X'
	CmdSFID = 'H'
	CmdSFPA = '2'
	CmdSFNA = '3'
	CmdDATA = 'D'
	CmdCDT  = 'C'
	CmdEFID = 'T'
	CmdEFPA = '4'
	CmdEFNA = '5'
	CmdESID = 'F'
	CmdCD   = 'R'
	CmdEERP = 'E'
	CmdNERP = 'N'
	CmdRTR  = 'P'
	CmdSECD = 'J'
	CmdAUCH = 'A'
	CmdAURP = 'S'
)

// alphanumeric reports whether s is an OFTP String: A-Z, 0-9, / - . & ( )
// and no embedded space.
func alphanumeric(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || bytes.IndexByte([]byte("/-.&()"), c) >= 0) {
			return false
		}
	}
	return true
}

// ValidString reports whether s is a non-empty OFTP String of at most n
// octets: upper-case letters, digits and / - . & ( ), no space.
func ValidString(s string, n int) bool { return s != "" && len(s) <= n && alphanumeric(s) }

// putString writes s left-justified and space-padded into n octets.
func putString(b *bytes.Buffer, s string, n int, optional bool) error {
	if len(s) > n || !alphanumeric(s) || (!optional && s == "") {
		return fmt.Errorf("%w: field %q does not fit X(%d)", ErrProtocol, s, n)
	}
	b.WriteString(s)
	b.Write(bytes.Repeat([]byte(" "), n-len(s)))
	return nil
}

// putNumber writes v right-justified and zero-padded into n octets.
func putNumber(b *bytes.Buffer, v int64, n int) error {
	s := strconv.FormatInt(v, 10)
	if v < 0 || len(s) > n {
		return fmt.Errorf("%w: %d does not fit 9(%d)", ErrProtocol, v, n)
	}
	b.Write(bytes.Repeat([]byte("0"), n-len(s)))
	b.WriteString(s)
	return nil
}

func putYesNo(b *bytes.Buffer, v bool) {
	if v {
		b.WriteByte('Y')
	} else {
		b.WriteByte('N')
	}
}

func putText(b *bytes.Buffer, s string, lengthDigits int) error {
	if !utf8.ValidString(s) || len(s) > 999 {
		return ErrProtocol
	}
	if err := putNumber(b, int64(len(s)), lengthDigits); err != nil {
		return err
	}
	b.WriteString(s)
	return nil
}

// fields reads a fixed-layout command left to right.
type fields struct {
	b   []byte
	off int
	err error
}

func (f *fields) take(n int) []byte {
	if f.err != nil {
		return nil
	}
	if f.off+n > len(f.b) {
		f.err = fmt.Errorf("%w: command too short", ErrProtocol)
		return nil
	}
	v := f.b[f.off : f.off+n]
	f.off += n
	return v
}

// str reads an X(n) field: trailing spaces removed, no embedded space.
func (f *fields) str(n int, optional bool) string {
	v := f.take(n)
	if f.err != nil {
		return ""
	}
	s := string(bytes.TrimRight(v, " "))
	if !alphanumeric(s) || (!optional && s == "") {
		f.err = fmt.Errorf("%w: invalid string field %q", ErrProtocol, v)
	}
	return s
}

func (f *fields) num(n int) int64 {
	v := f.take(n)
	if f.err != nil {
		return 0
	}
	var x int64
	for _, c := range v {
		if c < '0' || c > '9' {
			f.err = fmt.Errorf("%w: invalid numeric field %q", ErrProtocol, v)
			return 0
		}
		x = x*10 + int64(c-'0')
	}
	return x
}

func (f *fields) yesNo() bool {
	v := f.take(1)
	if f.err != nil {
		return false
	}
	switch v[0] {
	case 'Y':
		return true
	case 'N':
		return false
	}
	f.err = fmt.Errorf("%w: invalid Y/N field %q", ErrProtocol, v)
	return false
}

func (f *fields) one(allowed string) byte {
	v := f.take(1)
	if f.err == nil && bytes.IndexByte([]byte(allowed), v[0]) < 0 {
		f.err = fmt.Errorf("%w: invalid field %q", ErrProtocol, v)
	}
	if f.err != nil {
		return 0
	}
	return v[0]
}

func (f *fields) text(lengthDigits int) string {
	n := f.num(lengthDigits)
	v := f.take(int(n))
	if f.err == nil && !utf8.Valid(v) {
		f.err = fmt.Errorf("%w: invalid UTF-8 text", ErrProtocol)
	}
	return string(v)
}

func (f *fields) carriageReturn() {
	v := f.take(1)
	if f.err == nil && v[0] != 0x0d && v[0] != 0x8d {
		f.err = fmt.Errorf("%w: missing carriage return", ErrProtocol)
	}
}

// end requires that every octet was consumed.
func (f *fields) end() error {
	if f.err == nil && f.off != len(f.b) {
		f.err = fmt.Errorf("%w: %d unexpected trailing octets", ErrProtocol, len(f.b)-f.off)
	}
	return f.err
}

func command(b []byte, id byte) *fields {
	f := &fields{b: b}
	if len(b) == 0 || b[0] != id {
		f.err = fmt.Errorf("%w: expected command %q", ErrProtocol, id)
		return f
	}
	f.off = 1
	return f
}

// SSRM is the responder's "ODETTE FTP READY " greeting.
func SSRM() []byte { return []byte("IODETTE FTP READY \r") }

// ParseSSRM checks the greeting.
func ParseSSRM(b []byte) error {
	if !bytes.Equal(b[:min(len(b), 18)], SSRM()[:18]) || len(b) != 19 || (b[18] != 0x0d && b[18] != 0x8d) {
		return fmt.Errorf("%w: not a start session ready message", ErrProtocol)
	}
	return nil
}

// SSID is the start-session command each side sends once.
type SSID struct {
	Level       int
	Code        string
	Password    []byte
	BufferSize  int
	Mode        byte // 'S' send only, 'R' receive only, 'B' both
	Compression bool // OFTP data buffer compression
	Restart     bool
	Special     bool
	Credit      int
	Auth        bool // secure authentication
	User        string
}

func (s *SSID) Marshal() ([]byte, error) {
	var b bytes.Buffer
	b.WriteByte(CmdSSID)
	if s.Level < 1 || s.Level > 9 || s.BufferSize < MinExchangeBuffer || s.BufferSize > MaxExchangeBuffer ||
		s.Credit < 1 || s.Credit > 999 || bytes.IndexByte([]byte("SRB"), s.Mode) < 0 || len(s.Password) > 8 || !alphanumeric(string(s.Password)) {
		return nil, ErrProtocol
	}
	b.WriteByte(byte('0' + s.Level))
	if err := putString(&b, s.Code, 25, false); err != nil {
		return nil, err
	}
	b.Write(s.Password)
	b.Write(bytes.Repeat([]byte(" "), 8-len(s.Password)))
	_ = putNumber(&b, int64(s.BufferSize), 5)
	b.WriteByte(s.Mode)
	putYesNo(&b, s.Compression)
	putYesNo(&b, s.Restart)
	putYesNo(&b, s.Special)
	_ = putNumber(&b, int64(s.Credit), 3)
	putYesNo(&b, s.Auth)
	b.WriteString("    ")
	if err := putString(&b, s.User, 8, true); err != nil {
		return nil, err
	}
	b.WriteByte('\r')
	return b.Bytes(), nil
}

// ParseSSID reads a start-session command. The password is returned as its
// own copy so the caller can clear it.
func ParseSSID(b []byte) (*SSID, error) {
	f := command(b, CmdSSID)
	s := &SSID{}
	s.Level = int(f.num(1))
	s.Code = f.str(25, false)
	if pw := f.take(8); f.err == nil {
		trimmed := bytes.TrimRight(pw, " ")
		if !alphanumeric(string(trimmed)) {
			f.err = fmt.Errorf("%w: invalid password field", ErrProtocol)
		}
		s.Password = bytes.Clone(trimmed)
	}
	s.BufferSize = int(f.num(5))
	s.Mode = f.one("SRB")
	s.Compression = f.yesNo()
	s.Restart = f.yesNo()
	s.Special = f.yesNo()
	s.Credit = int(f.num(3))
	s.Auth = f.yesNo()
	f.take(4)
	s.User = f.str(8, true)
	f.carriageReturn()
	if err := f.end(); err != nil {
		return nil, err
	}
	if s.BufferSize < MinExchangeBuffer || s.Credit < 1 {
		return nil, fmt.Errorf("%w: buffer size %d or credit %d out of range", ErrProtocol, s.BufferSize, s.Credit)
	}
	return s, nil
}

// SFID is the start-file command: the virtual file's identity and how it
// travels.
type SFID struct {
	Dataset      string
	Date         string // CCYYMMDD
	Time         string // HHMMSScccc
	User         string
	Destination  string
	Originator   string
	Format       byte // F, V, U or T
	RecordLength int64
	FileSize     int64 // 1K blocks, as transmitted
	OriginalSize int64 // 1K blocks, before file services
	Restart      int64
	Security     int // 0 none, 1 encrypted, 2 signed, 3 both
	CipherSuite  int
	Compression  int // 0 none, 1 zlib
	Envelope     int // 0 none, 1 CMS
	SignedEERP   bool
	Description  string
}

func validDate(s string) bool {
	if len(s) != 8 {
		return false
	}
	m, _ := strconv.Atoi(s[4:6])
	d, _ := strconv.Atoi(s[6:8])
	return m >= 1 && m <= 12 && d >= 1 && d <= 31
}

func validTime(s string) bool {
	if len(s) != 10 {
		return false
	}
	h, _ := strconv.Atoi(s[0:2])
	m, _ := strconv.Atoi(s[2:4])
	sec, _ := strconv.Atoi(s[4:6])
	return h <= 23 && m <= 59 && sec <= 59
}

func ParseSFID(b []byte) (*SFID, error) {
	f := command(b, CmdSFID)
	s := &SFID{}
	s.Dataset = f.str(26, false)
	f.take(3)
	date := f.take(8)
	clock := f.take(10)
	if f.err == nil {
		s.Date, s.Time = string(date), string(clock)
		for _, c := range append(bytes.Clone(date), clock...) {
			if c < '0' || c > '9' {
				f.err = fmt.Errorf("%w: invalid virtual file date or time", ErrProtocol)
			}
		}
		if f.err == nil && (!validDate(s.Date) || !validTime(s.Time)) {
			f.err = fmt.Errorf("%w: invalid virtual file date or time", ErrProtocol)
		}
	}
	s.User = f.str(8, true)
	s.Destination = f.str(25, false)
	s.Originator = f.str(25, false)
	s.Format = f.one("FVUT")
	s.RecordLength = f.num(5)
	s.FileSize = f.num(13)
	s.OriginalSize = f.num(13)
	s.Restart = f.num(17)
	s.Security = int(f.num(2))
	s.CipherSuite = int(f.num(2))
	s.Compression = int(f.num(1))
	s.Envelope = int(f.num(1))
	s.SignedEERP = f.yesNo()
	s.Description = f.text(3)
	if err := f.end(); err != nil {
		return nil, err
	}
	if s.Security > 3 {
		return nil, fmt.Errorf("%w: security level %d", ErrProtocol, s.Security)
	}
	return s, nil
}

func (s *SFID) Marshal() ([]byte, error) {
	var b bytes.Buffer
	b.WriteByte(CmdSFID)
	if !validDate(s.Date) || !validTime(s.Time) || bytes.IndexByte([]byte("FVUT"), s.Format) < 0 {
		return nil, ErrProtocol
	}
	for _, step := range []func() error{
		func() error { return putString(&b, s.Dataset, 26, false) },
		func() error { b.WriteString("   " + s.Date + s.Time); return nil },
		func() error { return putString(&b, s.User, 8, true) },
		func() error { return putString(&b, s.Destination, 25, false) },
		func() error { return putString(&b, s.Originator, 25, false) },
		func() error { b.WriteByte(s.Format); return putNumber(&b, s.RecordLength, 5) },
		func() error { return putNumber(&b, s.FileSize, 13) },
		func() error { return putNumber(&b, s.OriginalSize, 13) },
		func() error { return putNumber(&b, s.Restart, 17) },
		func() error { return putNumber(&b, int64(s.Security), 2) },
		func() error { return putNumber(&b, int64(s.CipherSuite), 2) },
		func() error { return putNumber(&b, int64(s.Compression), 1) },
		func() error { return putNumber(&b, int64(s.Envelope), 1) },
		func() error { putYesNo(&b, s.SignedEERP); return putText(&b, s.Description, 3) },
	} {
		if err := step(); err != nil {
			return nil, err
		}
	}
	return b.Bytes(), nil
}

// SFPA accepts a file, restarting at count (0 when restart is not agreed).
func SFPA(count int64) []byte {
	var b bytes.Buffer
	b.WriteByte(CmdSFPA)
	_ = putNumber(&b, count, 17)
	return b.Bytes()
}

// ParseSFPA returns the restart position the listener accepted.
func ParseSFPA(b []byte) (int64, error) {
	f := command(b, CmdSFPA)
	count := f.num(17)
	return count, f.end()
}

// Answer is a refusal: SFNA, EFNA or ESID reason code and text.
type Answer struct {
	Reason int
	Retry  bool
	Text   string
}

func (a *Answer) Error() string { return fmt.Sprintf("OFTP refusal %02d: %s", a.Reason, a.Text) }

func putReason(b *bytes.Buffer, a Answer) {
	_ = putNumber(b, int64(a.Reason%100), 2)
}

func SFNA(a Answer) []byte {
	var b bytes.Buffer
	b.WriteByte(CmdSFNA)
	putReason(&b, a)
	putYesNo(&b, a.Retry)
	_ = putText(&b, a.Text, 3)
	return b.Bytes()
}

func EFNA(a Answer) []byte {
	var b bytes.Buffer
	b.WriteByte(CmdEFNA)
	putReason(&b, a)
	_ = putText(&b, a.Text, 3)
	return b.Bytes()
}

func ESID(a Answer) []byte {
	var b bytes.Buffer
	b.WriteByte(CmdESID)
	putReason(&b, a)
	_ = putText(&b, a.Text, 3)
	b.WriteByte('\r')
	return b.Bytes()
}

func ParseESID(b []byte) (*Answer, error) {
	f := command(b, CmdESID)
	a := &Answer{Reason: int(f.num(2))}
	a.Text = f.text(3)
	f.carriageReturn()
	return a, f.end()
}

func ParseSFNA(b []byte) (*Answer, error) {
	f := command(b, CmdSFNA)
	a := &Answer{Reason: int(f.num(2))}
	a.Retry = f.yesNo()
	a.Text = f.text(3)
	return a, f.end()
}

func ParseEFNA(b []byte) (*Answer, error) {
	f := command(b, CmdEFNA)
	a := &Answer{Reason: int(f.num(2))}
	a.Text = f.text(3)
	return a, f.end()
}

// EFID closes a file with its record and octet counts.
type EFID struct{ Records, Units int64 }

func ParseEFID(b []byte) (*EFID, error) {
	f := command(b, CmdEFID)
	e := &EFID{Records: f.num(17), Units: f.num(17)}
	return e, f.end()
}

func (e EFID) Marshal() []byte {
	var b bytes.Buffer
	b.WriteByte(CmdEFID)
	_ = putNumber(&b, e.Records, 17)
	_ = putNumber(&b, e.Units, 17)
	return b.Bytes()
}

// EFPA accepts a closed file; changeDirection asks the speaker for the turn.
func EFPA(changeDirection bool) []byte {
	b := []byte{CmdEFPA, 'N'}
	if changeDirection {
		b[1] = 'Y'
	}
	return b
}

func ParseEFPA(b []byte) (bool, error) {
	f := command(b, CmdEFPA)
	cd := f.yesNo()
	return cd, f.end()
}

// CD, CDT and RTR are single-purpose signals.
func CD() []byte  { return []byte{CmdCD} }
func CDT() []byte { return []byte{CmdCDT, ' ', ' '} }
func RTR() []byte { return []byte{CmdRTR} }

func ParseCDT(b []byte) error {
	if len(b) != 3 || b[0] != CmdCDT {
		return fmt.Errorf("%w: invalid credit command", ErrProtocol)
	}
	return nil
}

// EERP is the end-to-end response: the final recipient's statement that it
// received the virtual file. Destination is the file's originator (who the
// response goes to); Originator is the final recipient (who answers).
type EERP struct {
	Dataset     string
	Date        string
	Time        string
	User        string
	Destination string
	Originator  string
	Hash        []byte
	Signature   []byte
}

// SignedContent is what an EERP signature covers: the dataset name, date,
// time, destination, originator and hash, each in its full padded width.
func (e *EERP) SignedContent() ([]byte, error) {
	var b bytes.Buffer
	if err := putString(&b, e.Dataset, 26, false); err != nil {
		return nil, err
	}
	if !validDate(e.Date) || !validTime(e.Time) {
		return nil, ErrProtocol
	}
	b.WriteString(e.Date + e.Time)
	if err := putString(&b, e.Destination, 25, false); err != nil {
		return nil, err
	}
	if err := putString(&b, e.Originator, 25, false); err != nil {
		return nil, err
	}
	b.Write(e.Hash)
	return b.Bytes(), nil
}

func (e *EERP) Marshal() ([]byte, error) {
	var b bytes.Buffer
	b.WriteByte(CmdEERP)
	if err := putString(&b, e.Dataset, 26, false); err != nil {
		return nil, err
	}
	if !validDate(e.Date) || !validTime(e.Time) || len(e.Hash) > 0xffff || len(e.Signature) > 0xffff {
		return nil, ErrProtocol
	}
	b.WriteString("   " + e.Date + e.Time)
	for _, step := range []func() error{
		func() error { return putString(&b, e.User, 8, true) },
		func() error { return putString(&b, e.Destination, 25, false) },
		func() error { return putString(&b, e.Originator, 25, false) },
	} {
		if err := step(); err != nil {
			return nil, err
		}
	}
	_ = binary.Write(&b, binary.BigEndian, uint16(len(e.Hash)))
	b.Write(e.Hash)
	_ = binary.Write(&b, binary.BigEndian, uint16(len(e.Signature)))
	b.Write(e.Signature)
	if b.Len() > MaxExchangeBuffer {
		return nil, ErrProtocol
	}
	return b.Bytes(), nil
}

func ParseEERP(b []byte) (*EERP, error) {
	f := command(b, CmdEERP)
	e := &EERP{}
	e.Dataset = f.str(26, false)
	f.take(3)
	e.Date, e.Time = string(f.take(8)), string(f.take(10))
	e.User = f.str(8, true)
	e.Destination = f.str(25, false)
	e.Originator = f.str(25, false)
	if f.err == nil && (!validDate(e.Date) || !validTime(e.Time)) {
		f.err = fmt.Errorf("%w: invalid EERP date or time", ErrProtocol)
	}
	if v := f.take(2); f.err == nil {
		e.Hash = bytes.Clone(f.take(int(binary.BigEndian.Uint16(v))))
	}
	if v := f.take(2); f.err == nil {
		e.Signature = bytes.Clone(f.take(int(binary.BigEndian.Uint16(v))))
	}
	return e, f.end()
}

// DataDecoder turns Data Exchange Buffers back into file octets. Each
// buffer is the 'D' command followed by subrecords, each behind a 1-octet
// header: bit 0 end of record, bit 1 compressed, bits 2-7 a count of 0-63.
// A compressed subrecord is one octet repeated count times, which is only
// valid when both sides agreed to buffer compression.
type DataDecoder struct {
	Compression bool
	Records     int64 // records ended (end-of-record flags seen)
	Units       int64 // file octets produced (record data only)
	// Format 'F' or 'V' keeps record boundaries in the output: fixed
	// records back to back (each the first record's length), variable
	// records each behind a 2-octet big-endian length, the RFC 5024 §6.5
	// form. MaxRecord bounds a record (SFIDLRECL). Anything else is a
	// stream of octets.
	Format    byte
	MaxRecord int
	// Violation is set when a record breaks the format; the file is then
	// refused at its end.
	Violation string
	record    []byte
	fixed     int
	current   int
}

// RecordOpen reports a record whose end-of-record flag has not arrived.
func (d *DataDecoder) RecordOpen() bool { return d.current > 0 || len(d.record) > 0 }

func (d *DataDecoder) violate(reason string) {
	if d.Violation == "" {
		d.Violation = reason
	}
}

// Decode writes one buffer's octets to w.
func (d *DataDecoder) Decode(w io.Writer, b []byte) error {
	if len(b) < 1 || b[0] != CmdDATA {
		return fmt.Errorf("%w: expected a data buffer", ErrProtocol)
	}
	var out [64]byte
	for i := 1; i < len(b); {
		h := b[i]
		i++
		count := int(h & 0x3f)
		var chunk []byte
		if h&0x40 != 0 {
			if !d.Compression || i >= len(b) {
				return fmt.Errorf("%w: unexpected compressed subrecord", ErrProtocol)
			}
			for j := 0; j < count; j++ {
				out[j] = b[i]
			}
			chunk = out[:count]
			i++
		} else {
			if i+count > len(b) {
				return fmt.Errorf("%w: subrecord crosses the buffer end", ErrProtocol)
			}
			chunk = b[i : i+count]
			i += count
		}
		d.Units += int64(len(chunk))
		switch d.Format {
		case 'V':
			if len(d.record)+len(chunk) > min(d.MaxRecord, 65535) {
				d.violate("a variable record is longer than the announced maximum or 65535 octets")
				d.record = d.record[:0]
				chunk = nil
			}
			d.record = append(d.record, chunk...)
			if h&0x80 != 0 {
				if d.Violation == "" {
					n := len(d.record)
					if _, err := w.Write(append([]byte{byte(n >> 8), byte(n)}, d.record...)); err != nil {
						return err
					}
				}
				d.record = d.record[:0]
			}
		case 'F':
			d.current += len(chunk)
			if d.current > d.MaxRecord {
				d.violate("a fixed record is longer than the announced record length")
			}
			if len(chunk) > 0 && d.Violation == "" {
				if _, err := w.Write(chunk); err != nil {
					return err
				}
			}
			if h&0x80 != 0 {
				if d.Records == 0 {
					d.fixed = d.current
				} else if d.current != d.fixed {
					d.violate("fixed records differ in length")
				}
				d.current = 0
			}
		default:
			if len(chunk) > 0 {
				if _, err := w.Write(chunk); err != nil {
					return err
				}
			}
		}
		if h&0x80 != 0 {
			d.Records++
		}
	}
	return nil
}

// EncodeData splits data into one Data Exchange Buffer of at most size
// octets per call, uncompressed. last marks the final buffer of an
// unstructured file, whose last subrecord carries the end-of-record flag.
func EncodeData(data []byte, size int, last bool) ([]byte, int) {
	b := []byte{CmdDATA}
	used := 0
	for len(b) < size && used < len(data) {
		n := min(63, len(data)-used, size-len(b)-1)
		if n <= 0 {
			break
		}
		h := byte(n)
		if last && used+n == len(data) {
			h |= 0x80
		}
		b = append(b, h)
		b = append(b, data[used:used+n]...)
		used += n
	}
	if last && len(data) == 0 && len(b) < size {
		b = append(b, 0x80)
	}
	return b, used
}
