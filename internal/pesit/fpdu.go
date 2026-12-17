// Package pesit speaks PeSIT version E ("Protocole d'Echanges pour un
// Systeme Interbancaire de Telecompensation", 14 July 1989), "hors SIT"
// profile, over TCP inside TLS.
//
// PeSIT is a conversation between a requester ("demandeur") and a server.
// Think of a registered-mail counter: the requester introduces itself
// (CONNECT), announces one file (CREATE), opens it (ORF), says it will
// write (WRITE), passes the file over in numbered bundles with a signed
// slip every so often (DTF and SYN: "I have everything up to slip n"),
// says it is done with a count of bytes and records (TRANS.END), then
// closes, puts the file down and leaves (CRF, DESELECT, RELEASE). Every
// step has its own acknowledgement carrying a diagnostic: 0 means yes.
//
// On the wire each protocol element (FPDU) is a 6-byte header (total
// length, phase, type, the receiver's connection id, the sender's
// connection id or an article count) followed by parameters coded as
// PI/PGI units (identifier, length, value) or, for data, the file's
// records ("articles"). Over TCP every element travels inside a network
// unit (NSDU) that starts with its own 2-byte length; a unit may carry
// several data elements back to back. Before the first unit a requester
// may send a 24-byte EBCDIC pre-connection message ("PESIT", its name, a
// password) answered by ACK0 or NAK0.
package pesit

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Phases (header byte 3).
const (
	PhaseConnection = 0x40
	PhaseData       = 0x00
	PhaseOther      = 0xC0
)

// FPDU types (header byte 4), PeSIT E annex E.
const (
	DTF        = 0x00
	READ       = 0x01
	WRITE      = 0x02
	SYN        = 0x03
	DTFEnd     = 0x04
	RESYN      = 0x05
	IDT        = 0x06
	TransEnd   = 0x08
	CREATE     = 0x11
	SELECT     = 0x12
	DESELECT   = 0x13
	ORF        = 0x14
	CRF        = 0x15
	MSG        = 0x16
	MSGDM      = 0x17
	MSGMM      = 0x18
	MSGFM      = 0x19
	CONNECT    = 0x20
	ACONNECT   = 0x21
	RCONNECT   = 0x22
	RELEASE    = 0x23
	RELCONF    = 0x24
	ABORT      = 0x25
	AckCreate  = 0x30
	AckSelect  = 0x31
	AckDeselct = 0x32
	AckORF     = 0x33
	AckCRF     = 0x34
	AckRead    = 0x35
	AckWrite   = 0x36
	AckTransEn = 0x37
	AckSyn     = 0x38
	AckResyn   = 0x39
	AckIDT     = 0x3A
	AckMsg     = 0x3B
	DTFMA      = 0x40
	DTFDA      = 0x41
	DTFFA      = 0x42
)

// Parameter identifiers (PI) and groups (PGI) used by the hors-SIT profile.
const (
	PICRC             = 1
	PIDiagnostic      = 2
	PIRequester       = 3
	PIServer          = 4
	PIAccessControl   = 5
	PIVersion         = 6
	PISyncOptions     = 7
	PGIFileID         = 9
	PIFileType        = 11
	PIFileName        = 12
	PITransferID      = 13
	PIRequestedAttrs  = 14
	PIRestarted       = 15
	PIDataCode        = 16
	PIPriority        = 17
	PIRestartPoint    = 18
	PIEndCode         = 19
	PISyncNumber      = 20
	PICompression     = 21
	PIAccessType      = 22
	PIResync          = 23
	PIMaxEntity       = 25
	PITimeout         = 26
	PIByteCount       = 27
	PIArticleCount    = 28
	PIDiagDetail      = 29
	PGILogical        = 30
	PIArticleFormat   = 31
	PIArticleLength   = 32
	PIOrganisation    = 33
	PISignature       = 34
	PILabel           = 37
	PIKeyLength       = 38
	PIKeyOffset       = 39
	PGIPhysical       = 40
	PIReservationUnit = 41
	PIReservationMax  = 42
	PGIHistory        = 50
	PICreated         = 51
	PIExtracted       = 52
	PICustomer        = 61
	PIBank            = 62
	PIMessage         = 91
	PIFreeText        = 99
)

// Version2 is PeSIT version E (PI 6).
const Version2 = 2

// MaxFPDU bounds one protocol element and one network unit (2-byte length).
const MaxFPDU = 65535

// ErrProtocol reports a malformed or unexpected element: the session ends
// with diagnostic 3 311 or 3 318.
var ErrProtocol = errors.New("PeSIT protocol error")

// Param is one PI or PGI unit. A group's Value holds its encoded members.
type Param struct {
	Code  byte
	Value []byte
}

// FPDU is one protocol element. Data elements (DTF, DTFDA, DTFMA, DTFFA)
// carry Data and, for a multi-article DTF, Articles in header byte 6;
// every other element carries Params, in increasing code order.
type FPDU struct {
	Phase, Type byte
	// Dst is the receiver's connection id (header byte 5); Src is the
	// sender's (byte 6) in connection-phase elements, the article count
	// of a multi-article DTF, otherwise 0.
	Dst, Src byte
	Params   []Param
	Data     []byte
}

// IsData reports a file-data element.
func IsData(t byte, phase byte) bool {
	return phase == PhaseData && (t == DTF || t == DTFDA || t == DTFMA || t == DTFFA)
}

func phaseOf(t byte) byte {
	switch t {
	case CONNECT, ACONNECT, RCONNECT, RELEASE, RELCONF, ABORT:
		return PhaseConnection
	case DTF, DTFDA, DTFMA, DTFFA:
		return PhaseData
	}
	return PhaseOther
}

// New builds an element of type t with the phase PeSIT assigns it.
func New(t, dst, src byte, params ...Param) *FPDU {
	return &FPDU{Phase: phaseOf(t), Type: t, Dst: dst, Src: src, Params: params}
}

// Encode serialises the element. ABORT carries its diagnostic without PI
// code and length (PeSIT E 4.7.4).
func (f *FPDU) Encode() ([]byte, error) {
	var body []byte
	switch {
	case IsData(f.Type, f.Phase):
		if len(f.Data) == 0 {
			return nil, ErrProtocol
		}
		body = f.Data
	case f.Type == ABORT && f.Phase == PhaseConnection:
		for _, p := range f.Params {
			if p.Code == PIDiagnostic {
				body = p.Value
			}
		}
	default:
		var err error
		if body, err = EncodeParams(f.Params); err != nil {
			return nil, err
		}
	}
	n := 6 + len(body)
	if n > MaxFPDU {
		return nil, ErrProtocol
	}
	out := make([]byte, 6, n)
	binary.BigEndian.PutUint16(out, uint16(n))
	out[2], out[3], out[4], out[5] = f.Phase, f.Type, f.Dst, f.Src
	return append(out, body...), nil
}

// EncodeParams codes units in order: codes must strictly increase.
func EncodeParams(params []Param) ([]byte, error) {
	var b bytes.Buffer
	last := -1
	for _, p := range params {
		if int(p.Code) <= last || len(p.Value) == 0 || len(p.Value) > MaxFPDU {
			return nil, ErrProtocol
		}
		last = int(p.Code)
		b.WriteByte(p.Code)
		if len(p.Value) < 255 {
			b.WriteByte(byte(len(p.Value)))
		} else {
			b.WriteByte(0xFF)
			b.WriteByte(byte(len(p.Value) >> 8))
			b.WriteByte(byte(len(p.Value)))
		}
		b.Write(p.Value)
	}
	return b.Bytes(), nil
}

// ParseParams decodes a sequence of units. A repeated code is a protocol
// error; a zero length is refused (PeSIT E 4.7.2.1 d).
func ParseParams(b []byte) ([]Param, error) {
	var out []Param
	seen := map[byte]bool{}
	for len(b) > 0 {
		if len(b) < 2 {
			return nil, ErrProtocol
		}
		code, n, rest := b[0], int(b[1]), b[2:]
		if n == 0xFF {
			if len(rest) < 2 {
				return nil, ErrProtocol
			}
			n, rest = int(binary.BigEndian.Uint16(rest)), rest[2:]
			if n < 255 {
				return nil, ErrProtocol
			}
		}
		if n == 0 || n > len(rest) || seen[code] {
			return nil, ErrProtocol
		}
		seen[code] = true
		out = append(out, Param{Code: code, Value: rest[:n]})
		b = rest[n:]
	}
	return out, nil
}

// Decode parses one complete element.
func Decode(b []byte) (*FPDU, error) {
	if len(b) < 6 || int(binary.BigEndian.Uint16(b)) != len(b) {
		return nil, ErrProtocol
	}
	f := &FPDU{Phase: b[2], Type: b[3], Dst: b[4], Src: b[5]}
	if f.Phase != phaseOf(f.Type) {
		return nil, fmt.Errorf("%w: type %02X in phase %02X", ErrProtocol, f.Type, f.Phase)
	}
	body := b[6:]
	switch {
	case IsData(f.Type, f.Phase):
		if len(body) == 0 {
			return nil, ErrProtocol
		}
		f.Data = body
	case f.Type == ABORT:
		if len(body) != 0 && len(body) != 3 {
			// Some implementations code the diagnostic as a PI unit.
			params, err := ParseParams(body)
			if err != nil {
				return nil, err
			}
			f.Params = params
			break
		}
		if len(body) == 3 {
			f.Params = []Param{{Code: PIDiagnostic, Value: body}}
		}
	default:
		params, err := ParseParams(body)
		if err != nil {
			return nil, err
		}
		f.Params = params
	}
	return f, nil
}

// Get returns a top-level unit's value.
func (f *FPDU) Get(code byte) ([]byte, bool) {
	for _, p := range f.Params {
		if p.Code == code {
			return p.Value, true
		}
	}
	return nil, false
}

// Group returns the members of a parameter group.
func (f *FPDU) Group(code byte) ([]Param, error) {
	v, ok := f.Get(code)
	if !ok {
		return nil, nil
	}
	return ParseParams(v)
}

// Lookup finds a unit in a list.
func Lookup(params []Param, code byte) ([]byte, bool) {
	for _, p := range params {
		if p.Code == code {
			return p.Value, true
		}
	}
	return nil, false
}

// Num decodes an unsigned big-endian number of 1 to 8 bytes.
func Num(v []byte) (uint64, bool) {
	if len(v) < 1 || len(v) > 8 {
		return 0, false
	}
	var n uint64
	for _, c := range v {
		n = n<<8 | uint64(c)
	}
	return n, true
}

// NumParam codes a number in the fewest bytes (at least one).
func NumParam(code byte, n uint64) Param {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], n)
	i := 0
	for i < 7 && b[i] == 0 {
		i++
	}
	return Param{Code: code, Value: append([]byte(nil), b[i:]...)}
}

// FixedParam codes a number in exactly width bytes.
func FixedParam(code byte, n uint64, width int) Param {
	v := make([]byte, width)
	for i := width - 1; i >= 0; i-- {
		v[i] = byte(n)
		n >>= 8
	}
	return Param{Code: code, Value: v}
}

// Diagnostic is PI 2: an error type and a reason code such as 3 318
// (coded as the type byte and the whole three-digit code in two bytes).
type Diagnostic struct {
	Type   byte
	Reason uint16
}

// Success is diagnostic 0 000.
var Success = Diagnostic{}

func (d Diagnostic) Param() Param {
	return Param{Code: PIDiagnostic, Value: []byte{d.Type, byte(d.Reason >> 8), byte(d.Reason)}}
}

func (d Diagnostic) String() string { return fmt.Sprintf("%d %03d", d.Type, d.Reason) }

// DiagnosticOf reads an element's PI 2 (absent means success).
func DiagnosticOf(f *FPDU) (Diagnostic, bool) {
	v, ok := f.Get(PIDiagnostic)
	if !ok {
		return Success, true
	}
	if len(v) != 3 {
		return Diagnostic{}, false
	}
	return Diagnostic{Type: v[0], Reason: binary.BigEndian.Uint16(v[1:])}, true
}

// Diagnostics freightctl sends (PeSIT E annex D).
var (
	DiagFileCharacteristics = Diagnostic{2, 200} // file characteristics refused
	DiagNoResources         = Diagnostic{2, 201} // resources temporarily short
	DiagFileExists          = Diagnostic{2, 204} // file already exists
	DiagQuota               = Diagnostic{2, 206} // would exceed the disk quota
	DiagRefused             = Diagnostic{2, 226} // transfer refused
	DiagSystem              = Diagnostic{2, 215} // system error
	DiagTooManyUnacked      = Diagnostic{2, 217} // too many sync points unacknowledged
	DiagArticleTooLong      = Diagnostic{2, 220} // article longer than announced
	DiagTooMuchData         = Diagnostic{2, 222} // too much data without a sync point
	DiagAbnormalEnd         = Diagnostic{2, 223} // abnormal end of transfer
	DiagUnknownServer       = Diagnostic{3, 301} // called identity unknown
	DiagUnauthorized        = Diagnostic{3, 304} // requester not authorised
	DiagNegotiation         = Diagnostic{3, 305} // negotiation failed
	DiagVersion             = Diagnostic{3, 308} // version not supported
	DiagProtocol            = Diagnostic{3, 311} // remote protocol error
	DiagUserRelease         = Diagnostic{3, 312} // release requested by the user
	DiagTimeout             = Diagnostic{3, 317} // timer expired
	DiagBadParameter        = Diagnostic{3, 318} // mandatory PI missing or invalid
	DiagCounts              = Diagnostic{3, 319} // byte or article count wrong
)

// ReadNSDU reads one network unit: a 2-byte length, then that many bytes.
func ReadNSDU(r io.Reader) ([]byte, error) {
	var h [2]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(h[:]))
	if n == 0 {
		return nil, ErrProtocol
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	return b, nil
}

// SplitNSDU splits a unit into its elements. Only data elements, DTF.END
// and SYN may share a unit (PeSIT E 4.5).
func SplitNSDU(b []byte) ([]*FPDU, error) {
	var out []*FPDU
	for len(b) > 0 {
		if len(b) < 6 {
			return nil, ErrProtocol
		}
		n := int(binary.BigEndian.Uint16(b))
		if n < 6 || n > len(b) {
			return nil, fmt.Errorf("%w: element of %d bytes in a unit of %d", ErrProtocol, n, len(b))
		}
		f, err := Decode(b[:n])
		if err != nil {
			return nil, err
		}
		out = append(out, f)
		b = b[n:]
	}
	if len(out) > 1 {
		for _, f := range out {
			if !IsData(f.Type, f.Phase) && f.Type != DTFEnd && f.Type != SYN {
				return nil, ErrProtocol
			}
		}
	}
	return out, nil
}

// WriteNSDU sends elements in one network unit.
func WriteNSDU(w io.Writer, fpdus ...*FPDU) error {
	var b bytes.Buffer
	b.Write([]byte{0, 0})
	for _, f := range fpdus {
		e, err := f.Encode()
		if err != nil {
			return err
		}
		b.Write(e)
	}
	if b.Len()-2 > MaxFPDU {
		return ErrProtocol
	}
	out := b.Bytes()
	binary.BigEndian.PutUint16(out, uint16(len(out)-2))
	_, err := w.Write(out)
	return err
}
