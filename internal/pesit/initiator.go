package pesit

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

// The requester side, write transfers: freightctl connects to a partner's
// PeSIT server, announces one file and writes it. The partner's word that
// it has the file is its acknowledgement of the end of transfer
// (ACK(TRANS.END)) with diagnostic 0 and the same byte and record counts
// freightctl announced. Anything before that point is a refusal or a
// failure the partner never confirmed; losing the connection after
// TRANS.END left freightctl but before its acknowledgement arrived leaves
// the outcome unknown (ambiguous), and only then.

// InitiatorConfig configures one requester connection.
type InitiatorConfig struct {
	RequesterID, ServerID string
	// Password is PI 5 (1 to 8 characters); the caller clears it.
	Password []byte
	// SyncIntervalKB (4..65534) and SyncWindow (1..16) are proposed; the
	// server may lower them.
	SyncIntervalKB, SyncWindow int
	// Preconnect sends the 24-byte EBCDIC pre-connection message first.
	Preconnect bool
	Timeout    time.Duration
}

// OutboundFile is the file announced in CREATE.
type OutboundFile struct {
	FileName   string
	FileType   uint16
	TransferID uint32
	Restarted  bool
	// Created is PI 51 (AAMMJJhhmmss).
	Created string
	// ArticleLength is the maximum record length (variable format).
	ArticleLength int
	Size          int64
	// Open returns the file's bytes from an offset: 0, or the checkpoint a
	// restarted transfer resumes from.
	Open func(offset int64) io.Reader
}

// Stages of a send, in order.
const (
	StageConnect  = "connect"
	StageCreate   = "create"
	StageOpen     = "open"
	StageWrite    = "write"
	StageData     = "data"
	StageTransEnd = "trans-end"
	StageConfirm  = "confirmed"
)

// SendResult reports how far a send got and what the partner said.
type SendResult struct {
	// Stage is the last stage reached; StageConfirm means ACK(TRANS.END)
	// with diagnostic 0 and matching counts arrived.
	Stage string
	// Diagnostic is the partner's refusal (RCONNECT, ACK(CREATE),
	// ACK(ORF), ACK(WRITE), ABORT or ACK(TRANS.END)), success otherwise.
	Diagnostic Diagnostic
	// Refused reports that the partner answered with a diagnostic: the
	// file was not taken.
	Refused bool
	// TransEndSent reports that TRANS.END left freightctl: if no
	// acknowledgement came, the outcome is unknown.
	TransEndSent bool
	// Bytes and Articles are the file's totals announced at TRANS.END (a
	// resumed transfer counts the part the partner already held);
	// SyncPoints is the last checkpoint the partner acknowledged.
	Bytes, Articles uint64
	SyncPoints      uint32
	// ResumedAt is the checkpoint a restarted transfer resumed after (0:
	// from the beginning) and ResumedBytes its offset.
	ResumedAt       uint32
	ResumedBytes    int64
	resumedArticles uint64
	// ServerTransferID is the partner's PI 13 in ACK(CREATE), if any.
	ServerTransferID uint32
	// Closed reports a clean CRF/DESELECT/RELEASE after confirmation.
	Closed bool
}

// ErrRefused wraps a partner diagnostic.
var ErrRefused = errors.New("PeSIT partner refused")

type requester struct {
	cfg     InitiatorConfig
	conn    net.Conn
	pending []*FPDU
	mine    byte
	theirs  byte
}

func (q *requester) read() (*FPDU, error) {
	if len(q.pending) == 0 {
		if err := q.conn.SetReadDeadline(time.Now().Add(q.cfg.Timeout)); err != nil {
			return nil, err
		}
		unit, err := ReadNSDU(q.conn)
		if err != nil {
			return nil, err
		}
		if q.pending, err = SplitNSDU(unit); err != nil {
			return nil, err
		}
	}
	f := q.pending[0]
	q.pending = q.pending[1:]
	return f, nil
}

func (q *requester) send(fs ...*FPDU) error {
	if err := q.conn.SetWriteDeadline(time.Now().Add(q.cfg.Timeout)); err != nil {
		return err
	}
	return WriteNSDU(q.conn, fs...)
}

func (q *requester) element(t byte, params ...Param) *FPDU {
	src := byte(0)
	if phaseOf(t) == PhaseConnection {
		src = q.mine
	}
	return New(t, q.theirs, src, params...)
}

// expect reads the next element: want, or ABORT (a refusal), or anything
// else (a protocol error). The element's diagnostic is returned.
func (q *requester) expect(want byte) (*FPDU, Diagnostic, error) {
	f, err := q.read()
	if err != nil {
		return nil, Diagnostic{}, err
	}
	d, ok := DiagnosticOf(f)
	if !ok {
		return nil, Diagnostic{}, ErrProtocol
	}
	if f.Type == ABORT {
		return f, d, fmt.Errorf("%w: ABORT %s", ErrRefused, d)
	}
	if f.Type != want {
		return nil, Diagnostic{}, fmt.Errorf("%w: expected %02X, got %02X", ErrProtocol, want, f.Type)
	}
	if f.Dst != q.mine {
		return nil, Diagnostic{}, fmt.Errorf("%w: element for connection %d", ErrProtocol, f.Dst)
	}
	return f, d, nil
}

func (c InitiatorConfig) valid() bool {
	return c.RequesterID != "" && len(c.RequesterID) <= 24 && c.ServerID != "" && len(c.ServerID) <= 24 &&
		len(c.Password) >= 1 && len(c.Password) <= 8 && c.SyncIntervalKB >= 4 && c.SyncIntervalKB <= 65534 &&
		c.SyncWindow >= 1 && c.SyncWindow <= 16 && c.Timeout > 0
}

// Send runs one requester connection that writes one file.
func Send(ctx context.Context, conn net.Conn, cfg InitiatorConfig, file OutboundFile) (*SendResult, error) {
	if !cfg.valid() || file.FileName == "" || len(file.FileName) > 76 || file.TransferID == 0 || file.TransferID > 1<<24-1 ||
		file.ArticleLength < 1 || file.ArticleLength > 65535-8 || file.Size < 1 || len(file.Created) != 12 {
		return nil, errors.New("invalid PeSIT send")
	}
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Now()) })
	defer stop()
	q := &requester{cfg: cfg, conn: conn, mine: 1}
	r := &SendResult{Stage: StageConnect}
	refused := func(d Diagnostic, err error) (*SendResult, error) {
		r.Diagnostic, r.Refused = d, true
		return r, fmt.Errorf("%w at %s: %s (%v)", ErrRefused, r.Stage, d, err)
	}

	if cfg.Preconnect {
		pre, ok := PreconnectMessage(cfg.RequesterID, "")
		if !ok {
			pre, _ = PreconnectMessage("", "")
		}
		if err := q.conn.SetWriteDeadline(time.Now().Add(cfg.Timeout)); err != nil {
			return r, err
		}
		if err := WriteUnit(conn, pre); err != nil {
			return r, err
		}
		if err := q.conn.SetReadDeadline(time.Now().Add(cfg.Timeout)); err != nil {
			return r, err
		}
		answer, err := ReadNSDU(conn)
		if err != nil {
			return r, err
		}
		if string(answer) != string(PreconnectAnswer(true)) {
			return refused(DiagUnauthorized, errors.New("pre-connection refused"))
		}
	}
	interval := cfg.SyncIntervalKB
	connect := []Param{
		{Code: PIRequester, Value: []byte(cfg.RequesterID)}, {Code: PIServer, Value: []byte(cfg.ServerID)},
		{Code: PIAccessControl, Value: cfg.Password}, NumParam(PIVersion, Version2),
		{Code: PISyncOptions, Value: []byte{byte(interval >> 8), byte(interval), byte(cfg.SyncWindow)}},
		NumParam(PIAccessType, 0), NumParam(PIResync, 0),
	}
	if err := q.send(&FPDU{Phase: PhaseConnection, Type: CONNECT, Src: q.mine, Params: connect}); err != nil {
		return r, err
	}
	f, err := q.read()
	if err != nil {
		return r, err
	}
	d, _ := DiagnosticOf(f)
	switch {
	case f.Type == RCONNECT || f.Type == ABORT:
		return refused(d, errors.New("connection refused"))
	case f.Type != ACONNECT || f.Dst != q.mine:
		// The server's own id (f.Src) should be nonzero (PeSIT E 4.7.1), but
		// stock Waarp Gateway sometimes answers 0; it is only echoed back.
		return r, fmt.Errorf("%w: answer to CONNECT is %02X for connection %d from %d", ErrProtocol, f.Type, f.Dst, f.Src)
	}
	q.theirs = f.Src
	if v, ok := f.Get(PIVersion); ok && (len(v) != 1 || v[0] != Version2) {
		return r, fmt.Errorf("%w: partner version %x", ErrProtocol, v)
	}
	window := cfg.SyncWindow
	if v, ok := f.Get(PISyncOptions); ok {
		if len(v) != 3 {
			return r, fmt.Errorf("%w: checkpoint options %x", ErrProtocol, v)
		}
		agreed := int(v[0])<<8 | int(v[1])
		switch {
		case agreed == 0:
			interval = 0
		case agreed != 0xFFFF && agreed < interval:
			interval = agreed
		}
		if int(v[2]) < window {
			window = int(v[2])
		}
	}
	if interval > 0 && window < 1 {
		window = 1
	}

	r.Stage = StageCreate
	id, _ := EncodeParams([]Param{
		{Code: PIRequester, Value: []byte(cfg.RequesterID)}, {Code: PIServer, Value: []byte(cfg.ServerID)},
		NumParam(PIFileType, uint64(file.FileType)), {Code: PIFileName, Value: []byte(file.FileName)},
	})
	logical, _ := EncodeParams([]Param{{Code: PIArticleFormat, Value: []byte{0x80}}, NumParam(PIArticleLength, uint64(file.ArticleLength))})
	physical, _ := EncodeParams([]Param{NumParam(PIReservationUnit, 0), NumParam(PIReservationMax, uint64((file.Size+1023)/1024))})
	history, _ := EncodeParams([]Param{{Code: PICreated, Value: []byte(file.Created)}})
	restarted := uint64(0)
	if file.Restarted {
		restarted = 1
	}
	create := []Param{
		{Code: PGIFileID, Value: id}, NumParam(PITransferID, uint64(file.TransferID)), NumParam(PIRestarted, restarted),
		NumParam(PIDataCode, 2), NumParam(PIPriority, 1), FixedParam(PIMaxEntity, MaxFPDU, 2),
		{Code: PGILogical, Value: logical}, {Code: PGIPhysical, Value: physical}, {Code: PGIHistory, Value: history},
	}
	if err = q.send(q.element(CREATE, create...)); err != nil {
		return r, err
	}
	f, d, err = q.expect(AckCreate)
	if err != nil {
		if f != nil {
			return refused(d, err)
		}
		return r, err
	}
	if d != Success {
		return refused(d, errors.New("file refused"))
	}
	entity := MaxFPDU
	if v, ok := f.Get(PIMaxEntity); ok {
		n, ok := Num(v)
		if !ok || n < 64 {
			return r, fmt.Errorf("%w: entity size %x", ErrProtocol, v)
		}
		if int(n) < entity {
			entity = int(n)
		}
	}
	if v, ok := f.Get(PITransferID); ok {
		if n, ok := Num(v); ok {
			r.ServerTransferID = uint32(n)
		}
	}

	r.Stage = StageOpen
	if err = q.send(q.element(ORF)); err != nil {
		return r, err
	}
	if f, d, err = q.expect(AckORF); err != nil || d != Success {
		if err == nil || f != nil {
			return refused(d, err)
		}
		return r, err
	}
	r.Stage = StageWrite
	if err = q.send(q.element(WRITE)); err != nil {
		return r, err
	}
	if f, d, err = q.expect(AckWrite); err != nil || d != Success {
		if err == nil || f != nil {
			return refused(d, err)
		}
		return r, err
	}
	var start uint32
	if v, ok := f.Get(PIRestartPoint); ok {
		n, ok := Num(v)
		// freightctl puts checkpoint n exactly n intervals into the file, so
		// a restarted transfer can resume right after it.
		if !ok || n > 0 && (!file.Restarted || interval == 0 || n > 1<<24 || int64(n)*int64(interval)*1024 >= file.Size) {
			return refused(DiagNegotiation, fmt.Errorf("partner asked to resume at checkpoint %d", n))
		}
		start = uint32(n)
	}

	r.Stage = StageData
	if err = q.data(file, entity, interval, window, r, start); err != nil {
		return r, err
	}
	if err = q.send(q.element(DTFEnd, Success.Param())); err != nil {
		return r, err
	}
	r.Stage = StageTransEnd
	// After a restart, count as stock Waarp Gateway does: all the file's
	// bytes, and the records this connection sent (PeSIT E does not say);
	// the partner's echo may use either reading of each count.
	sent := [2]uint64{r.Bytes, r.Articles - r.resumedArticles}
	if err = q.send(q.element(TransEnd, NumParam(PIByteCount, sent[0]), NumParam(PIArticleCount, sent[1]))); err != nil {
		// It may have left: from here the outcome is unknown.
		r.TransEndSent = true
		return r, err
	}
	r.TransEndSent = true
	f, d, err = q.expect(AckTransEn)
	if err != nil {
		if f != nil {
			return refused(d, err)
		}
		return r, err
	}
	if d != Success {
		return refused(d, errors.New("end of transfer refused"))
	}
	for i, c := range []struct {
		code byte
		n    uint64
	}{{PIByteCount, r.Bytes}, {PIArticleCount, r.Articles}} {
		if v, ok := f.Get(c.code); ok {
			if n, ok := Num(v); !ok || n != c.n && n != sent[i] {
				// The partner confirmed different counts: not this file.
				return r, fmt.Errorf("%w: partner confirmed %d for %d", ErrProtocol, n, c.n)
			}
		}
	}
	r.Stage = StageConfirm
	// The outcome is decided; closing is a courtesy.
	if q.send(q.element(CRF, Success.Param())) == nil {
		if _, d, err := q.expect(AckCRF); err == nil && d == Success && q.send(q.element(DESELECT, Success.Param())) == nil {
			if _, d, err := q.expect(AckDeselct); err == nil && d == Success &&
				q.send(&FPDU{Phase: PhaseConnection, Type: RELEASE, Dst: q.theirs, Src: q.mine, Params: []Param{Success.Param()}}) == nil {
				if f, err := q.read(); err == nil && f.Type == RELCONF {
					r.Closed = true
				}
			}
		}
	}
	return r, nil
}

// data sends the file as variable-length records packed into
// multi-record DTF elements, with a checkpoint every interval kilobytes
// (records never straddle one) and at most window unacknowledged.
func (q *requester) data(file OutboundFile, entity, interval, window int, r *SendResult, start uint32) error {
	if file.ArticleLength > entity-8 {
		// Records stay whole inside one element: shorter records fit the
		// partner's smaller entity size (the format is variable).
		file.ArticleLength = entity - 8
	}
	buf := make([]byte, file.ArticleLength)
	var pending [][]byte
	size := 6
	var unacked, next uint32 = 0, 1
	var sinceSync int
	limit := interval * 1024
	var sent int64
	if start > 0 {
		// The partner holds the first start intervals: each was sent as
		// whole records cut at the interval boundary.
		per := (limit + file.ArticleLength - 1) / file.ArticleLength
		sent = int64(start) * int64(limit)
		r.Bytes, r.Articles, r.ResumedAt, r.ResumedBytes, r.SyncPoints = uint64(sent), uint64(start)*uint64(per), start, sent, start
		r.resumedArticles = r.Articles
		next = start + 1
	}
	data := file.Open(sent)
	flush := func() error {
		if len(pending) == 0 {
			return nil
		}
		el := &FPDU{Phase: PhaseData, Type: DTF, Dst: q.theirs}
		if len(pending) == 1 {
			el.Data = pending[0]
		} else {
			el.Src = byte(len(pending))
			for _, a := range pending {
				el.Data = append(el.Data, byte(len(a)>>8), byte(len(a)))
				el.Data = append(el.Data, a...)
			}
		}
		pending, size = pending[:0], 6
		return q.send(el)
	}
	awaitAck := func() error {
		f, d, err := q.expect(AckSyn)
		if err != nil {
			if f != nil {
				r.Diagnostic, r.Refused = d, true
			}
			return err
		}
		v, _ := f.Get(PISyncNumber)
		if n, ok := Num(v); !ok || n != uint64(next-unacked) {
			return fmt.Errorf("%w: checkpoint %d acknowledged out of order", ErrProtocol, n)
		}
		unacked--
		r.SyncPoints++
		return nil
	}
	for sent < file.Size {
		want := file.ArticleLength
		if limit > 0 && limit-sinceSync < want {
			want = limit - sinceSync
		}
		if remaining := file.Size - sent; int64(want) > remaining {
			want = int(remaining)
		}
		if _, err := io.ReadFull(data, buf[:want]); err != nil {
			return fmt.Errorf("reading the source: %w", err)
		}
		article := append([]byte(nil), buf[:want]...)
		// A multi-record element holds at most 255 records within the
		// negotiated entity size.
		if size+2+want > entity || len(pending) == 255 {
			if err := flush(); err != nil {
				return err
			}
		}
		pending, size = append(pending, article), size+2+want
		sent += int64(want)
		r.Bytes += uint64(want)
		r.Articles++
		sinceSync += want
		if limit > 0 && sinceSync == limit && sent < file.Size {
			if err := flush(); err != nil {
				return err
			}
			if err := q.send(q.element(SYN, NumParam(PISyncNumber, uint64(next)))); err != nil {
				return err
			}
			next++
			unacked++
			sinceSync = 0
			for int(unacked) >= window {
				if err := awaitAck(); err != nil {
					return err
				}
			}
		}
	}
	if err := flush(); err != nil {
		return err
	}
	for unacked > 0 {
		if err := awaitAck(); err != nil {
			return err
		}
	}
	return nil
}
