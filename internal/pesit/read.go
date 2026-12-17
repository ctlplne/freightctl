package pesit

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// Read transfers, requester side (PeSIT E "Lecture" functional unit): the
// requester asks the server for a file by name (SELECT), opens it (ORF)
// and reads it (READ); the server sends its records with checkpoints that
// the requester acknowledges (ACK(SYN)) and ends with DTF.END. The
// requester then states how many bytes and records it received
// (TRANS.END) and the server confirms its own counts (ACK(TRANS.END)).
//
// Like collecting a registered parcel at the partner's counter: freightctl
// signs for it only once it is on its own shelf. The file is accepted
// durably (Transfer.End) after DTF.END and before TRANS.END, so the server
// never hears "complete" for bytes freightctl has not kept.

// ReadRequest names the file to read.
type ReadRequest struct {
	FileName string
	FileType uint16
	// TransferID is 0 for a new read (the server chooses one).
	TransferID uint32
}

// ReadSink decides on the file the server announces (ACK(SELECT)) and
// takes its records. A *Refusal refuses it before any data.
type ReadSink interface {
	Begin(ctx context.Context, a Announcement) (Transfer, error)
}

// ReadResult reports how far a read got.
type ReadResult struct {
	Stage      string
	Diagnostic Diagnostic
	// Refused: the server or this requester refused the file before data.
	Refused bool
	// Announced is what ACK(SELECT) said about the file.
	Announced Announcement
	Bytes     uint64
	Articles  uint64
	// Accepted: the file was accepted durably (before TRANS.END).
	Accepted bool
	// Confirmed: the server's ACK(TRANS.END) 0 with the same counts.
	Confirmed bool
	Closed    bool
}

// Read runs one requester connection that reads one file.
func Read(ctx context.Context, conn net.Conn, cfg InitiatorConfig, req ReadRequest, sink ReadSink) (*ReadResult, error) {
	if !cfg.valid() || req.FileName == "" || len(req.FileName) > 76 || req.TransferID > 1<<24-1 || sink == nil {
		return nil, errors.New("invalid PeSIT read")
	}
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Now()) })
	defer stop()
	q := &requester{cfg: cfg, conn: conn, mine: 1}
	r := &ReadResult{Stage: StageConnect}
	refused := func(d Diagnostic, err error) (*ReadResult, error) {
		r.Diagnostic, r.Refused = d, true
		return r, fmt.Errorf("%w at %s: %s (%v)", ErrRefused, r.Stage, d, err)
	}
	if cfg.Preconnect {
		pre, _ := PreconnectMessage("", "")
		if err := WriteUnit(conn, pre); err != nil {
			return r, err
		}
		if err := conn.SetReadDeadline(time.Now().Add(cfg.Timeout)); err != nil {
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
		NumParam(PIAccessType, 1), NumParam(PIResync, 0),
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
		// A server id of 0 is tolerated, as in Send.
		return r, fmt.Errorf("%w: answer to CONNECT is %02X", ErrProtocol, f.Type)
	}
	q.theirs = f.Src
	window := cfg.SyncWindow
	if v, ok := f.Get(PISyncOptions); ok && len(v) == 3 {
		agreed := int(v[0])<<8 | int(v[1])
		if agreed == 0 {
			interval = 0
		} else if agreed != 0xFFFF && agreed < interval {
			interval = agreed
		}
		if int(v[2]) < window && v[2] > 0 {
			window = int(v[2])
		}
	}
	release := func() {
		if q.send(&FPDU{Phase: PhaseConnection, Type: RELEASE, Dst: q.theirs, Src: q.mine, Params: []Param{Success.Param()}}) == nil {
			if f, err := q.read(); err == nil && f.Type == RELCONF {
				r.Closed = true
			}
		}
	}

	r.Stage = StageCreate
	id, _ := EncodeParams([]Param{
		{Code: PIRequester, Value: []byte(cfg.RequesterID)}, {Code: PIServer, Value: []byte(cfg.ServerID)},
		NumParam(PIFileType, uint64(req.FileType)), {Code: PIFileName, Value: []byte(req.FileName)},
	})
	if err = q.send(q.element(SELECT, Param{Code: PGIFileID, Value: id}, NumParam(PITransferID, uint64(req.TransferID)),
		NumParam(PIRestarted, 0), NumParam(PIPriority, 1), FixedParam(PIMaxEntity, MaxFPDU, 2))); err != nil {
		return r, err
	}
	f, d, err = q.expect(AckSelect)
	if err != nil {
		if f != nil {
			return refused(d, err)
		}
		return r, err
	}
	if d != Success {
		release()
		return refused(d, errors.New("file refused"))
	}
	// ACK(SELECT) describes the file as CREATE does.
	announce := &session{cfg: ResponderConfig{ServerID: cfg.ServerID}, mine: q.mine, reading: true}
	a, bad := announce.announcement(f, cfg.RequesterID)
	if bad != nil {
		var units []string
		for _, p := range f.Params {
			units = append(units, fmt.Sprintf("%d=%x", p.Code, p.Value))
		}
		return r, fmt.Errorf("%w: the server's description of the file is invalid (%s): %s", ErrProtocol, bad, strings.Join(units, " "))
	}
	a.SyncIntervalKB, a.SyncWindow = interval, window
	r.Announced = a
	transfer, err := sink.Begin(ctx, a)
	if err != nil {
		var refusal *Refusal
		if !errors.As(err, &refusal) {
			refusal = &Refusal{Diagnostic: DiagSystem}
		}
		if q.send(q.element(DESELECT, refusal.Diagnostic.Param())) == nil {
			q.expect(AckDeselct)
		}
		release()
		r.Diagnostic, r.Refused = refusal.Diagnostic, true
		return r, fmt.Errorf("%w: this requester refused the file (%s)", ErrRefused, refusal.Diagnostic)
	}
	done := false
	defer func() {
		if !done {
			transfer.Abort()
		}
	}()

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
	if err = q.send(q.element(READ, NumParam(PIRestartPoint, 0))); err != nil {
		return r, err
	}
	if f, d, err = q.expect(AckRead); err != nil || d != Success {
		if err == nil || f != nil {
			return refused(d, err)
		}
		return r, err
	}

	r.Stage = StageData
	// The data phase is the responder's, with the roles of the records
	// reversed: this side receives and acknowledges checkpoints.
	data := &session{cfg: ResponderConfig{Timeout: cfg.Timeout, MaxArticles: 1 << 32, Restart: false}, conn: conn,
		pending: q.pending, mine: q.mine, theirs: q.theirs, reading: true}
	ok, err := data.receive(ctx, a, transfer, [3]uint64{})
	q.pending = data.pending
	if err != nil {
		return r, err
	}
	if !ok {
		return r, fmt.Errorf("%w: the server interrupted the transfer", ErrRefused)
	}
	r.Bytes, r.Articles = data.endBytes, data.endArticles
	// Keep the file before saying "complete".
	if err = transfer.End(ctx, r.Bytes, r.Articles); err != nil {
		done = true
		q.send(&FPDU{Phase: PhaseConnection, Type: ABORT, Dst: q.theirs, Src: q.mine, Params: []Param{DiagSystem.Param()}})
		return r, fmt.Errorf("the file could not be kept: %w", err)
	}
	done, r.Accepted = true, true

	r.Stage = StageTransEnd
	if err = q.send(q.element(TransEnd, NumParam(PIByteCount, r.Bytes), NumParam(PIArticleCount, r.Articles))); err != nil {
		return r, err
	}
	f, d, err = q.expect(AckTransEn)
	if err != nil {
		if f != nil {
			r.Diagnostic = d
		}
		return r, err
	}
	r.Diagnostic = d
	confirmed := d == Success
	for _, c := range []struct {
		code byte
		n    uint64
	}{{PIByteCount, r.Bytes}, {PIArticleCount, r.Articles}} {
		if v, ok := f.Get(c.code); ok {
			if n, ok := Num(v); !ok || n != c.n {
				confirmed = false
			}
		}
	}
	r.Confirmed = confirmed
	if !confirmed {
		return r, fmt.Errorf("%w: the server did not confirm the counts (%s)", ErrRefused, d)
	}
	r.Stage = StageConfirm
	if q.send(q.element(CRF, Success.Param())) == nil {
		if _, d, err := q.expect(AckCRF); err == nil && d == Success && q.send(q.element(DESELECT, Success.Param())) == nil {
			if _, d, err := q.expect(AckDeselct); err == nil && d == Success {
				release()
			}
		}
	}
	return r, nil
}
