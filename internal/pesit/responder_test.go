package pesit

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

// Captured from stock Waarp Gateway 0.18.0 as requester (2026-12-17):
// CONNECT from "FREIGHTC" to "srv" with password "sesame12", version 2,
// sync every 64 KB with a window of 2, mixed access, resync allowed; and
// the CREATE for "default/sample.bin" (binary, variable 4096-byte
// articles, 196 KB reserved).
const (
	waarpConnect = "002d4020005f0308465245494748544304037372760508736573616d6531320601020703004002160102170101"
	waarpCreate  = "004ac011310009170b01000c1264656661756c742f73616d706c652e62696e0d01021001021101011902ffff1e071f01802002100028032a01c4320e330c323631323137313333323536"
)

func TestDecodesWaarpConnectAndCreate(t *testing.T) {
	raw, _ := hex.DecodeString(waarpConnect)
	f, err := Decode(raw)
	if err != nil || f.Type != CONNECT || f.Src != 0x5f || f.Dst != 0 {
		t.Fatalf("connect: %+v %v", f, err)
	}
	if v, _ := f.Get(PIRequester); string(v) != "FREIGHTC" {
		t.Fatalf("requester %q", v)
	}
	if v, _ := f.Get(PISyncOptions); !bytes.Equal(v, []byte{0, 0x40, 2}) {
		t.Fatalf("sync %x", v)
	}
	again, err := f.Encode()
	if err != nil || !bytes.Equal(again, raw) {
		t.Fatalf("re-encoding differs: %x", again)
	}
	raw, _ = hex.DecodeString(waarpCreate)
	if f, err = Decode(raw); err != nil || f.Type != CREATE {
		t.Fatalf("create: %v", err)
	}
	s := &session{cfg: ResponderConfig{ServerID: "srv"}, mine: 0x31}
	a, d := s.announcement(f, "FREIGHTC")
	if d != nil || a.FileName != "default/sample.bin" || a.TransferID != 2 || a.DataCode != 2 || a.ArticleFormat != 0x80 ||
		a.ArticleLength != 4096 || a.Reservation != 196 || a.Created != "261217133256" || a.MaxEntity != 65535 {
		t.Fatalf("announcement: %+v %v", a, d)
	}
}

func TestParamsRefuseRepeatsAndZeroLengths(t *testing.T) {
	for _, b := range [][]byte{{3, 1, 'a', 3, 1, 'b'}, {3, 0}, {3, 5, 'a'}, {3, 0xff, 0, 3, 'a', 'b', 'c'}} {
		if _, err := ParseParams(b); err == nil {
			t.Errorf("accepted %x", b)
		}
	}
	long := bytes.Repeat([]byte{'x'}, 300)
	enc, err := EncodeParams([]Param{{Code: PIMessage, Value: long}})
	if err != nil || enc[1] != 0xff || len(enc) != 304 {
		t.Fatalf("long unit: %v %x", err, enc[:4])
	}
	if _, err = EncodeParams([]Param{{Code: 5, Value: []byte{1}}, {Code: 4, Value: []byte{1}}}); err == nil {
		t.Fatal("out-of-order units encoded")
	}
}

type memTransfer struct {
	data     bytes.Buffer
	articles int
	synced   []uint32
	ended    bool
	aborted  bool
	endErr   error
}

func (m *memTransfer) Write(a []byte) error { m.articles++; m.data.Write(a); return nil }
func (m *memTransfer) Sync(p uint32, _ uint64) error {
	m.synced = append(m.synced, p)
	return nil
}
func (m *memTransfer) End(context.Context, uint64, uint64) error {
	if m.endErr != nil {
		return m.endErr
	}
	m.ended = true
	return nil
}
func (m *memTransfer) Abort() { m.aborted = true }

type memReceiver struct {
	got []Announcement
	t   []*memTransfer
}

func (r *memReceiver) Create(_ context.Context, a Announcement) (Transfer, error) {
	if a.FileName == "refuse.bin" {
		return nil, &Refusal{Diagnostic: DiagFileExists}
	}
	r.got = append(r.got, a)
	t := &memTransfer{}
	r.t = append(r.t, t)
	return t, nil
}

func testConfig(r Receiver) ResponderConfig {
	return ResponderConfig{
		ServerID: "srv", MaxEntity: 65535, SyncIntervalKB: 64, SyncWindow: 2, Timeout: 5 * time.Second, Idle: 5 * time.Second, MaxArticles: 1 << 20,
		Partners: func(requester string) (*ResponderPartner, bool) {
			if requester != "FREIGHTC" {
				return nil, false
			}
			return &ResponderPartner{Password: func(p []byte) bool { return string(p) == "sesame12" }, Receiver: r}, true
		},
	}
}

type scripted struct {
	t    *testing.T
	conn net.Conn
}

func (q *scripted) send(f ...*FPDU) {
	q.t.Helper()
	if err := WriteNSDU(q.conn, f...); err != nil {
		q.t.Fatal(err)
	}
}

func (q *scripted) expect(typ byte, diag Diagnostic) *FPDU {
	q.t.Helper()
	q.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	unit, err := ReadNSDU(q.conn)
	if err != nil {
		q.t.Fatalf("waiting for %02X: %v", typ, err)
	}
	fs, err := SplitNSDU(unit)
	if err != nil || len(fs) != 1 || fs[0].Type != typ {
		q.t.Fatalf("want %02X, got %x (%v)", typ, unit, err)
	}
	if d, _ := DiagnosticOf(fs[0]); d != diag {
		q.t.Fatalf("%02X diagnostic %s, want %s", typ, d, diag)
	}
	return fs[0]
}

func start(t *testing.T, r Receiver) (*scripted, chan error) {
	server, client := net.Pipe()
	done := make(chan error, 1)
	go func(server net.Conn) { done <- Serve(context.Background(), server, testConfig(r)); server.Close() }(server)
	t.Cleanup(func() { client.Close() })
	return &scripted{t: t, conn: client}, done
}

func connect(q *scripted, password string) *FPDU {
	raw, _ := hex.DecodeString(waarpConnect)
	f, _ := Decode(raw)
	for i := range f.Params {
		if f.Params[i].Code == PIAccessControl {
			f.Params[i].Value = []byte(password)
		}
	}
	pre, _ := PreconnectMessage("", "")
	if err := WriteUnit(q.conn, pre); err != nil {
		q.t.Fatal(err)
	}
	q.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	ack, err := ReadNSDU(q.conn)
	if err != nil || !bytes.Equal(ack, PreconnectAnswer(true)) {
		q.t.Fatalf("pre-connection answer %x %v", ack, err)
	}
	q.send(f)
	return f
}

func TestResponderReceivesAFileWithSyncPointsAndCounts(t *testing.T) {
	r := &memReceiver{}
	q, done := start(t, r)
	connect(q, "sesame12")
	ac := q.expect(ACONNECT, Success)
	if ac.Dst != 0x5f || ac.Src != 1 {
		t.Fatalf("ACONNECT ids %x %x", ac.Dst, ac.Src)
	}
	if v, _ := ac.Get(PIResync); !bytes.Equal(v, []byte{0}) {
		t.Fatalf("resync offered: %x", v)
	}
	raw, _ := hex.DecodeString(waarpCreate)
	create, _ := Decode(raw)
	create.Dst = 1
	q.send(create)
	q.expect(AckCreate, Success)
	q.send(New(ORF, 1, 0))
	q.expect(AckORF, Success)
	q.send(New(WRITE, 1, 0))
	if v, _ := q.expect(AckWrite, Success).Get(PIRestartPoint); !bytes.Equal(v, []byte{0}) {
		t.Fatalf("restart point %x", v)
	}
	// Three articles in one multi-article DTF, a SYN, then a segmented
	// article and a mono-article DTF.
	a1, a2, a3 := bytes.Repeat([]byte{1}, 4096), bytes.Repeat([]byte{2}, 10), bytes.Repeat([]byte{3}, 4096)
	var multi []byte
	for _, a := range [][]byte{a1, a2, a3} {
		multi = append(multi, byte(len(a)>>8), byte(len(a)))
		multi = append(multi, a...)
	}
	q.send(&FPDU{Phase: PhaseData, Type: DTF, Dst: 1, Src: 3, Data: multi}, New(SYN, 1, 0, NumParam(PISyncNumber, 1)))
	if v, _ := q.expect(AckSyn, Success).Get(PISyncNumber); !bytes.Equal(v, []byte{1}) {
		t.Fatalf("ACK(SYN) %x", v)
	}
	q.send(&FPDU{Phase: PhaseData, Type: DTFDA, Dst: 1, Data: []byte("seg")}, &FPDU{Phase: PhaseData, Type: DTFFA, Dst: 1, Data: []byte("ment")},
		&FPDU{Phase: PhaseData, Type: DTF, Dst: 1, Data: []byte("tail")}, New(DTFEnd, 1, 0, Success.Param()))
	total := uint64(4096 + 10 + 4096 + 7 + 4)
	q.send(New(TransEnd, 1, 0, NumParam(PIByteCount, total), NumParam(PIArticleCount, 5)))
	end := q.expect(AckTransEn, Success)
	if v, _ := end.Get(PIByteCount); !bytes.Equal(v, NumParam(0, total).Value) {
		t.Fatalf("echoed count %x", v)
	}
	q.send(New(CRF, 1, 0, Success.Param()))
	q.expect(AckCRF, Success)
	q.send(New(DESELECT, 1, 0, Success.Param()))
	q.expect(AckDeselct, Success)
	q.send(New(RELEASE, 1, 0x5f, Success.Param()))
	q.expect(RELCONF, Success)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	m := r.t[0]
	want := append(append(append(append(append([]byte{}, a1...), a2...), a3...), []byte("segment")...), []byte("tail")...)
	if !m.ended || m.aborted || m.articles != 5 || !bytes.Equal(m.data.Bytes(), want) || len(m.synced) != 1 {
		t.Fatalf("transfer: ended %v aborted %v articles %d synced %v", m.ended, m.aborted, m.articles, m.synced)
	}
}

func TestResponderRefusals(t *testing.T) {
	// A wrong password is refused at connection.
	q, done := start(t, &memReceiver{})
	connect(q, "wrongpwd")
	q.expect(RCONNECT, DiagUnauthorized)
	if err := <-done; err == nil {
		t.Fatal("a refused connection reported success")
	}

	// Counts that disagree refuse the file at TRANS.END; the transfer is
	// discarded, the connection goes on.
	r := &memReceiver{}
	q, done = start(t, r)
	connect(q, "sesame12")
	q.expect(ACONNECT, Success)
	raw, _ := hex.DecodeString(waarpCreate)
	create, _ := Decode(raw)
	create.Dst = 1
	q.send(create)
	q.expect(AckCreate, Success)
	q.send(New(ORF, 1, 0))
	q.expect(AckORF, Success)
	q.send(New(WRITE, 1, 0))
	q.expect(AckWrite, Success)
	q.send(&FPDU{Phase: PhaseData, Type: DTF, Dst: 1, Data: []byte("abc")}, New(DTFEnd, 1, 0, Success.Param()))
	q.send(New(TransEnd, 1, 0, NumParam(PIByteCount, 4), NumParam(PIArticleCount, 1)))
	q.expect(AckTransEn, DiagCounts)
	q.send(New(CRF, 1, 0, Success.Param()))
	q.expect(AckCRF, Success)
	q.send(New(DESELECT, 1, 0, Success.Param()))
	q.expect(AckDeselct, Success)
	// A file the receiver refuses is answered in ACK(CREATE).
	refused, _ := Decode(raw)
	refused.Dst = 1
	for i := range refused.Params {
		if refused.Params[i].Code == PGIFileID {
			refused.Params[i].Value, _ = EncodeParams([]Param{{Code: PIFileType, Value: []byte{0}}, {Code: PIFileName, Value: []byte("refuse.bin")}})
		}
	}
	q.send(refused)
	q.expect(AckCreate, DiagFileExists)
	// An article longer than announced aborts the connection.
	q.send(create)
	q.expect(AckCreate, Success)
	q.send(New(ORF, 1, 0))
	q.expect(AckORF, Success)
	q.send(New(WRITE, 1, 0))
	q.expect(AckWrite, Success)
	q.send(&FPDU{Phase: PhaseData, Type: DTF, Dst: 1, Data: bytes.Repeat([]byte{9}, 4097)})
	q.expect(ABORT, DiagArticleTooLong)
	if err := <-done; !errors.Is(err, ErrAborted) {
		t.Fatalf("abort: %v", err)
	}
	if !r.t[0].aborted || r.t[0].ended || !r.t[1].aborted {
		t.Fatal("refused transfers were not discarded")
	}
}

func TestPreconnectMessageIsEBCDIC(t *testing.T) {
	m, ok := PreconnectMessage("", "")
	if !ok || hex.EncodeToString(m) != "d7c5e2c9e3404040404040404040404040404040404040404040"[:48] {
		t.Fatalf("%x", m)
	}
	if hex.EncodeToString(PreconnectAnswer(true)) != "c1c3d2f0" {
		t.Fatal("ACK0")
	}
}

func TestInitiatorWritesToResponder(t *testing.T) {
	r := &memReceiver{}
	server, client := tcpPair(t)
	done := make(chan error, 1)
	go func(server net.Conn) { done <- Serve(context.Background(), server, testConfig(r)); server.Close() }(server)
	defer client.Close()
	data := bytes.Repeat([]byte("0123456789abcdef"), 300*1024/16+7)
	cfg := InitiatorConfig{RequesterID: "FREIGHTC", ServerID: "srv", Password: []byte("sesame12"), SyncIntervalKB: 64, SyncWindow: 2, Preconnect: true, Timeout: 5 * time.Second}
	res, err := Send(context.Background(), client, cfg, OutboundFile{FileName: "out.bin", TransferID: 42, Created: "261217120000",
		ArticleLength: 4096, Size: int64(len(data)), Open: func(o int64) io.Reader { return bytes.NewReader(data[o:]) }})
	if err != nil || res.Stage != StageConfirm || !res.Closed || res.Bytes != uint64(len(data)) || res.SyncPoints != 4 {
		t.Fatalf("send: %+v %v", res, err)
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
	m := r.t[0]
	if !m.ended || !bytes.Equal(m.data.Bytes(), data) || uint64(m.articles) != res.Articles || len(m.synced) != 4 ||
		r.got[0].TransferID != 42 || r.got[0].FileName != "out.bin" || r.got[0].Created != "261217120000" {
		t.Fatalf("received: ended %v articles %d synced %v %+v", m.ended, m.articles, m.synced, r.got[0])
	}

	// Refusals are reported with the stage and diagnostic, before data.
	server, client = tcpPair(t)
	go func(server net.Conn) { done <- Serve(context.Background(), server, testConfig(r)); server.Close() }(server)
	res, err = Send(context.Background(), client, cfg, OutboundFile{FileName: "refuse.bin", TransferID: 43, Created: "261217120000",
		ArticleLength: 4096, Size: 10, Open: func(int64) io.Reader { return bytes.NewReader(make([]byte, 10)) }})
	client.Close()
	if !errors.Is(err, ErrRefused) || !res.Refused || res.Stage != StageCreate || res.Diagnostic != DiagFileExists || res.TransEndSent {
		t.Fatalf("refused create: %+v %v", res, err)
	}
	<-done
	server, client = tcpPair(t)
	go func(server net.Conn) { done <- Serve(context.Background(), server, testConfig(r)); server.Close() }(server)
	bad := cfg
	bad.Password = []byte("nope")
	res, err = Send(context.Background(), client, bad, OutboundFile{FileName: "x.bin", TransferID: 44, Created: "261217120000",
		ArticleLength: 4096, Size: 10, Open: func(int64) io.Reader { return bytes.NewReader(make([]byte, 10)) }})
	client.Close()
	if !res.Refused || res.Stage != StageConnect || res.Diagnostic != DiagUnauthorized {
		t.Fatalf("wrong password: %+v %v", res, err)
	}
	<-done
}

// tcpPair is a loopback TCP connection: unlike net.Pipe it buffers, as a
// real network does, so acknowledgements and data can cross.
func tcpPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	client, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	server, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	return server, client
}

// A scripted server asks a restarted transfer to resume after checkpoint
// 2: the requester continues from byte 2*64 KiB, numbers checkpoints from
// 3 and announces the whole file's counts at TRANS.END.
func TestInitiatorResumesAfterTheServersCheckpoint(t *testing.T) {
	server, client := tcpPair(t)
	defer client.Close()
	data := bytes.Repeat([]byte("resume-me-please"), 260*1024/16)
	type seen struct {
		bytes    []byte
		syns     []uint64
		counts   [2]uint64
		restarts []byte
	}
	got := make(chan seen, 1)
	go func() {
		defer server.Close()
		var s seen
		read := func() *FPDU {
			unit, err := ReadNSDU(server)
			if err != nil {
				return nil
			}
			fs, err := SplitNSDU(unit)
			if err != nil {
				return nil
			}
			if len(fs) > 1 {
				// Data elements and a SYN may share a unit: deliver in order.
				for _, f := range fs[:len(fs)-1] {
					s.bytes = append(s.bytes, articles(f)...)
				}
			}
			return fs[len(fs)-1]
		}
		if f := read(); f == nil || f.Type != CONNECT {
			got <- s
			return
		}
		WriteNSDU(server, &FPDU{Phase: PhaseConnection, Type: ACONNECT, Dst: 1, Src: 9, Params: []Param{NumParam(PIVersion, 2), {Code: PISyncOptions, Value: []byte{0, 64, 2}}}})
		f := read()
		s.restarts, _ = f.Get(PIRestarted)
		WriteNSDU(server, New(AckCreate, 1, 0, Success.Param()))
		read()
		WriteNSDU(server, New(AckORF, 1, 0, Success.Param()))
		read()
		WriteNSDU(server, New(AckWrite, 1, 0, Success.Param(), NumParam(PIRestartPoint, 2)))
		for {
			f := read()
			if f == nil {
				break
			}
			switch f.Type {
			case DTF:
				s.bytes = append(s.bytes, articles(f)...)
			case SYN:
				v, _ := f.Get(PISyncNumber)
				n, _ := Num(v)
				s.syns = append(s.syns, n)
				WriteNSDU(server, New(AckSyn, 1, 0, NumParam(PISyncNumber, n)))
			case TransEnd:
				b, _ := f.Get(PIByteCount)
				a, _ := f.Get(PIArticleCount)
				s.counts[0], _ = Num(b)
				s.counts[1], _ = Num(a)
				WriteNSDU(server, New(AckTransEn, 1, 0, Success.Param(), NumParam(PIByteCount, s.counts[0]), NumParam(PIArticleCount, s.counts[1])))
				got <- s
				return
			}
		}
		got <- s
	}()
	cfg := InitiatorConfig{RequesterID: "FREIGHTC", ServerID: "srv", Password: []byte("sesame12"), SyncIntervalKB: 64, SyncWindow: 2, Timeout: 5 * time.Second}
	res, err := Send(context.Background(), client, cfg, OutboundFile{FileName: "resume.bin", TransferID: 9, Restarted: true, Created: "261217120000",
		ArticleLength: 4096, Size: int64(len(data)), Open: func(o int64) io.Reader { return bytes.NewReader(data[o:]) }})
	s := <-got
	if err != nil || res.Stage != StageConfirm || res.ResumedAt != 2 || res.ResumedBytes != 2*64*1024 || res.Bytes != uint64(len(data)) {
		t.Fatalf("resume: %+v %v", res, err)
	}
	// 260 KiB in 4 KiB records: 65 records; the server already held 32, so
	// this connection counts all the bytes and the 33 records it sent.
	if !bytes.Equal(s.restarts, []byte{1}) || !bytes.Equal(s.bytes, data[2*64*1024:]) || len(s.syns) != 2 || s.syns[0] != 3 || s.syns[1] != 4 ||
		s.counts != [2]uint64{uint64(len(data)), 65 - 32} {
		t.Fatalf("server saw restarted %x, %d bytes from the offset, checkpoints %v, counts %v", s.restarts, len(s.bytes), s.syns, s.counts)
	}

	// A server asking a new (not restarted) transfer to resume is refused.
	server, client = tcpPair(t)
	go func() {
		defer server.Close()
		ReadNSDU(server)
		WriteNSDU(server, &FPDU{Phase: PhaseConnection, Type: ACONNECT, Dst: 1, Src: 9, Params: []Param{NumParam(PIVersion, 2)}})
		for _, ack := range []byte{AckCreate, AckORF} {
			ReadNSDU(server)
			WriteNSDU(server, New(ack, 1, 0, Success.Param()))
		}
		ReadNSDU(server)
		WriteNSDU(server, New(AckWrite, 1, 0, Success.Param(), NumParam(PIRestartPoint, 1)))
		ReadNSDU(server)
	}()
	res, err = Send(context.Background(), client, cfg, OutboundFile{FileName: "new.bin", TransferID: 10, Created: "261217120000",
		ArticleLength: 4096, Size: int64(len(data)), Open: func(o int64) io.Reader { return bytes.NewReader(data[o:]) }})
	client.Close()
	if !errors.Is(err, ErrRefused) || res.Stage != StageWrite {
		t.Fatalf("unexpected resume of a new transfer: %+v %v", res, err)
	}
}

// articles returns a data element's records, concatenated.
func articles(f *FPDU) []byte {
	if f.Src <= 1 {
		return f.Data
	}
	var out []byte
	rest := f.Data
	for i := 0; i < int(f.Src); i++ {
		n := int(rest[0])<<8 | int(rest[1])
		out = append(out, rest[2:2+n]...)
		rest = rest[2+n:]
	}
	return out
}

// resumable is a transfer that already holds checkpoint 2 (8 KiB in 2
// records).
type resumable struct {
	memTransfer
	rewound int
}

func (r *resumable) Resume() (uint32, uint64, uint64) { return 2, 8192, 2 }
func (r *resumable) Rewind() error                    { r.rewound++; r.data.Reset(); return nil }

type resumingReceiver struct{ t *resumable }

func (r *resumingReceiver) Create(context.Context, Announcement) (Transfer, error) { return r.t, nil }

func TestResponderResumesARestartedTransferAndResynchronises(t *testing.T) {
	held := &resumable{}
	server, client := tcpPair(t)
	cfg := testConfig(&resumingReceiver{t: held})
	cfg.Restart = true
	done := make(chan error, 1)
	go func(server net.Conn) { done <- Serve(context.Background(), server, cfg); server.Close() }(server)
	q := &scripted{t: t, conn: client}
	defer client.Close()
	connect(q, "sesame12")
	if v, _ := q.expect(ACONNECT, Success).Get(PIResync); !bytes.Equal(v, []byte{1}) {
		t.Fatalf("restart not offered: %x", v)
	}
	raw, _ := hex.DecodeString(waarpCreate)
	create, _ := Decode(raw)
	create.Dst = 1
	create.Params = append(create.Params[:2:2], append([]Param{NumParam(PIRestarted, 1)}, create.Params[2:]...)...)
	q.send(create)
	q.expect(AckCreate, Success)
	q.send(New(ORF, 1, 0))
	q.expect(AckORF, Success)
	q.send(New(WRITE, 1, 0))
	if v, _ := q.expect(AckWrite, Success).Get(PIRestartPoint); !bytes.Equal(v, []byte{2}) {
		t.Fatalf("restart point %x", v)
	}
	// Data resumes after checkpoint 2: the next SYN is 3.
	q.send(&FPDU{Phase: PhaseData, Type: DTF, Dst: 1, Data: bytes.Repeat([]byte{7}, 4096)}, New(SYN, 1, 0, NumParam(PISyncNumber, 3)))
	q.expect(AckSyn, Success)
	if held.synced[0] != 3 {
		t.Fatalf("checkpoint %v", held.synced)
	}
	// RESYN back to 3 is answered with the receiver's kept checkpoint (2).
	q.send(New(RESYN, 1, 0, Success.Param(), NumParam(PIRestartPoint, 3)))
	if v, _ := q.expect(AckResyn, Success).Get(PIRestartPoint); !bytes.Equal(v, []byte{2}) || held.rewound != 1 {
		t.Fatalf("resync point %x, rewound %d", v, held.rewound)
	}
	q.send(&FPDU{Phase: PhaseData, Type: DTF, Dst: 1, Data: bytes.Repeat([]byte{8}, 100)}, New(DTFEnd, 1, 0, Success.Param()))
	// All the bytes (8192 held + 100) and the records since the restart (1).
	q.send(New(TransEnd, 1, 0, NumParam(PIByteCount, 8292), NumParam(PIArticleCount, 1)))
	end := q.expect(AckTransEn, Success)
	if v, _ := end.Get(PIByteCount); !bytes.Equal(v, NumParam(0, 8292).Value) {
		t.Fatalf("echoed bytes %x", v)
	}
	if v, _ := end.Get(PIArticleCount); !bytes.Equal(v, []byte{1}) {
		t.Fatalf("echoed records %x", v)
	}
	q.send(New(CRF, 1, 0, Success.Param()))
	q.expect(AckCRF, Success)
	q.send(New(DESELECT, 1, 0, Success.Param()))
	q.expect(AckDeselct, Success)
	q.send(New(RELEASE, 1, 0x5f, Success.Param()))
	q.expect(RELCONF, Success)
	if err := <-done; err != nil || !held.ended {
		t.Fatalf("serve: %v ended %v", err, held.ended)
	}

	// A RESYN to a point before the kept checkpoint is refused (2 218).
	held = &resumable{}
	server, client = tcpPair(t)
	cfg = testConfig(&resumingReceiver{t: held})
	cfg.Restart = true
	go func(server net.Conn) { done <- Serve(context.Background(), server, cfg); server.Close() }(server)
	q = &scripted{t: t, conn: client}
	connect(q, "sesame12")
	q.expect(ACONNECT, Success)
	q.send(create)
	q.expect(AckCreate, Success)
	q.send(New(ORF, 1, 0))
	q.expect(AckORF, Success)
	q.send(New(WRITE, 1, 0))
	q.expect(AckWrite, Success)
	q.send(New(RESYN, 1, 0, Success.Param(), NumParam(PIRestartPoint, 1)))
	q.expect(ABORT, Diagnostic{2, 218})
	<-done
}

type memSender struct {
	data      []byte
	collected [2]uint64
}

func (m *memSender) Select(_ context.Context, a Announcement) (*Outgoing, error) {
	if a.FileName != "report.bin" {
		return nil, &Refusal{Diagnostic: Diagnostic{2, 205}}
	}
	return &Outgoing{TransferID: 77, Size: int64(len(m.data)), Created: "261217180000", ArticleLength: 4096,
		Open: func(o int64) io.Reader { return bytes.NewReader(m.data[o:]) },
		Collected: func(_ context.Context, b, n uint64) error {
			m.collected = [2]uint64{b, n}
			return nil
		}, Close: func() {}}, nil
}

type memSink struct{ t *memTransfer }

func (m *memSink) Begin(context.Context, Announcement) (Transfer, error) {
	m.t = &memTransfer{}
	return m.t, nil
}

func TestReadFromResponderServingAnOutbox(t *testing.T) {
	sender := &memSender{data: bytes.Repeat([]byte("statement line\n"), 20000)}
	cfg := testConfig(&memReceiver{})
	partners := cfg.Partners
	cfg.Partners = func(r string) (*ResponderPartner, bool) {
		p, ok := partners(r)
		if ok {
			p.Sender = sender
		}
		return p, ok
	}
	read := func(name string) (*ReadResult, *memSink, error) {
		server, client := tcpPair(t)
		done := make(chan error, 1)
		go func(server net.Conn) { done <- Serve(context.Background(), server, cfg); server.Close() }(server)
		defer client.Close()
		sink := &memSink{}
		r, err := Read(context.Background(), client, InitiatorConfig{RequesterID: "FREIGHTC", ServerID: "srv", Password: []byte("sesame12"),
			SyncIntervalKB: 64, SyncWindow: 2, Preconnect: true, Timeout: 5 * time.Second}, ReadRequest{FileName: name}, sink)
		<-done
		return r, sink, err
	}
	r, sink, err := read("report.bin")
	if err != nil || !r.Accepted || !r.Confirmed || !r.Closed || r.Bytes != uint64(len(sender.data)) || r.Announced.TransferID != 77 {
		t.Fatalf("read: %+v %v", r, err)
	}
	if !bytes.Equal(sink.t.data.Bytes(), sender.data) || !sink.t.ended || sender.collected != [2]uint64{r.Bytes, r.Articles} || len(sink.t.synced) != 4 {
		t.Fatalf("received %d bytes, ended %v, collected %v, checkpoints %v", sink.t.data.Len(), sink.t.ended, sender.collected, sink.t.synced)
	}
	r, sink, err = read("missing.bin")
	if !errors.Is(err, ErrRefused) || !r.Refused || r.Diagnostic != (Diagnostic{2, 205}) || sink.t != nil {
		t.Fatalf("missing file: %+v %v", r, err)
	}
}

type memMessages struct{ got []InboundMessage }

func (m *memMessages) Message(_ context.Context, in InboundMessage) error {
	m.got = append(m.got, in)
	return nil
}

func TestResponderTakesMessagesWholeOrInSegments(t *testing.T) {
	sink := &memMessages{}
	cfg := testConfig(&memReceiver{})
	partners := cfg.Partners
	allow := true
	cfg.Partners = func(r string) (*ResponderPartner, bool) {
		p, ok := partners(r)
		if ok && allow {
			p.Messages = sink
		}
		return p, ok
	}
	ident, _ := EncodeParams([]Param{{Code: PIFileType, Value: []byte{0}}, {Code: PIFileName, Value: []byte("acked.csv")}})
	run := func(steps func(q *scripted)) {
		server, client := tcpPair(t)
		done := make(chan error, 1)
		go func(server net.Conn) { done <- Serve(context.Background(), server, cfg); server.Close() }(server)
		q := &scripted{t: t, conn: client}
		connect(q, "sesame12")
		q.expect(ACONNECT, Success)
		steps(q)
		client.Close()
		<-done
	}
	run(func(q *scripted) {
		q.send(New(MSG, 1, 0, Param{Code: PGIFileID, Value: ident}, NumParam(PITransferID, 4242), Param{Code: PIMessage, Value: []byte("ACK whole")}))
		q.expect(AckMsg, Success)
		q.send(New(MSGDM, 1, 0, Param{Code: PGIFileID, Value: ident}, NumParam(PITransferID, 7), Param{Code: PIMessage, Value: []byte("part one, ")}))
		q.send(New(MSGMM, 1, 0, Param{Code: PIMessage, Value: []byte("part two, ")}))
		q.send(New(MSGFM, 1, 0, Param{Code: PIMessage, Value: []byte("part three")}))
		q.expect(AckMsg, Success)
	})
	if len(sink.got) != 2 || sink.got[0].TransferID != 4242 || string(sink.got[0].Text) != "ACK whole" || sink.got[0].FileName != "acked.csv" ||
		string(sink.got[1].Text) != "part one, part two, part three" {
		t.Fatalf("messages: %+v", sink.got)
	}
	// A partner not allowed to send messages is refused (2 226).
	allow = false
	run(func(q *scripted) {
		q.send(New(MSG, 1, 0, Param{Code: PGIFileID, Value: ident}, Param{Code: PIMessage, Value: []byte("ACK")}))
		q.expect(AckMsg, DiagRefused)
	})
	// Segments past MaxMessage abort the connection.
	allow = true
	run(func(q *scripted) {
		q.send(New(MSGDM, 1, 0, Param{Code: PGIFileID, Value: ident}, Param{Code: PIMessage, Value: bytes.Repeat([]byte("x"), 4000)}))
		for i := 0; i < 16; i++ {
			q.send(New(MSGMM, 1, 0, Param{Code: PIMessage, Value: bytes.Repeat([]byte("x"), 4000)}))
		}
		q.expect(ABORT, DiagBadParameter)
	})
	if len(sink.got) != 2 {
		t.Fatalf("an over-long or refused message was taken: %d", len(sink.got))
	}
}
