package pesit

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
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
func (m *memTransfer) Sync(p uint32) error  { m.synced = append(m.synced, p); return nil }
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

type requester struct {
	t    *testing.T
	conn net.Conn
}

func (q *requester) send(f ...*FPDU) {
	q.t.Helper()
	if err := WriteNSDU(q.conn, f...); err != nil {
		q.t.Fatal(err)
	}
}

func (q *requester) expect(typ byte, diag Diagnostic) *FPDU {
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

func start(t *testing.T, r Receiver) (*requester, chan error) {
	server, client := net.Pipe()
	done := make(chan error, 1)
	go func() { done <- Serve(context.Background(), server, testConfig(r)); server.Close() }()
	t.Cleanup(func() { client.Close() })
	return &requester{t: t, conn: client}, done
}

func connect(q *requester, password string) *FPDU {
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
