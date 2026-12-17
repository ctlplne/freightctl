package oftp

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestStreamBufferFraming(t *testing.T) {
	var w bytes.Buffer
	if err := WriteBuffer(&w, []byte("R")); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(w.Bytes(), []byte{0x10, 0, 0, 5, 'R'}) {
		t.Fatalf("framed %x", w.Bytes())
	}
	b, err := ReadBuffer(bytes.NewReader(w.Bytes()), 10)
	if err != nil || string(b) != "R" {
		t.Fatalf("read %q %v", b, err)
	}
	for name, in := range map[string][]byte{
		"wrong version":  {0x20, 0, 0, 5, 'R'},
		"empty buffer":   {0x10, 0, 0, 4},
		"over the limit": {0x10, 0, 0, 15, 'D', 1, 2, 3, 4, 5, 6, 7, 8, 9, 10},
	} {
		if _, err := ReadBuffer(bytes.NewReader(in), 10); !errors.Is(err, ErrProtocol) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := ReadBuffer(bytes.NewReader([]byte{0x10, 0, 0, 9, 'D'}), 10); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("truncated: %v", err)
	}
	if err := WriteBuffer(io.Discard, nil); !errors.Is(err, ErrProtocol) {
		t.Errorf("empty write: %v", err)
	}
}

func TestSSIDRoundTrip(t *testing.T) {
	in := SSID{Level: 5, Code: "O0013000000FREIGHTCTL", Password: []byte("SECRET1"), BufferSize: 4096, Mode: 'B',
		Compression: true, Credit: 7, User: "OPS"}
	b, err := in.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if len(b) != 61 || b[0] != 'X' || b[60] != '\r' || string(b[27:35]) != "SECRET1 " {
		t.Fatalf("layout %q", b)
	}
	out, err := ParseSSID(b)
	if err != nil {
		t.Fatal(err)
	}
	if out.Level != 5 || out.Code != in.Code || string(out.Password) != "SECRET1" || out.BufferSize != 4096 || out.Mode != 'B' ||
		!out.Compression || out.Restart || out.Credit != 7 || out.Auth || out.User != "OPS" {
		t.Fatalf("parsed %+v", out)
	}
	out.Password[0] = 'x'
	if b[27] != 'S' {
		t.Fatal("parsed password aliases the buffer")
	}
	for name, mutate := range map[string]func([]byte){
		"lower-case code": func(b []byte) { b[2] = 'o' },
		"bad mode":        func(b []byte) { b[40] = 'Q' },
		"tiny buffer":     func(b []byte) { copy(b[35:40], "00064") },
		"no credit":       func(b []byte) { copy(b[44:47], "000") },
		"missing CR":      func(b []byte) { b[60] = ' ' },
	} {
		bad := bytes.Clone(b)
		mutate(bad)
		if _, err := ParseSSID(bad); !errors.Is(err, ErrProtocol) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := ParseSSID(append(bytes.Clone(b), 'x')); !errors.Is(err, ErrProtocol) {
		t.Error("trailing octet accepted")
	}
	if _, err := (&SSID{Level: 5, Code: "A", Password: []byte("TOOLONGPW"), BufferSize: 4096, Mode: 'S', Credit: 1}).Marshal(); err == nil {
		t.Error("nine-octet password marshalled")
	}
}

func testSFID() *SFID {
	return &SFID{Dataset: "INVOICES.CSV", Date: "20261204", Time: "1530450123", Destination: "O0013000000FREIGHTCTL",
		Originator: "O0013000000PARTNER", Format: 'U', FileSize: 4, OriginalSize: 4, SignedEERP: true, Description: "März invoices"}
}

func TestSFIDRoundTrip(t *testing.T) {
	b, err := testSFID().Marshal()
	if err != nil {
		t.Fatal(err)
	}
	out, err := ParseSFID(b)
	if err != nil {
		t.Fatal(err)
	}
	if *out != *testSFID() {
		t.Fatalf("parsed %+v", out)
	}
	for name, mutate := range map[string]func(*SFID){
		"month 13":   func(s *SFID) { s.Date = "20261304" },
		"hour 24":    func(s *SFID) { s.Time = "2430450123" },
		"format X":   func(s *SFID) { s.Format = 'X' },
		"no dataset": func(s *SFID) { s.Dataset = "" },
		"space":      func(s *SFID) { s.Originator = "A B" },
	} {
		s := testSFID()
		mutate(s)
		if _, err := s.Marshal(); err == nil {
			t.Errorf("%s marshalled", name)
		}
	}
	bad := bytes.Clone(b)
	bad[30] = 'Z' // inside the date
	if _, err := ParseSFID(bad); !errors.Is(err, ErrProtocol) {
		t.Errorf("letter in the date: %v", err)
	}
	bad = bytes.Clone(b)
	bad[len(b)-len("März invoices")-1] = '9' // description length runs past the end
	if _, err := ParseSFID(bad); !errors.Is(err, ErrProtocol) {
		t.Errorf("long description length: %v", err)
	}
}

func TestEERPRoundTripAndSignedContent(t *testing.T) {
	e := &EERP{Dataset: "INVOICES.CSV", Date: "20261204", Time: "1530450123", Destination: "O0013000000PARTNER",
		Originator: "O0013000000FREIGHTCTL", Hash: bytes.Repeat([]byte{0xab}, 32), Signature: []byte{1, 2, 3}}
	b, err := e.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	out, err := ParseEERP(b)
	if err != nil {
		t.Fatal(err)
	}
	if out.Dataset != e.Dataset || out.Destination != e.Destination || out.Originator != e.Originator ||
		!bytes.Equal(out.Hash, e.Hash) || !bytes.Equal(out.Signature, e.Signature) {
		t.Fatalf("parsed %+v", out)
	}
	signed, err := e.SignedContent()
	if err != nil {
		t.Fatal(err)
	}
	if len(signed) != 26+8+10+25+25+32 || !bytes.HasPrefix(signed, []byte("INVOICES.CSV              20261204")) {
		t.Fatalf("signed content %q", signed)
	}
	if _, err := ParseEERP(b[:len(b)-1]); !errors.Is(err, ErrProtocol) {
		t.Errorf("short signature: %v", err)
	}
}

func TestAnswersAndSignals(t *testing.T) {
	a := Answer{Reason: FileDuplicate, Retry: true, Text: "already received"}
	if got, err := ParseSFNA(SFNA(a)); err != nil || *got != a {
		t.Fatalf("SFNA %+v %v", got, err)
	}
	if got, err := ParseEFNA(EFNA(Answer{Reason: 11, Text: "count"})); err != nil || got.Reason != 11 || got.Text != "count" {
		t.Fatalf("EFNA %+v %v", got, err)
	}
	if got, err := ParseESID(ESID(Answer{Reason: ReasonPassword, Text: "invalid password"})); err != nil || got.Reason != 4 {
		t.Fatalf("ESID %+v %v", got, err)
	}
	if e, err := ParseEFID(EFID{Records: 0, Units: 1234}.Marshal()); err != nil || e.Units != 1234 {
		t.Fatalf("EFID %+v %v", e, err)
	}
	if cd, err := ParseEFPA(EFPA(true)); err != nil || !cd {
		t.Fatalf("EFPA %v %v", cd, err)
	}
	if err := ParseCDT(CDT()); err != nil {
		t.Fatal(err)
	}
	if err := ParseSSRM(SSRM()); err != nil {
		t.Fatal(err)
	}
	if err := ParseSSRM([]byte("IODETTE FTP READY X")); err == nil {
		t.Fatal("bad SSRM accepted")
	}
}

func TestDataEncodeDecode(t *testing.T) {
	data := bytes.Repeat([]byte("0123456789"), 50)
	var got bytes.Buffer
	d := DataDecoder{}
	for rest, buffers := data, 0; len(rest) > 0; buffers++ {
		b, used := EncodeData(rest, 128, true)
		if len(b) > 128 || used == 0 || buffers > 10 {
			t.Fatalf("buffer of %d octets carried %d", len(b), used)
		}
		if err := d.Decode(&got, b); err != nil {
			t.Fatal(err)
		}
		rest = rest[used:]
	}
	if !bytes.Equal(got.Bytes(), data) || d.Units != int64(len(data)) || d.Records != 1 {
		t.Fatalf("decoded %d octets, %d records", d.Units, d.Records)
	}

	// A compressed subrecord repeats one octet; valid only when agreed.
	b := []byte{'D', 0x40 | 5, 'z', 0x80 | 2, 'o', 'k'}
	got.Reset()
	d = DataDecoder{Compression: true}
	if err := d.Decode(&got, b); err != nil || got.String() != "zzzzzok" || d.Units != 7 {
		t.Fatalf("compressed: %q %v", got.String(), err)
	}
	if err := (&DataDecoder{}).Decode(io.Discard, b); !errors.Is(err, ErrProtocol) {
		t.Fatalf("compression not agreed: %v", err)
	}
	if err := (&DataDecoder{}).Decode(io.Discard, []byte{'D', 5, 'a'}); !errors.Is(err, ErrProtocol) {
		t.Fatalf("subrecord past the end: %v", err)
	}
	if err := (&DataDecoder{Compression: true}).Decode(io.Discard, []byte{'D', 0x40 | 5}); !errors.Is(err, ErrProtocol) {
		t.Fatalf("compressed subrecord without its octet: %v", err)
	}
}

// fakeReceiver keeps files in memory and owes one EERP per accepted file.
type fakeReceiver struct {
	files     map[string][]byte
	refuse    *Answer
	failStore bool
	owed      [][]byte
	delivered int
}

type fakeTransfer struct {
	r *fakeReceiver
	f *SFID
}

func (r *fakeReceiver) StartFile(_ context.Context, f *SFID) (Transfer, *Answer) {
	if r.refuse != nil {
		return nil, r.refuse
	}
	return fakeTransfer{r, f}, nil
}

func (t fakeTransfer) Receive(_ context.Context, data io.Reader, finish func() error) error {
	b, err := io.ReadAll(data)
	if err != nil {
		return err
	}
	if err = finish(); err != nil {
		return err
	}
	if t.r.failStore {
		return errors.New("disk full")
	}
	t.r.files[t.f.Dataset] = b
	e, _ := (&EERP{Dataset: t.f.Dataset, Date: t.f.Date, Time: t.f.Time, Destination: t.f.Originator, Originator: t.f.Destination}).Marshal()
	t.r.owed = append(t.r.owed, e)
	return nil
}

func (r *fakeReceiver) Responses(_ context.Context, limit int) ([]Response, error) {
	var out []Response
	for _, c := range r.owed[:min(limit, len(r.owed))] {
		out = append(out, Response{Command: c, Delivered: func(context.Context) error {
			for i, o := range r.owed {
				if bytes.Equal(o, c) {
					r.owed = append(r.owed[:i], r.owed[i+1:]...)
					r.delivered++
					return nil
				}
			}
			return errors.New("delivered twice")
		}})
	}
	return out, nil
}

// initiator is the partner's side of the pipe.
type initiator struct {
	t    *testing.T
	conn net.Conn
	r    *bufio.Reader
}

func (p *initiator) send(b []byte) {
	p.t.Helper()
	p.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if err := WriteBuffer(p.conn, b); err != nil {
		p.t.Fatalf("send %q: %v", b[:1], err)
	}
}

func (p *initiator) expect(id byte) []byte {
	p.t.Helper()
	p.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	b, err := ReadBuffer(p.r, MaxExchangeBuffer)
	if err != nil {
		p.t.Fatalf("waiting for %q: %v", id, err)
	}
	if b[0] != id {
		p.t.Fatalf("want %q, got %q", id, b)
	}
	return b
}

func session(t *testing.T, recv Receiver, cfg ResponderConfig) (*initiator, chan error) {
	t.Helper()
	a, b := net.Pipe()
	t.Cleanup(func() { a.Close(); b.Close() })
	if cfg.OwnCode == "" {
		cfg = ResponderConfig{OwnCode: "O0013000000FREIGHTCTL", OwnPassword: []byte("OWNPW"), PartnerCode: "O0013000000PARTNER",
			PartnerPassword: func(p []byte) bool { return string(p) == "PARTNER1" }, BufferSize: 2048, Credit: 2, Timeout: 5 * time.Second}
	}
	done := make(chan error, 1)
	go func() { done <- Serve(t.Context(), a, cfg, recv) }()
	p := &initiator{t: t, conn: b, r: bufio.NewReader(b)}
	if err := ParseSSRM(p.expect(CmdSSRM)); err != nil {
		t.Fatal(err)
	}
	return p, done
}

func partnerSSID(t *testing.T, change func(*SSID)) []byte {
	s := SSID{Level: 5, Code: "O0013000000PARTNER", Password: []byte("PARTNER1"), BufferSize: 4096, Mode: 'S', Compression: true, Credit: 99}
	if change != nil {
		change(&s)
	}
	b, err := s.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestResponderReceivesAFileAndAnswersWithEERP(t *testing.T) {
	recv := &fakeReceiver{files: map[string][]byte{}}
	p, done := session(t, recv, ResponderConfig{})
	p.send(partnerSSID(t, nil))
	own, err := ParseSSID(p.expect(CmdSSID))
	if err != nil {
		t.Fatal(err)
	}
	if own.Code != "O0013000000FREIGHTCTL" || string(own.Password) != "OWNPW" || own.Mode != 'R' || own.BufferSize != 2048 || own.Credit != 2 || !own.Compression {
		t.Fatalf("responder SSID %+v", own)
	}
	sfid, _ := testSFID().Marshal()
	p.send(sfid)
	if b := p.expect(CmdSFPA); string(b) != "2"+strings.Repeat("0", 17) {
		t.Fatalf("SFPA %q", b)
	}
	// Five buffers with credit 2: a CDT after the second and the fourth.
	content := bytes.Repeat([]byte("id,amount\n1,10\n"), 300)
	rest := content
	for sent := 0; len(rest) > 0; sent++ {
		b, used := EncodeData(rest, 1024, true)
		if sent == 0 {
			b = append([]byte{'D', 0x40 | 20, '#'}, b[1:]...) // a compressed run of 20 '#'
		}
		p.send(b)
		rest = rest[used:]
		if sent%2 == 1 {
			p.expect(CmdCDT)
		}
	}
	want := append(bytes.Repeat([]byte("#"), 20), content...)
	p.send(EFID{Units: int64(len(want))}.Marshal())
	if cd, err := ParseEFPA(p.expect(CmdEFPA)); err != nil || !cd {
		t.Fatalf("EFPA %v %v", cd, err)
	}
	if !bytes.Equal(recv.files["INVOICES.CSV"], want) {
		t.Fatalf("stored %d octets, want %d", len(recv.files["INVOICES.CSV"]), len(want))
	}
	p.send(CD())
	eerp, err := ParseEERP(p.expect(CmdEERP))
	if err != nil || eerp.Destination != "O0013000000PARTNER" {
		t.Fatalf("EERP %+v %v", eerp, err)
	}
	p.send(RTR())
	p.expect(CmdCD)
	p.send(ESID(Answer{Reason: ReasonNormal}))
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if recv.delivered != 1 || len(recv.owed) != 0 {
		t.Fatalf("delivered %d, still owed %d", recv.delivered, len(recv.owed))
	}
}

func TestResponderReleasesWhenNothingIsOwed(t *testing.T) {
	p, done := session(t, &fakeReceiver{files: map[string][]byte{}}, ResponderConfig{})
	p.send(partnerSSID(t, nil))
	p.expect(CmdSSID)
	p.send(CD())
	if a, err := ParseESID(p.expect(CmdESID)); err != nil || a.Reason != ReasonNormal {
		t.Fatalf("ESID %+v %v", a, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestResponderRefusesBadIdentities(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(*SSID)
		reason int
	}{
		"unknown code":        {func(s *SSID) { s.Code = "O0013000000STRANGER" }, ReasonUnknownUser},
		"wrong password":      {func(s *SSID) { s.Password = []byte("GUESS") }, ReasonPassword},
		"OFTP 1.4":            {func(s *SSID) { s.Level = 4 }, ReasonModeIncompatible},
		"receive-only":        {func(s *SSID) { s.Mode = 'R' }, ReasonModeIncompatible},
		"secure auth offered": {func(s *SSID) { s.Auth = true }, ReasonAuthIncompatible},
	} {
		t.Run(name, func(t *testing.T) {
			p, done := session(t, &fakeReceiver{files: map[string][]byte{}}, ResponderConfig{})
			p.send(partnerSSID(t, tc.change))
			a, err := ParseESID(p.expect(CmdESID))
			if err != nil || a.Reason != tc.reason {
				t.Fatalf("ESID %+v %v", a, err)
			}
			if err := <-done; !errors.Is(err, ErrSession) {
				t.Fatalf("session: %v", err)
			}
		})
	}
}

func startedSession(t *testing.T, recv *fakeReceiver) (*initiator, chan error) {
	p, done := session(t, recv, ResponderConfig{})
	p.send(partnerSSID(t, nil))
	p.expect(CmdSSID)
	sfid, _ := testSFID().Marshal()
	p.send(sfid)
	return p, done
}

func TestResponderFileRefusals(t *testing.T) {
	t.Run("refused at the start", func(t *testing.T) {
		recv := &fakeReceiver{files: map[string][]byte{}, refuse: &Answer{Reason: FileDuplicate, Text: "already received"}}
		p, done := startedSession(t, recv)
		if a, err := ParseSFNA(p.expect(CmdSFNA)); err != nil || a.Reason != FileDuplicate {
			t.Fatalf("SFNA %+v %v", a, err)
		}
		p.send(CD())
		p.expect(CmdESID)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})
	t.Run("unit count differs", func(t *testing.T) {
		recv := &fakeReceiver{files: map[string][]byte{}}
		p, done := startedSession(t, recv)
		p.expect(CmdSFPA)
		b, _ := EncodeData([]byte("abc"), 128, true)
		p.send(b)
		p.send(EFID{Units: 4}.Marshal())
		if a, err := ParseEFNA(p.expect(CmdEFNA)); err != nil || a.Reason != FileInvalidByteCount {
			t.Fatalf("EFNA %+v %v", a, err)
		}
		if len(recv.files) != 0 {
			t.Fatal("refused file stored")
		}
		p.send(CD())
		p.expect(CmdESID)
		<-done
	})
	t.Run("record count on an unstructured file", func(t *testing.T) {
		recv := &fakeReceiver{files: map[string][]byte{}}
		p, done := startedSession(t, recv)
		p.expect(CmdSFPA)
		b, _ := EncodeData([]byte("abc"), 128, true)
		p.send(b)
		p.send(EFID{Records: 1, Units: 3}.Marshal())
		if a, err := ParseEFNA(p.expect(CmdEFNA)); err != nil || a.Reason != FileInvalidRecordCount {
			t.Fatalf("EFNA %+v %v", a, err)
		}
		p.send(CD())
		p.expect(CmdESID)
		<-done
	})
	t.Run("storage failure aborts without acceptance", func(t *testing.T) {
		recv := &fakeReceiver{files: map[string][]byte{}, failStore: true}
		p, done := startedSession(t, recv)
		p.expect(CmdSFPA)
		b, _ := EncodeData([]byte("abc"), 128, true)
		p.send(b)
		p.send(EFID{Units: 3}.Marshal())
		if a, err := ParseESID(p.expect(CmdESID)); err != nil || a.Reason != ReasonResources {
			t.Fatalf("ESID %+v %v", a, err)
		}
		if err := <-done; !errors.Is(err, ErrSession) {
			t.Fatal(err)
		}
	})
}

// records builds one data buffer from records, splitting each into
// subrecords of at most 63 octets with the end-of-record flag on the last.
func records(rs ...string) []byte {
	b := []byte{CmdDATA}
	for _, r := range rs {
		data := []byte(r)
		for {
			n := min(63, len(data))
			h := byte(n)
			if n == len(data) {
				h |= 0x80
			}
			b = append(append(b, h), data[:n]...)
			data = data[n:]
			if len(data) == 0 {
				break
			}
		}
	}
	return b
}

func TestDataDecoderKeepsFixedAndVariableRecords(t *testing.T) {
	long := strings.Repeat("x", 100)
	var out bytes.Buffer
	v := &DataDecoder{Format: 'V', MaxRecord: 200}
	if err := v.Decode(&out, records("ab", "", long)); err != nil || v.Violation != "" || v.Records != 3 || v.Units != 102 || v.RecordOpen() {
		t.Fatalf("V: %+v %v", v, err)
	}
	want := append(append([]byte{0, 2, 'a', 'b', 0, 0}, 0, 100), long...)
	if !bytes.Equal(out.Bytes(), want) {
		t.Fatalf("V form %q", out.Bytes())
	}
	out.Reset()
	f := &DataDecoder{Format: 'F', MaxRecord: 4}
	if err := f.Decode(&out, records("ABCD", "EFGH")); err != nil || f.Violation != "" || f.Records != 2 || out.String() != "ABCDEFGH" {
		t.Fatalf("F: %+v %q %v", f, out.String(), err)
	}
	for name, d := range map[string]struct {
		dec *DataDecoder
		buf []byte
	}{
		"fixed records of two lengths": {&DataDecoder{Format: 'F', MaxRecord: 10}, records("ABCD", "EF")},
		"fixed record over the length": {&DataDecoder{Format: 'F', MaxRecord: 3}, records("ABCD")},
		"variable record over maximum": {&DataDecoder{Format: 'V', MaxRecord: 50}, records(long)},
	} {
		if err := d.dec.Decode(io.Discard, d.buf); err != nil || d.dec.Violation == "" {
			t.Fatalf("%s: %+v %v", name, d.dec, err)
		}
	}
	open := &DataDecoder{Format: 'V', MaxRecord: 10}
	open.Decode(io.Discard, []byte{CmdDATA, 2, 'a', 'b'}) // no end-of-record flag
	if !open.RecordOpen() || open.Records != 0 {
		t.Fatal("an unfinished record was not noticed")
	}
}
