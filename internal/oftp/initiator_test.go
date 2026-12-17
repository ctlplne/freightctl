package oftp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func callerConfig() InitiatorConfig {
	return InitiatorConfig{OwnCode: "O0013000000PARTNER", OwnPassword: []byte("PARTNER1"), PartnerCode: "O0013000000FREIGHTCTL",
		PartnerPassword: func(p []byte) bool { return string(p) == "OWNPW" }, BufferSize: 4096, Credit: 99, Timeout: 5 * time.Second}
}

// call runs the initiator against this package's own responder.
func call(t *testing.T, recv Receiver, rcfg ResponderConfig, cfg InitiatorConfig, offer *Offer, handle ResponseHandler) (*Outcome, error, error) {
	t.Helper()
	a, b := net.Pipe()
	t.Cleanup(func() { a.Close(); b.Close() })
	if rcfg.OwnCode == "" {
		rcfg = ResponderConfig{OwnCode: "O0013000000FREIGHTCTL", OwnPassword: []byte("OWNPW"), PartnerCode: "O0013000000PARTNER",
			PartnerPassword: func(p []byte) bool { return string(p) == "PARTNER1" }, BufferSize: 2048, Credit: 2, Timeout: 5 * time.Second}
	}
	done := make(chan error, 1)
	go func() { done <- Serve(t.Context(), a, rcfg, recv) }()
	out, err := Send(t.Context(), b, cfg, offer, handle)
	b.Close()
	return out, err, <-done
}

func acceptAll(n *int) ResponseHandler {
	return func(_ context.Context, raw []byte) (bool, error) {
		if _, err := ParseEERP(raw); err != nil {
			return false, err
		}
		*n++
		return true, nil
	}
}

func TestInitiatorSendsAFileAndCollectsItsEERP(t *testing.T) {
	for _, size := range []int{0, 1, 2046, 2047, 2 * 2047, 5*2047 + 13, 64 << 10} {
		recv := &fakeReceiver{files: map[string][]byte{}}
		content := bytes.Repeat([]byte("0123456789abcdef"), size/16+1)[:size]
		var eerps int
		out, err, served := call(t, recv, ResponderConfig{}, callerConfig(), &Offer{SFID: testSFID(), Data: bytes.NewReader(content), Units: int64(size)}, acceptAll(&eerps))
		if err != nil || served != nil {
			t.Fatalf("%d octets: initiator %v, responder %v", size, err, served)
		}
		if !out.Accepted || !out.Released || out.Sent != int64(size) || out.Refused != nil || out.Failed != nil {
			t.Fatalf("%d octets: outcome %+v", size, out)
		}
		if !bytes.Equal(recv.files["INVOICES.CSV"], content) || eerps != 1 || recv.delivered != 1 {
			t.Fatalf("%d octets: stored %d, EERPs %d, delivered %d", size, len(recv.files["INVOICES.CSV"]), eerps, recv.delivered)
		}
	}
}

func TestInitiatorWithoutAFileCollectsOwedResponses(t *testing.T) {
	e1, _ := (&EERP{Dataset: "A.CSV", Date: "20261204", Time: "1530000001", Destination: "O0013000000PARTNER", Originator: "O0013000000FREIGHTCTL"}).Marshal()
	e2, _ := (&EERP{Dataset: "B.CSV", Date: "20261204", Time: "1530000002", Destination: "O0013000000PARTNER", Originator: "O0013000000FREIGHTCTL"}).Marshal()
	recv := &fakeReceiver{files: map[string][]byte{}, owed: [][]byte{e1, e2}}
	var eerps int
	out, err, served := call(t, recv, ResponderConfig{}, callerConfig(), nil, acceptAll(&eerps))
	if err != nil || served != nil || !out.Released || out.Accepted || eerps != 2 || recv.delivered != 2 {
		t.Fatalf("outcome %+v, %v, %v, EERPs %d, delivered %d", out, err, served, eerps, recv.delivered)
	}
	// Nothing owed: the partner releases the session at once.
	out, err, served = call(t, recv, ResponderConfig{}, callerConfig(), nil, acceptAll(&eerps))
	if err != nil || served != nil || !out.Released || eerps != 2 {
		t.Fatalf("nothing owed: %+v %v %v", out, err, served)
	}
}

func TestInitiatorDeclinedResponseStaysOwed(t *testing.T) {
	e1, _ := (&EERP{Dataset: "A.CSV", Date: "20261204", Time: "1530000001", Destination: "O0013000000PARTNER", Originator: "O0013000000FREIGHTCTL"}).Marshal()
	recv := &fakeReceiver{files: map[string][]byte{}, owed: [][]byte{e1}}
	decline := func(context.Context, []byte) (bool, error) { return false, nil }
	_, err, served := call(t, recv, ResponderConfig{}, callerConfig(), nil, decline)
	if !errors.Is(err, ErrResponseDeclined) || !errors.Is(served, ErrSession) || len(recv.owed) != 1 || recv.delivered != 0 {
		t.Fatalf("declined: %v %v owed %d delivered %d", err, served, len(recv.owed), recv.delivered)
	}
}

func TestInitiatorReportsRefusals(t *testing.T) {
	t.Run("before any octet", func(t *testing.T) {
		recv := &fakeReceiver{files: map[string][]byte{}, refuse: &Answer{Reason: FileDuplicate, Text: "already received"}}
		var eerps int
		out, err, served := call(t, recv, ResponderConfig{}, callerConfig(), &Offer{SFID: testSFID(), Data: strings.NewReader("x"), Units: 1}, acceptAll(&eerps))
		if err != nil || served != nil || out.Refused == nil || out.Refused.Reason != FileDuplicate || out.Accepted || out.Sent != 0 || !out.Released {
			t.Fatalf("SFNA: %+v %v %v", out, err, served)
		}
	})
	t.Run("storage failure after the octets", func(t *testing.T) {
		recv := &fakeReceiver{files: map[string][]byte{}, failStore: true}
		var eerps int
		out, err, _ := call(t, recv, ResponderConfig{}, callerConfig(), &Offer{SFID: testSFID(), Data: strings.NewReader("abc"), Units: 3}, acceptAll(&eerps))
		if !errors.Is(err, ErrSession) || !strings.Contains(err.Error(), "ESID 08") || out.Accepted || out.Sent != 3 {
			t.Fatalf("ESID 08: %+v %v", out, err)
		}
	})
	t.Run("fewer octets than announced", func(t *testing.T) {
		var eerps int
		out, err, _ := call(t, &fakeReceiver{files: map[string][]byte{}}, ResponderConfig{}, callerConfig(), &Offer{SFID: testSFID(), Data: strings.NewReader("ab"), Units: 3}, acceptAll(&eerps))
		if !errors.Is(err, ErrSession) || out.Accepted {
			t.Fatalf("short file: %+v %v", out, err)
		}
	})
	t.Run("more octets than announced", func(t *testing.T) {
		var eerps int
		out, err, _ := call(t, &fakeReceiver{files: map[string][]byte{}}, ResponderConfig{}, callerConfig(), &Offer{SFID: testSFID(), Data: strings.NewReader("abcd"), Units: 3}, acceptAll(&eerps))
		if !errors.Is(err, ErrSession) || out.Accepted || out.Sent > 3 {
			t.Fatalf("long file: %+v %v", out, err)
		}
	})
}

func TestInitiatorChecksTheResponder(t *testing.T) {
	for name, change := range map[string]func(*InitiatorConfig){
		"other partner code":     func(c *InitiatorConfig) { c.PartnerCode = "O0013000000OTHER" },
		"wrong partner password": func(c *InitiatorConfig) { c.PartnerPassword = func([]byte) bool { return false } },
	} {
		t.Run(name, func(t *testing.T) {
			cfg := callerConfig()
			change(&cfg)
			var eerps int
			out, err, _ := call(t, &fakeReceiver{files: map[string][]byte{}}, ResponderConfig{}, cfg, &Offer{SFID: testSFID(), Data: strings.NewReader("abc"), Units: 3}, acceptAll(&eerps))
			if !errors.Is(err, ErrSession) || out.Sent != 0 || out.Accepted {
				t.Fatalf("%+v %v", out, err)
			}
		})
	}
	t.Run("responder refuses this station's password", func(t *testing.T) {
		cfg := callerConfig()
		cfg.OwnPassword = []byte("WRONG")
		var eerps int
		out, err, served := call(t, &fakeReceiver{files: map[string][]byte{}}, ResponderConfig{}, cfg, &Offer{SFID: testSFID(), Data: strings.NewReader("abc"), Units: 3}, acceptAll(&eerps))
		if !errors.Is(err, ErrSession) || !strings.Contains(err.Error(), "ESID 04") || out.Sent != 0 || !errors.Is(served, ErrSession) {
			t.Fatalf("%+v %v %v", out, err, served)
		}
	})
}

func TestNERPRoundTrip(t *testing.T) {
	raw := []byte("N" + pad("INVOICES.CSV", 26) + "      " + "20261204" + "1530450001" + pad("O0013PARTNER", 25) + pad("O0013FREIGHTCTL", 25) +
		pad("O0013FREIGHTCTL", 25) + "13" + "007" + "DUPLICA" + "\x00\x02\xab\xcd" + "\x00\x00")
	n, err := ParseNERP(raw)
	if err != nil || n.Dataset != "INVOICES.CSV" || n.Reason != 13 || n.Text != "DUPLICA" || !bytes.Equal(n.Hash, []byte{0xab, 0xcd}) || len(n.Signature) != 0 {
		t.Fatalf("%+v %v", n, err)
	}
	if _, err = ParseNERP(raw[:len(raw)-1]); err == nil {
		t.Fatal("truncated NERP parsed")
	}
	// Building it gives the same octets, and parses back.
	built, err := n.Marshal()
	if err != nil || !bytes.Equal(built, raw) {
		t.Fatalf("marshal: %v\n%q\n%q", err, built, raw)
	}
	content, err := n.SignedContent()
	if err != nil || string(content) != pad("INVOICES.CSV", 26)+"20261204"+"1530450001"+pad("O0013PARTNER", 25)+pad("O0013FREIGHTCTL", 25)+pad("O0013FREIGHTCTL", 25)+"\xab\xcd" {
		t.Fatalf("signed content %q %v", content, err)
	}
	// The reserved field is six octets: three would shift the date.
	if _, err = ParseNERP([]byte("N" + pad("INVOICES.CSV", 26) + "   " + "20261204" + "1530450001" + pad("O0013PARTNER", 25) + pad("O0013FREIGHTCTL", 25) +
		pad("O0013FREIGHTCTL", 25) + "13" + "007" + "DUPLICA" + "\x00\x02\xab\xcd" + "\x00\x00")); err == nil {
		t.Fatal("a NERP with a three-octet reserved field parsed")
	}
}

func pad(s string, n int) string { return s + strings.Repeat(" ", n-len(s)) }

// restartingReceiver holds the first held octets of the file from an
// earlier, interrupted attempt and answers restart requests with at most
// those whole blocks.
type restartingReceiver struct {
	fakeReceiver
	held   []byte
	asked  int64
	answer int64
}

type restartingTransfer struct {
	fakeTransfer
	rr *restartingReceiver
}

func (r *restartingReceiver) StartFile(ctx context.Context, f *SFID) (Transfer, *Answer) {
	return &restartingTransfer{fakeTransfer{&r.fakeReceiver, f}, r}, nil
}

func (t *restartingTransfer) RestartAt(_ context.Context, requested int64) (int64, error) {
	t.rr.asked = requested
	t.rr.answer = min(requested, int64(len(t.rr.held))/1024)
	return t.rr.answer, nil
}

func (t *restartingTransfer) Receive(ctx context.Context, data io.Reader, finish func() error) error {
	rest, err := io.ReadAll(data)
	if err != nil {
		return err
	}
	if err = finish(); err != nil {
		return err
	}
	t.r.files[t.f.Dataset] = append(append([]byte(nil), t.rr.held[:t.rr.answer*1024]...), rest...)
	e, _ := (&EERP{Dataset: t.f.Dataset, Date: t.f.Date, Time: t.f.Time, Destination: t.f.Originator, Originator: t.f.Destination}).Marshal()
	t.r.owed = append(t.r.owed, e)
	return nil
}

func TestInitiatorResumesWhereTheResponderHoldsTheFile(t *testing.T) {
	content := bytes.Repeat([]byte("ORDER;4711;2026-12-04;PART-0815;12;PCS\r\n"), 3000) // 120000 octets
	rcfg := ResponderConfig{OwnCode: "O0013000000FREIGHTCTL", OwnPassword: []byte("OWNPW"), PartnerCode: "O0013000000PARTNER",
		PartnerPassword: func(p []byte) bool { return string(p) == "PARTNER1" }, BufferSize: 2048, Credit: 2, Timeout: 5 * time.Second, Restart: true}
	for _, tc := range []struct {
		name                string
		held                int
		resumeFrom          int64
		restartAgreed       bool
		wantAsked, wantFrom int64
	}{
		{"partner holds less than was sent", 50 * 1024, 90000, true, 87, 50 * 1024},
		{"partner holds more than was sent", 100 * 1024, 30000, true, 29, 29 * 1024},
		{"restart not offered by this side", 100 * 1024, 90000, false, 0, 0},
	} {
		recv := &restartingReceiver{fakeReceiver: fakeReceiver{files: map[string][]byte{}}, held: content[:tc.held]}
		cfg := callerConfig()
		cfg.Restart = tc.restartAgreed
		var eerps int
		out, err, served := call(t, recv, rcfg, cfg, &Offer{SFID: testSFID(), Data: bytes.NewReader(content), Units: int64(len(content)), ResumeFrom: tc.resumeFrom}, acceptAll(&eerps))
		if err != nil || served != nil || !out.Accepted {
			t.Fatalf("%s: %+v %v %v", tc.name, out, err, served)
		}
		if recv.asked != tc.wantAsked || out.Restarted != tc.wantFrom || out.Sent != int64(len(content))-tc.wantFrom {
			t.Fatalf("%s: asked %d, restarted %d, sent %d", tc.name, recv.asked, out.Restarted, out.Sent)
		}
		if !bytes.Equal(recv.files["INVOICES.CSV"], content) || eerps != 1 {
			t.Fatalf("%s: stored %d of %d octets", tc.name, len(recv.files["INVOICES.CSV"]), len(content))
		}
	}
}

// F and V files go out record by record and come back in the same stored
// form through this package's own responder; EFIDRCNT is the exact count.
func TestInitiatorSendsFixedAndVariableRecords(t *testing.T) {
	var fixed, variable []byte
	var vRecords, vUnits int64
	for i := 0; i < 400; i++ {
		fixed = append(fixed, []byte(fmt.Sprintf("ORDER%06d;PART-0815;12;PCS;2026-12-04  ", i))[:40]...)
		n := []int{0, 1, 62, 63, 64, 126, 127, 200}[i%8]
		variable = append(variable, byte(n>>8), byte(n))
		variable = append(variable, bytes.Repeat([]byte{byte('A' + i%26)}, n)...)
		vRecords, vUnits = vRecords+1, vUnits+int64(n)
	}
	for _, tc := range []struct {
		format         byte
		length         int64
		data           []byte
		records, units int64
	}{{'F', 40, fixed, 400, int64(len(fixed))}, {'V', 200, variable, vRecords, vUnits}} {
		records, units, err := MeasureRecords(bytes.NewReader(tc.data), tc.format, tc.length, nil)
		if err != nil || records != tc.records || units != tc.units {
			t.Fatalf("%c measure: %d %d %v", tc.format, records, units, err)
		}
		recv := &fakeReceiver{files: map[string][]byte{}}
		f := testSFID()
		f.Format, f.RecordLength = tc.format, tc.length
		var eerps int
		out, err, served := call(t, recv, ResponderConfig{}, callerConfig(), &Offer{SFID: f, Data: bytes.NewReader(tc.data), Units: tc.units}, acceptAll(&eerps))
		if err != nil || served != nil || !out.Accepted || out.Sent != tc.units {
			t.Fatalf("%c: %+v %v %v", tc.format, out, err, served)
		}
		if !bytes.Equal(recv.files["INVOICES.CSV"], tc.data) {
			t.Fatalf("%c: received %d octets, sent %d in stored form", tc.format, len(recv.files["INVOICES.CSV"]), len(tc.data))
		}
	}
	for name, tc := range map[string]struct {
		format byte
		length int64
		data   []byte
	}{
		"partial fixed record": {'F', 40, fixed[:79]},
		"overlong variable":    {'V', 100, variable},
		"cut length":           {'V', 200, append(bytes.Clone(variable), 0)},
		"cut variable record":  {'V', 200, variable[:len(variable)-1]},
	} {
		if _, _, err := MeasureRecords(bytes.NewReader(tc.data), tc.format, tc.length, nil); err == nil {
			t.Errorf("%s: measured", name)
		}
	}
}
