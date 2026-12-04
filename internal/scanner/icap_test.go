package scanner

import (
	"bufio"
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

func icapDefinition(now time.Time) Definition {
	return Definition{Schema: 1, Kind: ICAPBackend, ICAP: &ICAPService{Address: "127.0.0.1:1344", ServerName: "icap.freightctl.test", Service: "/virus_scan?allow204=on&force=on&sizelimit=off"},
		Configuration: "/private/icap-ca.pem", ConfigurationSHA256: strings.Repeat("a", 64), ExpectedVersion: "CI0001-B+g1Xe1UCbAUcn/cP5jQ8wAA",
		ValidUntil: now.Add(time.Hour), MaxBytes: 1 << 20, TimeoutSeconds: 10, MaxResultAgeSeconds: 600}
}

func TestICAPDefinitionPinsAddressNameServiceAndTag(t *testing.T) {
	now := time.Now()
	if err := Validate(icapDefinition(now), now); err != nil {
		t.Fatal(err)
	}
	if v, err := ExpectedEngine(icapDefinition(now)); err != nil || v != (Version{ServiceTag: "CI0001-B+g1Xe1UCbAUcn/cP5jQ8wAA"}) {
		t.Fatal(v, err)
	}
	for name, mutate := range map[string]func(*Definition){
		"socket":          func(d *Definition) { d.Socket = "/tmp/s" },
		"missing service": func(d *Definition) { d.ICAP = nil },
		"dns address":     func(d *Definition) { d.ICAP.Address = "localhost:1344" },
		"zero port":       func(d *Definition) { d.ICAP.Address = "127.0.0.1:0" },
		"any address":     func(d *Definition) { d.ICAP.Address = "0.0.0.0:1344" },
		"zoned address":   func(d *Definition) { d.ICAP.Address = "[fe80::1%en0]:1344" },
		"server name":     func(d *Definition) { d.ICAP.ServerName = "ICAP_bad" },
		"service":         func(d *Definition) { d.ICAP.Service = "virus_scan" },
		"service space":   func(d *Definition) { d.ICAP.Service = "/virus scan" },
		"quoted tag":      func(d *Definition) { d.ExpectedVersion = `CI0001"x` },
		"long tag":        func(d *Definition) { d.ExpectedVersion = strings.Repeat("a", 33) },
		"clamd version":   func(d *Definition) { d.Kind = Backend },
		"relative ca":     func(d *Definition) { d.Configuration = "icap-ca.pem" },
		"far expiry":      func(d *Definition) { d.ValidUntil = now.Add(73 * time.Hour) },
		"huge":            func(d *Definition) { d.MaxBytes = 2 << 30 },
	} {
		d := icapDefinition(now)
		s := *d.ICAP
		d.ICAP = &s
		mutate(&d)
		if Validate(d, now) == nil {
			t.Fatal("accepted", name)
		}
	}
	// A clamd profile cannot carry an ICAP endpoint.
	clamd := Definition{Schema: 1, Kind: Backend, ICAP: &ICAPService{}}
	if Validate(clamd, now) == nil {
		t.Fatal("clamd profile with an ICAP endpoint")
	}
}

func TestICAPCanaryIsMaskedEICAR(t *testing.T) {
	if secure.Digest(canary()) != "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f" {
		t.Fatal("canary is not the standard EICAR test file")
	}
	if bytes.Contains(maskedCanary, []byte("EICAR")) {
		t.Fatal("the binary would carry the contiguous test string")
	}
}

func reply(t *testing.T, text string) (*icapReply, error) {
	t.Helper()
	return readICAPReply(bufio.NewReader(strings.NewReader(strings.ReplaceAll(text, "\n", "\r\n"))))
}

func TestICAPReplyParsingAndVerdicts(t *testing.T) {
	d := icapDefinition(time.Now())
	tag := `ISTag: "CI0001-B+g1Xe1UCbAUcn/cP5jQ8wAA"` + "\n"
	for _, c := range []struct {
		name, text, verdict, detection string
		err                            error
	}{
		{"clean", "ICAP/1.0 204 No Content\nServer: C-ICAP/0.6.5\n" + tag + "\n", "clean", "", nil},
		{"clean null body", "ICAP/1.0 204 No Content\n" + tag + "Encapsulated: null-body=0\n\n", "clean", "", nil},
		{"infection", "ICAP/1.0 200 OK\n" + tag + "X-Infection-Found: Type=0; Resolution=2; Threat=Freightctl.Test.EICAR.UNOFFICIAL;\nX-Violations-Found: 1\n\t-\n\tFreightctl.Test.EICAR.UNOFFICIAL\n\t0\n\t0\nEncapsulated: res-hdr=0, res-body=173\n\n", "detected", "Freightctl.Test.EICAR.UNOFFICIAL", nil},
		{"violations only", "ICAP/1.0 200 OK\n" + tag + "X-Violations-Found: 1\n\t-\n\tWin.Test.EICAR_HDB-1\n\t0\n\t0\n\n", "detected", "Win.Test.EICAR_HDB-1", nil},
		{"modified without finding", "ICAP/1.0 200 OK\n" + tag + "Encapsulated: res-hdr=0, res-body=10\n\n", "blocked", "", nil},
		{"clean that names a virus", "ICAP/1.0 204 No Content\n" + tag + "X-Infection-Found: Type=0; Resolution=2; Threat=X;\n\n", "", "", ErrProtocol},
		{"clean with a body", "ICAP/1.0 204 No Content\n" + tag + "Encapsulated: res-hdr=0, res-body=10\n\n", "", "", ErrProtocol},
		{"other engine", "ICAP/1.0 204 No Content\nISTag: \"CI0001-other\"\n\n", "", "", ErrUnavailable},
		{"unquoted tag", "ICAP/1.0 204 No Content\nISTag: CI0001-B+g1Xe1UCbAUcn/cP5jQ8wAA\n\n", "", "", ErrUnavailable},
		{"engine error", "ICAP/1.0 500 Server Error\n" + tag + "\n", "", "", ErrUnavailable},
		{"continue", "ICAP/1.0 100 Continue\n\n", "", "", ErrProtocol},
		{"bad threat", "ICAP/1.0 200 OK\n" + tag + "X-Infection-Found: Type=0; Threat=<script>;\n\n", "", "", ErrProtocol},
		{"zero violations", "ICAP/1.0 200 OK\n" + tag + "X-Violations-Found: 0\n\t-\n\tX\n\n", "", "", ErrProtocol},
	} {
		r, err := reply(t, c.text)
		if err != nil {
			t.Fatal(c.name, err)
		}
		verdict, detection, err := icapVerdict(d, r)
		if !errors.Is(err, c.err) || verdict != c.verdict || detection != c.detection {
			t.Fatal(c.name, verdict, detection, err)
		}
	}
	for name, text := range map[string]string{
		"http status":      "HTTP/1.1 200 OK\n\n",
		"duplicate tag":    "ICAP/1.0 204 No Content\n" + tag + tag + "\n",
		"fold first":       "ICAP/1.0 204 No Content\n\tfolded\n\n",
		"no colon":         "ICAP/1.0 204 No Content\nISTag\n\n",
		"control":          "ICAP/1.0 204 No Content\nX: \x01\n\n",
		"unterminated":     "ICAP/1.0 204 No Content\n" + tag,
		"oversized header": "ICAP/1.0 204 No Content\nX: " + strings.Repeat("a", icapHeaderLimit) + "\n\n",
	} {
		if _, err := reply(t, text); err == nil {
			t.Fatal("parsed", name)
		}
	}
}
