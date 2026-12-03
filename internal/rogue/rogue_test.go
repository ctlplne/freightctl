package rogue

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

func fixture(t *testing.T) (*Rule, []byte) {
	t.Helper()
	b, err := os.ReadFile("testdata/rule.json")
	if err != nil {
		t.Fatal(err)
	}
	r, err := ParseRule(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	return r, b
}

// The fixture mixes sanctioned partner and listener traffic with a rogue
// SFTP upload, a bulk HTTPS upload to an unknown site, an inbound FTP server
// nobody sanctioned, IPv6 rsync, UDP TFTP, a half-open FTPS attempt and a
// sanctioned host on an unsanctioned port. Browsing, internal and ICMP
// traffic is not a finding.
func TestFixtureFindsEveryUnsanctionedTransferAndNothingElse(t *testing.T) {
	rule, raw := fixture(t)
	f, err := os.Open("testdata/conn.log")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	r, err := Evaluate(rule, raw, f)
	if err != nil {
		t.Fatal(err)
	}
	if r.Result != "findings" || r.Records != 13 || r.Malformed != 0 || r.Truncated || r.Crossing != 11 || r.Transfers != 10 || len(r.InputSHA) != 64 || len(r.RuleSHA) != 64 {
		t.Fatalf("summary: %+v", r)
	}
	if r.Sanctioned["acme-sftp"] != 1 || r.Sanctioned["freightctl-sftp"] != 1 || r.Sanctioned["as2-partners"] != 1 || len(r.Sanctioned) != 3 {
		t.Fatalf("sanctioned: %v", r.Sanctioned)
	}
	want := []Finding{
		{UID: "C2sftp", Direction: "egress", Internal: "10.20.3.7", External: "203.0.113.99", Port: 22, Bytes: 2048, Reason: "unsanctioned_destination", Signal: "transfer_port"},
		{UID: "C3share", Direction: "egress", Internal: "10.20.4.2", External: "192.0.2.50", Port: 443, Bytes: 125829120, Reason: "unsanctioned_destination", Signal: "volume"},
		{UID: "C6ftpd", Direction: "ingress", Internal: "10.20.9.9", External: "198.51.100.77", Port: 21, Bytes: 100, Reason: "unsanctioned_listener", Signal: "transfer_port"},
		{UID: "C8rsync", Direction: "egress", Internal: "2001:db8:20::5", External: "2001:db8:99::1", Port: 873, Bytes: 1048576, Reason: "unsanctioned_destination", Signal: "transfer_port"},
		{UID: "C10tftp", Direction: "egress", Internal: "10.20.5.5", External: "192.0.2.60", Port: 69, Bytes: 512, Reason: "unsanctioned_destination", Signal: "transfer_port"},
		{UID: "C12half", Direction: "egress", Internal: "10.20.6.6", External: "192.0.2.70", Port: 990, Bytes: 0, Reason: "unsanctioned_destination", Signal: "transfer_port"},
		{UID: "C13acmeport", Direction: "egress", Internal: "10.20.3.7", External: "203.0.113.10", Port: 2049, Bytes: 1000, Reason: "unsanctioned_destination", Signal: "transfer_port"},
	}
	if r.FindingCount != len(want) || len(r.Findings) != len(want) {
		t.Fatalf("findings: %+v", r.Findings)
	}
	for i, w := range want {
		g := r.Findings[i]
		g.Time = 0
		if g != w {
			t.Fatalf("finding %d: %+v, want %+v", i, g, w)
		}
	}
}

func TestOnlySanctionedTrafficIsClean(t *testing.T) {
	rule, raw := fixture(t)
	log, _ := os.ReadFile("testdata/conn.log")
	var keep []string
	for _, l := range strings.Split(string(log), "\n") {
		for _, uid := range []string{`"C1acme"`, `"C4browse"`, `"C5inbound"`, `"C7inside"`, `"C9as2"`, `"C11icmp"`} {
			if strings.Contains(l, uid) {
				keep = append(keep, l)
			}
		}
	}
	r, err := Evaluate(rule, raw, strings.NewReader("#separator \\x09\n"+strings.Join(keep, "\n")+"\n"))
	if err != nil || r.Result != "clean" || r.FindingCount != 0 || r.Records != 6 {
		t.Fatalf("%+v %v", r, err)
	}
}

// A record that cannot be read could be the one rogue transfer, so it makes
// the whole evaluation incomplete, never clean.
func TestUnreadableTelemetryIsIncompleteNotClean(t *testing.T) {
	rule, raw := fixture(t)
	good := `{"ts":1,"uid":"Cok","id.orig_h":"10.20.3.7","id.orig_p":1,"id.resp_h":"203.0.113.10","id.resp_p":22,"proto":"tcp","orig_bytes":1}`
	for name, input := range map[string]string{
		"not json":       good + "\n{oops\n",
		"bad address":    good + "\n" + strings.Replace(good, "203.0.113.10", "files.example.net", 1) + "\n",
		"missing port":   good + "\n" + strings.Replace(good, `"id.resp_p":22,`, "", 1) + "\n",
		"negative bytes": good + "\n" + strings.Replace(good, `"orig_bytes":1`, `"orig_bytes":-5`, 1) + "\n",
		"overlong line":  good + "\n" + strings.Repeat("x", 20000) + "\n" + good + "\n",
	} {
		r, err := Evaluate(rule, raw, strings.NewReader(input))
		if err != nil || r.Result != "incomplete" || r.Malformed != 1 || r.FirstMalformedLine != 2 {
			t.Errorf("%s: %+v %v", name, r, err)
		}
	}
	rule.MaxRecords = 1
	r, err := Evaluate(rule, raw, strings.NewReader(good+"\n"+good+"\n"))
	if err != nil || r.Result != "incomplete" || !r.Truncated || r.InputSHA != "" {
		t.Fatalf("record bound: %+v %v", r, err)
	}
}

func TestRuleRefusals(t *testing.T) {
	base := `"schema_version":1,"telemetry":"zeek-conn-json","internal_networks":["10.0.0.0/8"],"transfer_ports":[22],"min_bytes":1`
	for _, bad := range []string{
		`{` + base + `,"extra":1}`,
		`{` + strings.Replace(base, `"10.0.0.0/8"`, `"10.1.0.0/8"`, 1) + `}`,
		`{` + strings.Replace(base, `"10.0.0.0/8"`, `"intranet.local"`, 1) + `}`,
		`{` + strings.Replace(base, `[22]`, `[22,22]`, 1) + `}`,
		`{` + strings.Replace(base, `"min_bytes":1`, `"min_bytes":0`, 1) + `}`,
		`{` + strings.Replace(base, `zeek-conn-json`, `netflow-v9`, 1) + `}`,
		`{` + base + `,"sanctioned_destinations":[{"name":"x","network":"partner.example","ports":[22]}]}`,
		`{` + base + `,"sanctioned_destinations":[{"name":"x","network":"192.0.2.1","ports":[]}]}`,
		`{` + base + `,"sanctioned_listeners":[{"name":"","network":"192.0.2.1","ports":[22]}]}`,
		`{` + base + `,"sanctioned_listeners":[{"name":"x","network":"192.0.2.1","ports":[70000]}]}`,
	} {
		if _, err := ParseRule(strings.NewReader(bad)); err != ErrRule {
			t.Errorf("accepted %s", bad)
		}
	}
	if _, err := ParseRule(strings.NewReader(`{` + base + `}`)); err != nil {
		t.Fatal(err)
	}
}
