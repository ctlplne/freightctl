package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// Every "<role>_certificate_reference" with its pin beside it is found,
// wherever it sits in the protocol block, and named by that block; a
// reference without a well-formed pin is not.
func TestPinnedReferencesFindEveryPinnedCertificateInADefinition(t *testing.T) {
	pin := strings.Repeat("a", 64)
	definition := json.RawMessage(`{"schema_version":11,"filename":"x.edi",
		"as4":{"keys":{"signer_certificate_reference":"/etc/as4/ours.der","signer_certificate_sha256":"` + pin + `",
			"receiver_certificate_reference":"/etc/as4/partner.der","receiver_certificate_sha256":"` + strings.Repeat("b", 64) + `",
			"encryption_certificate_reference":"/etc/as4/enc.der"},
			"pull":[{"puller_certificate_reference":"/etc/as4/puller.der","puller_certificate_sha256":"` + strings.Repeat("c", 64) + `"}]},
		"source":{"sha256":"` + pin + `"},
		"notes":"receiver_certificate_reference"}`)
	got := pinnedReferences(definition)
	sort.Slice(got, func(i, j int) bool { return got[i].Role < got[j].Role })
	want := []string{"as4/puller /etc/as4/puller.der", "as4/receiver /etc/as4/partner.der", "as4/signer /etc/as4/ours.der"}
	if len(got) != len(want) {
		t.Fatalf("found %+v", got)
	}
	for i, w := range want {
		if got[i].Role+" "+got[i].Reference != w {
			t.Fatalf("found %+v, want %v", got, want)
		}
	}
	if pinnedReferences(json.RawMessage(`not json`)) != nil || len(pinnedReferences(json.RawMessage(`{"oftp2":{"eerp_certificate_reference":"/x","eerp_certificate_sha256":"short"}}`))) != 0 {
		t.Fatal("a malformed definition or pin produced references")
	}
}

// The textfile holds one expiry gauge per readable certificate and whether
// all could be read, replaced whole and readable by the collector.
func TestPinnedCertificateMetricsTextfile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pinned.prom")
	notAfter := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	report := []pinnedCertificate{
		{Role: "as4/receiver", SHA256: strings.Repeat("ab", 32), NotAfter: notAfter, State: "ok"},
		{Role: "as3/recipient", SHA256: strings.Repeat("cd", 32), State: "reference_changed"},
	}
	if err := writePinnedCertificateMetrics(path, report); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("freightctl_pinned_certificate_expiry_timestamp_seconds{role=\"as4/receiver\",certificate_sha256=\"%s\"} %d\n", strings.Repeat("ab", 8), notAfter.Unix())
	if !strings.Contains(string(raw), want) || !strings.HasSuffix(string(raw), "freightctl_pinned_certificates_readable 0\n") || strings.Contains(string(raw), "cdcd") {
		t.Fatalf("textfile:\n%s", raw)
	}
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o644 {
		t.Fatal("textfile mode", st.Mode(), err)
	}
	if out := os.Getenv("FREIGHTCTL_PINNED_TEXTFILE_SAMPLE"); out != "" {
		if err = os.WriteFile(out, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}
