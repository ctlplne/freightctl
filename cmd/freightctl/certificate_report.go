package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// A pinned certificate is one a delivery definition names by protected
// reference and SHA-256: a partner's receipt-signing, EERP or encryption
// certificate, or one of our own signing certificates. When it expires,
// signatures and receipts stop verifying, so certificate-report reads every
// one the caller's recent deliveries rely on and says when each expires.
type pinnedCertificate struct {
	Role       string    `json:"role"`
	Reference  string    `json:"reference"`
	SHA256     string    `json:"certificate_sha256"`
	Subject    string    `json:"subject,omitempty"`
	NotAfter   time.Time `json:"not_after,omitzero"`
	State      string    `json:"state"`
	Deliveries int       `json:"deliveries"`
	// Preparations counts AS2 messages prepared, not yet necessarily
	// sent, that pin this certificate.
	Preparations int       `json:"preparations,omitempty"`
	LastUsedAt   time.Time `json:"last_used_at"`
}

var pinShape = regexp.MustCompile(`^[0-9a-f]{64}$`)

// pinnedReferences walks one delivery definition for every
// "<role>_certificate_reference" with its "<role>_certificate_sha256" pin
// beside it, naming each by the protocol block it sits in. A pin with no
// reference beside it (AS2 keeps its own signing and the partner's
// encryption certificate files out of the definition) is listed with an
// empty reference, for the operator to supply with -certificate-file.
func pinnedReferences(definition json.RawMessage) []pinnedCertificate {
	var top map[string]any
	if json.Unmarshal(definition, &top) != nil {
		return nil
	}
	var out []pinnedCertificate
	var walk func(protocol string, v any)
	walk = func(protocol string, v any) {
		switch o := v.(type) {
		case map[string]any:
			for k, value := range o {
				if ref, ok := value.(string); ok && strings.HasSuffix(k, "_certificate_reference") && ref != "" {
					pin, _ := o[strings.TrimSuffix(k, "_reference")+"_sha256"].(string)
					if pinShape.MatchString(pin) {
						out = append(out, pinnedCertificate{Role: protocol + "/" + strings.TrimSuffix(k, "_certificate_reference"), Reference: ref, SHA256: pin})
					}
				}
				if pin, ok := value.(string); ok && strings.HasSuffix(k, "_certificate_sha256") && pinShape.MatchString(pin) {
					if _, referenced := o[strings.TrimSuffix(k, "_sha256")+"_reference"]; !referenced {
						out = append(out, pinnedCertificate{Role: protocol + "/" + strings.TrimSuffix(k, "_certificate_sha256"), SHA256: pin})
					}
				}
				walk(protocol, value)
			}
		case []any:
			for _, item := range o {
				walk(protocol, item)
			}
		}
	}
	for protocol, block := range top {
		if _, ok := block.(map[string]any); ok {
			walk(protocol, block)
		}
	}
	return out
}

func runCertificateReport(args []string, stdout, stderr io.Writer) error {
	f := flag.NewFlagSet("certificate-report", flag.ContinueOnError)
	f.SetOutput(stderr)
	dsn := f.String("dsn-file", ".private/pg-runtime.dsn", "protected runtime database reference")
	token := f.String("token-file", ".private/token", "protected token reference of a root account that may read and deliver")
	tenant := f.String("tenant", "", "tenant UUID")
	partner := f.String("partner", "", "partner UUID")
	since := f.Duration("since", 30*24*time.Hour, "read deliveries whose state changed this recently, 1h to 400 days")
	limit := f.Int("limit", 10000, "most deliveries read, newest first, 1 to 10000")
	soon := f.Duration("expiring-within", 14*24*time.Hour, "a certificate expiring this soon is expires_soon")
	metrics := f.String("metrics-file", "", "Prometheus textfile to replace atomically with each readable certificate's expiry; empty writes none")
	var supplied certificateFiles
	f.Var(&supplied, "certificate-file", "a certificate file for a pin the definitions record without a reference (AS2's own signing and the partner's encryption certificate); repeat, at most 64")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || *tenant == "" || *partner == "" || *soon <= 0 {
		return errors.New("certificate-report needs -tenant, -partner and a positive -expiring-within")
	}
	secret, err := secure.ReadSecret(*token, 64)
	if err != nil {
		return err
	}
	scope := store.Scope{Tenant: *tenant, Partner: *partner, TokenHash: secure.Digest(secret.Bytes)}
	secret.Close()
	ctx := context.Background()
	db, err := store.Open(ctx, *dsn)
	if err != nil {
		return err
	}
	defer db.Pool.Close()
	uses, err := db.RecentDeliveryDefinitions(ctx, scope, *since, *limit)
	if err != nil {
		return err
	}
	// AS2 messages prepared but perhaps not sent yet pin certificates too;
	// their definitions are read as an "as2" block, as a delivery's.
	prepared, err := db.RecentAS2Preparations(ctx, scope, *since, *limit)
	if err != nil {
		return err
	}
	found := map[[3]string]*pinnedCertificate{}
	count := func(u store.DeliveryDefinitionUse, definition json.RawMessage, preparation bool) {
		for _, p := range pinnedReferences(definition) {
			key := [3]string{p.Role, p.Reference, p.SHA256}
			c := found[key]
			if c == nil {
				c = &pinnedCertificate{Role: p.Role, Reference: p.Reference, SHA256: p.SHA256}
				found[key] = c
			}
			if preparation {
				c.Preparations++
			} else {
				c.Deliveries++
			}
			if u.ChangedAt.After(c.LastUsedAt) {
				c.LastUsedAt = u.ChangedAt.UTC()
			}
		}
	}
	for _, u := range uses {
		count(u, u.Definition, false)
	}
	for _, u := range prepared {
		count(u, json.RawMessage(`{"as2":`+string(u.Definition)+`}`), true)
	}
	// Supplied files are matched to recorded pins by their SHA-256.
	byPin := map[string]string{}
	for _, path := range supplied {
		raw, err := readBounded(path, 64<<10)
		if err != nil {
			return fmt.Errorf("certificate file %s: %w", path, err)
		}
		byPin[secure.Digest(raw)] = path
	}
	now := time.Now()
	report := make([]pinnedCertificate, 0, len(found))
	for _, c := range found {
		if c.Reference == "" {
			if c.Reference = byPin[c.SHA256]; c.Reference == "" {
				c.State = "reference_not_recorded"
				report = append(report, *c)
				continue
			}
		}
		notAfter, subject, err := secure.PinnedCertificateFacts(c.Reference, c.SHA256)
		switch {
		case errors.Is(err, secure.ErrPinnedReferenceChanged):
			c.State = "reference_changed"
		case err != nil:
			c.State = "unreadable"
		default:
			c.NotAfter, c.Subject = notAfter.UTC(), subject
			c.State = "ok"
			if !notAfter.After(now) {
				c.State = "expired"
			} else if notAfter.Before(now.Add(*soon)) {
				c.State = "expires_soon"
			}
		}
		report = append(report, *c)
	}
	// Soonest expiry first; certificates that could not be read last, so
	// the list reads as a to-do list.
	sort.Slice(report, func(i, j int) bool {
		a, b := report[i], report[j]
		if a.NotAfter.IsZero() != b.NotAfter.IsZero() {
			return !a.NotAfter.IsZero()
		}
		if !a.NotAfter.Equal(b.NotAfter) {
			return a.NotAfter.Before(b.NotAfter)
		}
		return a.Role+a.Reference < b.Role+b.Reference
	})
	if *metrics != "" {
		if err = writePinnedCertificateMetrics(*metrics, report); err != nil {
			return err
		}
	}
	return json.NewEncoder(stdout).Encode(map[string]any{"observed_at": now.UTC(), "since_seconds": int64(*since / time.Second), "deliveries": len(uses), "as2_preparations": len(prepared), "certificates": report})
}

// writePinnedCertificateMetrics replaces path atomically, readable by
// node_exporter's textfile collector: one expiry gauge per readable
// certificate, named by role and the first 16 hex digits of its pin, and
// one 0/1 gauge for whether every certificate could be read as pinned.
func writePinnedCertificateMetrics(path string, report []pinnedCertificate) error {
	var b strings.Builder
	b.WriteString("# HELP freightctl_pinned_certificate_expiry_timestamp_seconds Unix time when a certificate recent deliveries pin stops being valid.\n")
	b.WriteString("# TYPE freightctl_pinned_certificate_expiry_timestamp_seconds gauge\n")
	readable, unlocated := 1, 0
	for _, c := range report {
		if c.State == "reference_not_recorded" {
			unlocated++
			continue
		}
		if c.NotAfter.IsZero() {
			readable = 0
			continue
		}
		fmt.Fprintf(&b, "freightctl_pinned_certificate_expiry_timestamp_seconds{role=%q,certificate_sha256=%q} %d\n", c.Role, c.SHA256[:16], c.NotAfter.Unix())
	}
	b.WriteString("# HELP freightctl_pinned_certificates_readable 1 when every certificate recent deliveries pin still reads and matches its pin.\n")
	b.WriteString("# TYPE freightctl_pinned_certificates_readable gauge\n")
	fmt.Fprintf(&b, "freightctl_pinned_certificates_readable %d\n", readable)
	b.WriteString("# HELP freightctl_pinned_certificates_without_reference Pins recent deliveries record with no certificate file named or supplied; their expiry is unknown.\n")
	b.WriteString("# TYPE freightctl_pinned_certificates_without_reference gauge\n")
	fmt.Fprintf(&b, "freightctl_pinned_certificates_without_reference %d\n", unlocated)
	tmp, err := os.CreateTemp(filepath.Dir(path), ".freightctl-pinned-*.prom")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err = tmp.WriteString(b.String()); err == nil {
		err = tmp.Chmod(0o644)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(name, path)
}

// certificateFiles collects repeated -certificate-file flags.
type certificateFiles []string

func (c *certificateFiles) String() string { return strings.Join(*c, ",") }
func (c *certificateFiles) Set(v string) error {
	if v == "" || len(*c) >= 64 {
		return errors.New("a certificate file path, at most 64")
	}
	*c = append(*c, v)
	return nil
}
