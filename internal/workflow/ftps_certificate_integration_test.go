//go:build integration

package workflow

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestGovernedFTPSNamesAnExpiredOrUntrustedReceiverCertificate delivers to a
// real freightctl FTPS receiver, explicit and implicit, whose certificate
// either expired an hour ago or is not from the authority the destination
// pins. The sender refuses before authenticating, says which
// (receiver_certificate_expired or receiver_certificate_untrusted) instead
// of a generic connection failure, keeps the delivery for a retry, and the
// receiver holds nothing.
func TestGovernedFTPSNamesAnExpiredOrUntrustedReceiverCertificate(t *testing.T) {
	code := func(d *store.Delivery) string {
		if d == nil {
			return ""
		}
		var o map[string]any
		_ = json.Unmarshal(d.Observation, &o)
		s, _ := o["code"].(string)
		return s
	}
	for _, implicit := range []bool{false, true} {
		mode := "explicit"
		if implicit {
			mode = "implicit"
		}
		for _, c := range []struct {
			name, want string
			expired    bool
		}{{"expired", "receiver_certificate_expired", true}, {"untrusted", "receiver_certificate_untrusted", false}} {
			t.Run(mode+"/"+c.name, func(t *testing.T) {
				f, s, reviewer, account := outboundFixture(t)
				notBefore, notAfter := time.Now().Add(-time.Minute), time.Now().Add(time.Hour)
				if c.expired {
					notBefore, notAfter = time.Now().Add(-48*time.Hour), time.Now().Add(-time.Hour)
				}
				r, spec, _ := governedFTPSReceiverValid(t, implicit, notBefore, notAfter)
				if !c.expired {
					// The destination pins another authority than the one that
					// issued the receiver's certificate.
					other := filepath.Join(t.TempDir(), "other.pem")
					if err := secure.DevCertificate(other, other+".key"); err != nil {
						t.Fatal(err)
					}
					pem, err := os.ReadFile(other)
					if err != nil {
						t.Fatal(err)
					}
					spec.Destination.CAFile, spec.Destination.CASHA256 = other, secure.Digest(pem)
				}
				d, _ := queueFTPS(t, f, s, spec)
				approveFTPS(t, f, s, d, reviewer, account)
				out, err := s.Work(f.ctx, f.scope, d.ID)
				if err != nil || out == nil || out.State != "retry" || code(out) != c.want {
					state := ""
					if out != nil {
						state = out.State
					}
					t.Fatalf("%s receiver: %v, state %q, code %q, want retry %q", c.name, err, state, code(out), c.want)
				}
				if _, err := r.s.Custody.StatPath(r.ctx, r.scope, "/inbox/"+d.ID+"-payroll.csv"); !errors.Is(err, store.ErrNotFound) {
					t.Fatal("the receiver holds a file after a refused identity", err)
				}
			})
		}
	}
}

// TestGovernedFTPSWarnsBeforeTheReceiverCertificateExpires delivers to a
// real freightctl FTPS receiver whose certificate is valid for three more
// days. The delivery succeeds and its receipt records when that certificate
// expires; Attention then lists the receiver under
// partner_certificate_expiry for a seven-day horizon (expires_soon, at the
// exact expiry) and not for a one-day horizon.
func TestGovernedFTPSWarnsBeforeTheReceiverCertificateExpires(t *testing.T) {
	f, s, reviewer, account := outboundFixture(t)
	notAfter := time.Now().Add(72 * time.Hour).UTC().Truncate(time.Second)
	_, spec, _ := governedFTPSReceiverValid(t, true, time.Now().Add(-time.Minute), notAfter)
	d, _ := queueFTPS(t, f, s, spec)
	approveFTPS(t, f, s, d, reviewer, account)
	done, err := s.Work(f.ctx, f.scope, d.ID)
	if err != nil || done.State != "succeeded" {
		t.Fatal("delivery to a receiver with a valid certificate", err)
	}
	var receipt map[string]any
	if json.Unmarshal(done.Observation, &receipt) != nil || receipt["receiver_certificate_not_after"] != notAfter.Format(time.RFC3339) {
		t.Fatalf("the receipt did not record the receiver certificate's expiry: %v", receipt["receiver_certificate_not_after"])
	}
	section := func(horizon time.Duration) store.AttentionSection {
		t.Helper()
		a, err := f.s.Custody.DB.Attention(f.ctx, f.scope, horizon)
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range a.Sections {
			if x.Kind == "partner_certificate_expiry" {
				return x
			}
		}
		t.Fatal("no partner_certificate_expiry section")
		return store.AttentionSection{}
	}
	week := section(7 * 24 * time.Hour)
	if !week.Visible || len(week.Items) != 1 || week.Items[0].ResourceID != d.ID || week.Items[0].Label != spec.Destination.Address ||
		week.Items[0].Detail != "expires_soon" || !week.Items[0].At.Equal(notAfter) {
		t.Fatalf("seven-day attention: %+v", week)
	}
	if day := section(24 * time.Hour); !day.Visible || len(day.Items) != 0 {
		t.Fatalf("one-day attention listed a certificate valid for three days: %+v", day)
	}
}
