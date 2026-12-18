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
