//go:build integration

package checks

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/scanner"
	"github.com/ctlplne/freightctl/internal/store"
)

// An antivirus server usually stands inside the operator's network, which the
// standard rules do not know. Until they do, or while the server's name has no
// address, no file goes there, it stays held, and the check says why instead
// of that the scanner is unavailable.
func TestScannerOutsideTheNetworkRulesIsNamed(t *testing.T) {
	for address, reason := range map[string]string{"10.255.255.1:11344": "network_not_allowed", "nobody.invalid:11344": "scanner_name_unknown"} {
		t.Run(reason, func(t *testing.T) {
			f := setup(t)
			s := &Service{Custody: f.wf.Custody}
			ca := filepath.Join(t.TempDir(), "ca.pem")
			if err := secure.DevCertificate(ca, filepath.Join(t.TempDir(), "ca.key")); err != nil {
				t.Fatal(err)
			}
			pem, _ := os.ReadFile(ca)
			registered, err := s.RegisterScanner(f.ctx, f.scope, "scanner", ScannerRequest{Definition: scanner.Definition{Schema: 1, Kind: scanner.ICAPBackend,
				ICAP: &scanner.ICAPService{Address: address, ServerName: "icap.partner.example", Service: "/virus_scan"}, Configuration: ca, ConfigurationSHA256: secure.Digest(pem),
				ExpectedVersion: "CI0001-tag", ValidUntil: time.Now().UTC().Add(time.Hour), MaxBytes: 1 << 20, TimeoutSeconds: 10, MaxResultAgeSeconds: 600}})
			var view ScannerView
			if err != nil || json.Unmarshal(registered.Resource, &view) != nil {
				t.Fatal("the scanner", err)
			}
			policy := testPolicy(t)
			policy.Scanner = &store.ScannerReference{ID: view.ID, Version: view.Version, Hash: view.Hash}
			if _, err = s.Register(f.ctx, f.scope, "policy", PolicyRequest{Definition: policy}); err != nil {
				t.Fatal(err)
			}
			file, _, err := f.wf.Custody.AcceptAt(f.ctx, f.scope, "held", int64(len(goodCSV)), secure.Digest([]byte(goodCSV)), strings.NewReader(goodCSV), custody.UploadTarget{Path: "/scanned.csv"})
			if err != nil {
				t.Fatal(err)
			}
			if _, err = s.Run(f.ctx, f.scope, file.ID, "scan"); err != nil {
				t.Fatal(err)
			}
			if c := getCheck(t, s, f, file.ID); c.State != "failed" || c.Code != reason || c.ReportHash != "" {
				t.Fatalf("the check says %s %s, want %s", c.State, c.Code, reason)
			}
			if _, _, err = s.Custody.Download(f.ctx, f.scope, file.ID); !errors.Is(err, store.ErrState) {
				t.Fatal("an unscanned file left held custody", err)
			}
		})
	}
}
