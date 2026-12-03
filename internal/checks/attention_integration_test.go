//go:build integration

package checks

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// Held and rejected intake files are real check rows here, produced by the
// same policy, custody and check runner as production, not inserted rows.
func TestAttentionListsHeldAndRejectedIntakeFilesForTheirOwnerOnly(t *testing.T) {
	f := setup(t)
	s, _, held := policyAndFile(t, f, goodCSV, true)
	accept := func(key, text string) *store.File {
		t.Helper()
		file, _, err := f.wf.Custody.Accept(f.ctx, f.scope, key, int64(len(text)), secure.Digest([]byte(text)), strings.NewReader(text))
		if err != nil {
			t.Fatal(err)
		}
		return file
	}
	rejected := accept("attention-rejected", "account,amount,day\nprivate-value,1e9,2026-10-28\n")
	if _, err := s.Run(f.ctx, f.scope, rejected.ID, "attention-parse"); err != nil {
		t.Fatal(err)
	}
	passed := accept("attention-passed", "account,amount,day\n0002,2.02,2026-10-29\n")
	if _, err := s.Run(f.ctx, f.scope, passed.ID, "attention-pass"); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{}
	for _, id := range []string{held.ID, rejected.ID, passed.ID} {
		c := getCheck(t, s, f, id)
		want[id] = c.State + ":" + c.Code
	}
	if !strings.HasPrefix(want[held.ID], "held:") || !strings.HasPrefix(want[rejected.ID], "rejected:") || strings.HasPrefix(want[passed.ID], "held:") || strings.HasPrefix(want[passed.ID], "rejected:") {
		t.Fatalf("fixture states: %v", want)
	}

	a, err := f.wf.Custody.DB.Attention(f.ctx, f.scope, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	var section store.AttentionSection
	for _, s := range a.Sections {
		if s.Kind == "held_files" {
			section = s
		}
	}
	if !section.Visible || section.Truncated || len(section.Items) != 2 {
		t.Fatalf("held files: %+v", section)
	}
	for _, item := range section.Items {
		if item.Detail != want[item.ResourceID] || item.ResourceID == passed.ID || item.At.IsZero() || item.At.After(a.ObservedAt) {
			t.Fatalf("held item %+v, want %v", item, want)
		}
		if strings.Contains(item.Detail, "private-value") || item.Label != "" {
			t.Fatalf("held item leaked file content: %+v", item)
		}
	}
	if section.Items[0].At.After(section.Items[1].At) {
		t.Fatalf("held files not oldest first: %+v", section.Items)
	}

	// Another account in the same partner sees its own (empty) list, never
	// this account's held files.
	token := filepath.Join(t.TempDir(), "other.token")
	if err = secure.WriteToken(token); err != nil {
		t.Fatal(err)
	}
	if err = store.Provision(f.ctx, f.adminPath, f.scope.Tenant, f.scope.Partner, token); err != nil {
		t.Fatal(err)
	}
	secret, err := secure.ReadSecret(token, 64)
	if err != nil {
		t.Fatal(err)
	}
	other := f.scope
	other.TokenHash = secure.Digest(secret.Bytes)
	secret.Close()
	b, err := f.wf.Custody.DB.Attention(f.ctx, other, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range b.Sections {
		if s.Kind == "held_files" && (!s.Visible || len(s.Items) != 0) {
			t.Fatalf("other account saw held files: %+v", s)
		}
	}
}
