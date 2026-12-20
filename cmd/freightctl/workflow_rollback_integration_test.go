//go:build integration

package main

import (
	"encoding/json"
	"errors"
	"strconv"
	"testing"

	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

// qualifyWorkflowRollbackCLI rolls a workflow back to its first version
// through the CLI: workflow-rollback drafts version 1's exact definition as
// version 3, an ordinary draft that workflow-approve then approves, and
// workflow-diff shows version 3 holding version 1's definition again. A
// rerun with the same key replays; a stale --expected-version is refused.
func qualifyWorkflowRollbackCLI(t *testing.T, administrator string, connection workflow.ConnectionView, command func(string, string, ...string) ([]byte, error), requestFile func(any) string) {
	t.Helper()
	configuration := func(raw []byte, err error) (store.Configuration, bool) {
		t.Helper()
		var r workflow.Result
		var c store.Configuration
		if err != nil || json.Unmarshal(raw, &r) != nil || json.Unmarshal(r.Resource, &c) != nil {
			t.Fatalf("CLI workflow result: %v %s", err, raw)
		}
		return c, r.Replayed
	}
	approve := func(c store.Configuration, key string) {
		t.Helper()
		if _, err := command(administrator, "workflow-approve", "-workflow-id", c.ID, "-version", strconv.Itoa(c.Version), "-definition-hash", c.Hash,
			"-expected-revision", strconv.FormatInt(c.Revision, 10), "-idempotency-key", key); err != nil {
			t.Fatal("CLI workflow approval", err)
		}
	}
	d := workflow.Definition{Schema: 1, Name: "CLI rollback", Steps: []workflow.Step{{ID: "send", Kind: "sftp.deliver",
		Connection: workflow.Reference{ID: connection.ID, Version: connection.Version, Hash: connection.Hash}, Filename: "first.csv"}}}
	v1, _ := configuration(command(administrator, "workflow-draft", "-request-file", requestFile(workflow.DraftRequest{Definition: d}), "-idempotency-key", "cli-rollback-v1"))
	approve(v1, "cli-rollback-v1-approve")
	d.Steps[0].Filename = "changed.csv"
	v2, _ := configuration(command(administrator, "workflow-draft", "-request-file", requestFile(workflow.DraftRequest{ID: v1.ID, ExpectedVersion: 1, Definition: d}), "-idempotency-key", "cli-rollback-v2"))
	approve(v2, "cli-rollback-v2-approve")

	rollback := []string{"-workflow-id", v1.ID, "-version", "1", "-definition-hash", v1.Hash, "-expected-version", "2", "-idempotency-key", "cli-rollback"}
	v3, replayed := configuration(command(administrator, "workflow-rollback", rollback...))
	if replayed || v3.ID != v1.ID || v3.Version != 3 || v3.State != "draft" || v3.Hash != v1.Hash {
		t.Fatalf("CLI rollback: %+v", v3)
	}
	if again, replayed := configuration(command(administrator, "workflow-rollback", rollback...)); !replayed || again.Version != 3 {
		t.Fatalf("CLI rollback rerun: %+v", again)
	}
	if _, err := command(administrator, "workflow-rollback", "-workflow-id", v1.ID, "-version", "1", "-definition-hash", v1.Hash, "-expected-version", "2",
		"-idempotency-key", "cli-rollback-stale"); !errors.Is(err, store.ErrRevision) {
		t.Fatal("a stale --expected-version", err)
	}
	approve(v3, "cli-rollback-v3-approve")
	raw, err := command(administrator, "workflow-diff", "-workflow-id", v1.ID, "-against-version", "2", "-version", "3")
	var difference workflow.Difference
	if err != nil || json.Unmarshal(raw, &difference) != nil || difference.FromVersion != 2 || difference.ToVersion != 3 || difference.ToHash != v1.Hash ||
		len(difference.After.Steps) != 1 || difference.After.Steps[0].Filename != "first.csv" || difference.Before.Steps[0].Filename != "changed.csv" {
		t.Fatalf("CLI diff of the rollback: %v %s", err, raw)
	}
}
