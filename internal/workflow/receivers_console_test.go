package workflow

import (
	"bytes"
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/store"
)

var referenceDigest = regexp.MustCompile(`("[a-z_]+_reference_sha256":")[0-9a-f]{64}"`)

// plain gives the digests of paths to secrets a value that no scanner takes for a
// key. Everything else is what the server writes.
func plain[T any](t *testing.T, v T) (out T) {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil || json.Unmarshal(referenceDigest.ReplaceAll(raw, []byte("${1}"+strings.Repeat("e", 64)+`"`)), &out) != nil {
		t.Fatal(err)
	}
	return out
}

// The console reads exactly what the server writes about connections and steps
// over the protocols beside SFTP and FTPS, and works out the same digests. This
// file is the same on both sides (web/tests/workflow-receivers.test.mjs); set
// FREIGHTCTL_WRITE_FIXTURE=1 to write it anew after a change that is meant.
func TestTheConsoleReadsWhatTheServerWritesAboutReceivers(t *testing.T) {
	const id, run = "4b0a8c55-0000-4000-8000-000000000009", "4b0a8c55-0000-4000-8000-00000000000a"
	type said struct {
		Protocol   string                           `json:"protocol"`
		Connection ConnectionView                   `json:"connection"`
		Workflow   Definition                       `json:"workflow"`
		Effect     Effect                           `json:"effect"`
		Hash       string                           `json:"effect_sha256"`
		Review     store.OutboundDispatchDefinition `json:"review"`
		ReviewHash string                           `json:"review_sha256"`
	}
	all := []said{}
	for _, protocol := range delivery.StepProtocols[2:] {
		r := receivers("server.partner.example:443")[protocol]
		raw, hash, err := digest(ConnectionDefinition{Schema: 6, Directory: r.Directory, Send: r.Send})
		if err != nil {
			t.Fatal(err)
		}
		view, err := viewConnection(&store.Configuration{ID: id, Version: 2, Definition: raw, Hash: hash, State: "active", Revision: 1})
		if err != nil {
			t.Fatal(protocol, err)
		}
		ref := Reference{ID: id, Version: 2, Hash: hash}
		step := Step{ID: "send", Kind: protocol + ".deliver", Connection: ref, Filename: "payroll.csv"}
		effect := Effect{StepID: step.ID, Connection: ref, Address: view.Address, Directory: view.Directory, FinalNamePattern: delivery.Upcoming + "-" + step.Filename}
		effect.over(view, step.Filename)
		view, effect = plain(t, view), plain(t, effect)
		_, effectHash, _ := digest(effect)
		// A delivery that a run made, as its second person reviews it.
		bound := delivery.Definition{Directory: r.Directory, Filename: step.Filename}
		r.Send.Bind(&bound)
		_, workflowHash, _ := digest(protocol)
		done := plain(t, *r.Send.Effect(r.Directory, step.Filename))
		text, _ := json.Marshal(done)
		text = bytes.ReplaceAll(text, []byte(`\u003cdelivery UUID\u003e`), []byte(run))
		if json.Unmarshal(text, &done) != nil {
			t.Fatal(protocol)
		}
		done.Workflow = &store.ExecutionBinding{WorkflowID: id, WorkflowVersion: 1, WorkflowHash: workflowHash, RunID: run, StepID: "send", ConnectionID: id, ConnectionVersion: 2, ConnectionHash: hash}
		review := store.OutboundDispatchDefinition{Schema: bound.Schema, Author: id, Authority: 1, Reviewer: run, ReviewerAuthority: 1, Policy: store.ApprovalPolicyBinding{Revision: 1, Mode: "independent"}, DeliveryID: run, DeliveryRevision: 2, DeliveryHash: workflowHash,
			Source: store.File{ID: id, Size: 20, SHA256: workflowHash, Policy: "integrity-only-v1", EventID: id}, StorageID: id, Root: "/", Effect: done, AttemptLimit: delivery.MaxAttempts}
		_, reviewHash, _ := digest(review)
		all = append(all, said{protocol, view, Definition{Schema: 1, Name: "Nightly over " + protocol, Steps: []Step{step}}, effect, effectHash, review, reviewHash})
	}
	want, err := json.MarshalIndent(all, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	want = append(want, '\n')
	const file = "../../web/tests/fixtures/workflow-receivers.json"
	if os.Getenv("FREIGHTCTL_WRITE_FIXTURE") != "" {
		if err = os.WriteFile(file, want, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if have, err := os.ReadFile(file); err != nil || !bytes.Equal(have, want) {
		t.Fatal("the console's test reads something else than the server writes", err)
	}
}
