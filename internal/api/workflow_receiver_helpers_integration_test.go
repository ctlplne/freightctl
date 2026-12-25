//go:build integration && (s3peer || azurepeer || gcspeer || jetstreampeer) && (linux || darwin)

package api

import (
	"bytes"
	"encoding/json"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

// byWorkflow registers a receiver as a connection and runs a workflow whose only
// step sends one file there. approve is the journey's own second person. It
// returns the delivery when the run has ended well.
func byWorkflow(t *testing.T, c *custody.Service, scope store.Scope, to delivery.Receiver, data []byte, approve func(*store.Delivery)) *store.Delivery {
	t.Helper()
	flows, engine := &workflow.Service{Custody: c}, &delivery.Service{Custody: c}
	file, _, err := c.Accept(t.Context(), scope, "nightly-file", int64(len(data)), secure.Digest(data), bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	made := func(r *workflow.Result, err error, into any) {
		t.Helper()
		if err != nil || json.Unmarshal(r.Resource, into) != nil {
			t.Fatal(err)
		}
	}
	var connection workflow.ConnectionView
	r, err := flows.RegisterConnection(t.Context(), scope, "nightly-connection", workflow.ConnectionRequest{Send: &to})
	made(r, err, &connection)
	var cfg store.Configuration
	r, err = flows.Draft(t.Context(), scope, "nightly-draft", workflow.DraftRequest{Definition: workflow.Definition{Schema: 1, Name: "Nightly", Steps: []workflow.Step{{ID: "send", Kind: to.Protocol() + ".deliver",
		Connection: workflow.Reference{ID: connection.ID, Version: connection.Version, Hash: connection.Hash}, Filename: "nightly.csv"}}}})
	made(r, err, &cfg)
	if _, err = flows.Decide(t.Context(), scope, cfg.ID, 1, "nightly-approve", "approve", workflow.Decision{Hash: cfg.Hash, Revision: 1}); err != nil {
		t.Fatal(err)
	}
	var run store.WorkflowRun
	r, err = flows.Run(t.Context(), scope, "nightly-run", workflow.RunRequest{Workflow: workflow.Reference{ID: cfg.ID, Version: 1, Hash: cfg.Hash}, FileID: file.ID})
	made(r, err, &run)
	status, err := flows.Status(t.Context(), scope, run.ID)
	if err != nil {
		t.Fatal(err)
	}
	d, err := engine.Status(t.Context(), scope, status.Steps[0].DeliveryID)
	if err != nil {
		t.Fatal(err)
	}
	approve(d)
	worked, err := flows.Work(t.Context(), scope, run.ID, "nightly-work")
	if err != nil || worked.Status.ObservedState != "succeeded" || worked.Status.Steps[0].State != "succeeded" {
		t.Fatalf("the run over %s: %+v %v", to.Protocol(), worked, err)
	}
	return d
}
