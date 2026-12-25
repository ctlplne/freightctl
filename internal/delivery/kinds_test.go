package delivery

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/store"
)

// complete is every with all that a stored definition has.
func complete(t *testing.T, address string) map[string]*Definition {
	t.Helper()
	out := every(t, address)
	dav := davContractDefinition(t)
	dav.DAV.Destination.Address = address
	out["dav"] = &dav
	source := store.File{ID: "4b0a8c55-0000-4000-8000-000000000001", Size: 20, SHA256: strings.Repeat("d", 64), Policy: "integrity-only-v1", EventID: "4b0a8c55-0000-4000-8000-000000000002"}
	made := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	for kind, schema := range map[string]int{"jetstream": 5, "as1": 6, "as3": 7, "s3": 8, "azure": 9, "gcs": 10, "smb": 11, "graph": 15} {
		out[kind].Schema = schema
	}
	out["as1"].AS1.SignedEntitySHA256, out["as3"].AS3.SignedEntitySHA256 = strings.Repeat("f", 64), strings.Repeat("f", 64)
	out["oftp2"] = oftp2Spec(t, source)
	out["oftp2"].OFTP2.Destination.Address = address
	out["pesit"] = &Definition{Schema: 14, PeSIT: &PeSITDefinition{PeSITRequest: *pesitRequest()}, Source: source}
	out["pesit"].PeSIT.Destination.Address = address
	for _, d := range out {
		d.StorageID, d.Root, d.Authority = "4b0a8c55-0000-4000-8000-000000000003", "/", 1
		if d.Filename == "" {
			d.Filename = "invoices.csv"
		}
		if d.Source.ID == "" || d.AS4 == nil {
			d.Source = source
		}
	}
	mintPeSITIdentity(out["pesit"], made)
	return out
}

// A delivery belongs to one step of one run, named in full, or to none. Only
// what a workflow can send over takes such a binding at all.
func TestADeliveryBelongsToOneStepOrToNone(t *testing.T) {
	const id = "4b0a8c55-0000-4000-8000-000000000009"
	exact := store.ExecutionBinding{WorkflowID: id, WorkflowVersion: 1, WorkflowHash: strings.Repeat("a", 64), RunID: id, StepID: "send", ConnectionID: id, ConnectionVersion: 1, ConnectionHash: strings.Repeat("b", 64)}
	steps := 0
	for kind, d := range complete(t, "server.partner.example:443") {
		protocol := protocolEffect(&store.Delivery{ID: id}, d).Protocol
		if protocol == "sftp" || protocol == "ftps" || protocol == "as2" {
			continue // these have tests of their own
		}
		if d.Binding = nil; !validProtocolDefinition(d) {
			t.Fatal(kind, "is refused without a workflow")
		}
		is := slices.Contains(StepProtocols, protocol)
		if is {
			steps++
		}
		whole := exact
		if d.Binding = &whole; validProtocolDefinition(d) != is {
			t.Errorf("%s in a step of a run: %t, want %t", kind, !is, is)
		}
		for part, spoil := range map[string]func(*store.ExecutionBinding){
			"workflow": func(b *store.ExecutionBinding) { b.WorkflowID = "" }, "workflow version": func(b *store.ExecutionBinding) { b.WorkflowVersion = 0 }, "workflow hash": func(b *store.ExecutionBinding) { b.WorkflowHash = "a" },
			"run": func(b *store.ExecutionBinding) { b.RunID = "run" }, "step": func(b *store.ExecutionBinding) { b.StepID = "" },
			"connection": func(b *store.ExecutionBinding) { b.ConnectionID = "" }, "connection version": func(b *store.ExecutionBinding) { b.ConnectionVersion = -1 }, "connection hash": func(b *store.ExecutionBinding) { b.ConnectionHash = strings.Repeat("B", 64) },
		} {
			b := exact
			spoil(&b)
			if d.Binding = &b; validProtocolDefinition(d) {
				t.Errorf("%s takes a binding without its %s", kind, part)
			}
		}
	}
	if steps != len(StepProtocols)-2 {
		t.Fatal("this test knows", steps, "protocols of workflows beside SFTP and FTPS")
	}
}

// A run whose files have arrived has finished, over whatever protocol they went.
func TestAReceiptOverEveryProtocolOfAWorkflowFinishesItsStep(t *testing.T) {
	const id = "4b0a8c55-0000-4000-8000-000000000009"
	at := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	all, known := complete(t, "server.partner.example:443"), 0
	for kind, receipt := range map[string]func(*store.Delivery, *Definition) json.RawMessage{
		"dav": func(d *store.Delivery, x *Definition) json.RawMessage { return davReceipt(d, x, false, at) },
		"jetstream": func(d *store.Delivery, x *Definition) json.RawMessage {
			return jetstreamReceipt(d, x, jetstreamOutcome{Sequence: 1}, false)
		},
		"s3": func(d *store.Delivery, x *Definition) json.RawMessage {
			return s3Receipt(d, x, s3Outcome{ETag: "a"}, true)
		},
		"azure": func(d *store.Delivery, x *Definition) json.RawMessage {
			return azureBlobReceipt(d, x, azureBlobOutcome{ETag: "a"}, true)
		},
		"gcs": func(d *store.Delivery, x *Definition) json.RawMessage {
			return gcsReceipt(d, x, gcsOutcome{Generation: "1"}, false)
		},
		"smb": func(d *store.Delivery, x *Definition) json.RawMessage { return smbReceipt(d, x, false) },
		"graph": func(d *store.Delivery, x *Definition) json.RawMessage {
			return graphDriveReceipt(d, x, graphOutcome{ItemID: "a"}, true)
		},
	} {
		spec := all[kind]
		d := &store.Delivery{ID: id, State: "succeeded"}
		d.Observation = receipt(d, spec)
		if err := verifyCompletedReadback(d, spec, nil); err != nil {
			t.Errorf("%s: %v for %s", kind, err, d.Observation)
		}
		other := *spec
		other.Source.SHA256 = strings.Repeat("0", 64)
		if verifyCompletedReadback(d, &other, nil) == nil {
			t.Error(kind, "takes the receipt of another file")
		}
		d.Observation = json.RawMessage(strings.Replace(string(d.Observation), "observed", "guessed", 1))
		if verifyCompletedReadback(d, spec, nil) == nil {
			t.Error(kind, "takes a receipt that says something else")
		}
		known++
	}
	if known != len(StepProtocols)-2 {
		t.Fatal("this test knows", known, "protocols of workflows beside SFTP and FTPS")
	}
}
