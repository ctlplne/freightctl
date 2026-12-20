//go:build integration

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

// qualifyEstateExchangeEvidence runs estate-exchange-evidence-export in the
// middle of a real artifact exchange journey, after the sender cancelled an
// offer: the sender's archive holds that exchange's evidence
// (exchange-evidence/<exchange>.json), which is what exchange-trace-export
// writes for its outgoing view with the v4 profile (the same offer,
// custody acceptance and closure events, artifact and request hash; only
// the current-metadata check time differs between two exports), stock
// tar lists it and estate-verify passes. The recipient's own export is
// refused: it may not list sent exchanges. estate-restore keeps the
// evidence and refuses bindings for it.
func qualifyEstateExchangeEvidence(t *testing.T, sender, recipient string, exchange store.ArtifactExchange, command func(string, string, ...string) ([]byte, error),
	requestFile func(any) string, restore func(archive, bindings string) ([]byte, error)) {
	t.Helper()
	dir := privateCLIDirectory(t)
	export := func(token, name string) (string, estateReceiptsReceipt) {
		t.Helper()
		archive := filepath.Join(dir, name+".tar")
		raw, err := command(token, "estate-exchange-evidence-export", "--output", archive)
		var receipt estateReceiptsReceipt
		if err != nil || json.Unmarshal(raw, &receipt) != nil {
			t.Fatalf("estate-exchange-evidence-export: %v %s", err, raw)
		}
		return archive, receipt
	}
	archive, receipt := export(sender, "sender")
	member := "exchange-evidence/" + exchange.ID + ".json"
	listing, err := exec.Command("tar", "-tf", archive).Output()
	if err != nil {
		t.Fatal("stock tar", err)
	}
	if receipt.Members < 1 || receipt.Kinds["exchange_evidence"] != receipt.Members || receipt.Next != "" || !strings.Contains(string(listing), member) {
		t.Fatalf("the sender's evidence archive: %+v %s", receipt, listing)
	}
	body, err := exec.Command("tar", "-xOf", archive, member).Output()
	if err != nil {
		t.Fatal(err)
	}
	single := filepath.Join(dir, "single.json")
	selection := store.ExchangeTraceExportSelection{ExchangeTraceRequest: store.ExchangeTraceRequest{ID: exchange.ID, Direction: "outgoing", Profile: store.ExchangeEvidenceV4},
		RequestHash: exchange.RequestHash}
	if _, err = command(sender, "exchange-trace-export", "--request-file", requestFile(selection), "--output", single); err != nil {
		t.Fatal("exchange-trace-export", err)
	}
	alone, err := os.ReadFile(single)
	if err != nil {
		t.Fatal(err)
	}
	var archived, exported custody.PortableExchangeTrace
	if json.Unmarshal(body, &archived) != nil || json.Unmarshal(alone, &exported) != nil || archived.Evidence == nil || exported.Evidence == nil {
		t.Fatal("exchange evidence documents")
	}
	archived.Evidence.CheckedAt = exported.Evidence.CheckedAt
	if !reflect.DeepEqual(archived, exported) || archived.Source != selection || archived.Evidence.State != "canceled" || len(archived.Evidence.Events) != 3 {
		t.Fatalf("the archived evidence differs from the exchange's own export: %s", body)
	}
	if err = runEstateVerify([]string{"-input", archive}, &bytes.Buffer{}, &bytes.Buffer{}); err != nil {
		t.Fatal("estate-verify", err)
	}
	// The recipient, who may only read and list, cannot export sent
	// exchanges at all; nothing is written.
	refused := filepath.Join(dir, "recipient.tar")
	if raw, err := command(recipient, "estate-exchange-evidence-export", "--output", refused); !errors.Is(err, store.ErrForbidden) || len(raw) != 0 {
		t.Fatalf("the recipient exported sent exchanges: %v %s", err, raw)
	}
	if _, err := os.Lstat(refused); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a refused export published a file", err)
	}
	write := func(name string, members map[string]map[string]json.RawMessage) string {
		t.Helper()
		data, err := json.Marshal(estateBindings{Schema: 1, Estate: receipt.SHA256, Members: members, References: map[string]workflow.Reference{}})
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, name)
		if err = os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	raw, err := restore(archive, write("kept.json", map[string]map[string]json.RawMessage{}))
	var report estateRestoreReport
	if err != nil || json.Unmarshal(raw, &report) != nil || report.Counts["kept"] != receipt.Members || len(report.Counts) != 1 {
		t.Fatalf("estate-restore of exchange evidence: %v %s", err, raw)
	}
	if _, err = restore(archive, write("bound.json", map[string]map[string]json.RawMessage{member: {"id": json.RawMessage(`"x"`)}})); err == nil ||
		!strings.Contains(err.Error(), "takes no bindings") {
		t.Fatal("exchange evidence took bindings", err)
	}
	t.Logf("sender exchange evidence archive %s, %d exchanges", receipt.SHA256, receipt.Members)
}
