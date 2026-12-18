package workflow

import (
	"reflect"
	"strings"
	"testing"

	"github.com/ctlplne/freightctl/internal/store"
)

// Rebinding replaces every reference a moved workflow holds, reports the
// ones it cannot resolve, and leaves the export itself untouched.
func TestRebindDraftReplacesEveryReferenceOrNamesIt(t *testing.T) {
	ref := func(c byte, v int) Reference {
		return Reference{ID: strings.Repeat(string(c), 8) + "-1111-4111-8111-111111111111", Version: v, Hash: strings.Repeat(string(c), 64)}
	}
	source, stepA, stepB, key, output := ref('a', 1), ref('b', 2), ref('c', 3), ref('d', 1), ref('e', 4)
	p := PortableWorkflow{Draft: DraftRequest{Definition: Definition{Schema: 3, Name: "moved",
		Source: &CollectionSource{Kind: "sftp.collect", Connection: source},
		Steps: []Step{{ID: "one", Kind: "sftp.put", Connection: stepA},
			{ID: "two", Kind: "sftp.put", Connection: stepB, Encryption: &store.EncryptionPolicy{Key: store.PGPReference(key), Profile: "openpgp"}}},
		Processing: &ProcessingTask{OutputPolicy: output}}}}
	moved := map[string]Reference{source.ID: ref('1', 1), stepA.ID: ref('2', 1), key.ID: ref('4', 1), output.ID: ref('5', 1)}
	var kinds []string
	d, missing, err := p.RebindDraft(func(kind string, from Reference) (Reference, bool) {
		kinds = append(kinds, kind)
		to, ok := moved[from.ID]
		return to, ok
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"connection", "connection", "connection", "public_encryption_key", "processing_output_policy"}; !reflect.DeepEqual(kinds, want) {
		t.Fatalf("visited %v, want %v", kinds, want)
	}
	if len(missing) != 1 || missing[0] != (PortableWorkflowDependency{Kind: "connection", ID: stepB.ID, Version: 3, Hash: stepB.Hash}) {
		t.Fatalf("missing %+v", missing)
	}
	def := d.Definition
	if def.Source.Connection != moved[source.ID] || def.Steps[0].Connection != moved[stepA.ID] || def.Steps[1].Connection != stepB ||
		Reference(def.Steps[1].Encryption.Key) != moved[key.ID] || def.Processing.OutputPolicy != moved[output.ID] {
		t.Fatalf("rebound draft %+v", def)
	}
	if p.Draft.Definition.Source.Connection != source || p.Draft.Definition.Steps[0].Connection != stepA ||
		p.Draft.Definition.Steps[1].Encryption.Key != store.PGPReference(key) || p.Draft.Definition.Processing.OutputPolicy != output {
		t.Fatal("rebinding changed the export")
	}
}
