package workflow

import (
	"encoding/json"

	"github.com/ctlplne/freightctl/internal/store"
)

// RebindDraft returns this export's draft with every revision reference it
// holds (source and step connections, step encryption keys and the
// processing output policy) replaced through bind, which names the
// destination revision that stands in for a source revision. References
// bind cannot resolve come back instead, in definition order; the draft
// must not be used unless that list is empty. The source intake policy is
// named only by its rules' hash, so identical rules in the destination
// match without rebinding. The export itself is never changed.
func (p PortableWorkflow) RebindDraft(bind func(kind string, source Reference) (Reference, bool)) (DraftRequest, []PortableWorkflowDependency, error) {
	raw, err := json.Marshal(p.Draft)
	if err != nil {
		return DraftRequest{}, nil, err
	}
	var d DraftRequest
	if err = Decode(raw, &d); err != nil {
		return DraftRequest{}, nil, err
	}
	missing := []PortableWorkflowDependency{}
	swap := func(kind string, ref *Reference) {
		if ref.ID == "" {
			return
		}
		if to, ok := bind(kind, *ref); ok {
			*ref = to
			return
		}
		missing = append(missing, PortableWorkflowDependency{Kind: kind, ID: ref.ID, Version: ref.Version, Hash: ref.Hash})
	}
	definition := &d.Definition
	if definition.Source != nil {
		swap("connection", &definition.Source.Connection)
	}
	for i := range definition.Steps {
		swap("connection", &definition.Steps[i].Connection)
		if encryption := definition.Steps[i].Encryption; encryption != nil {
			key := Reference(encryption.Key)
			swap("public_encryption_key", &key)
			encryption.Key = store.PGPReference(key)
		}
	}
	if definition.Processing != nil {
		swap("processing_output_policy", &definition.Processing.OutputPolicy)
	}
	return d, missing, nil
}
