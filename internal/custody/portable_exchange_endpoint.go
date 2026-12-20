package custody

import (
	"context"
	"encoding/json"
	"io"
	"time"

	"github.com/ctlplne/freightctl/internal/portability"
	"github.com/ctlplne/freightctl/internal/store"
)

const PortableExchangeEndpointProfile = "freightctl-portable-exchange-endpoint-v1"

type ExchangeEndpointExportReceipt = portability.JSONExportReceipt[store.ExchangeEndpointReference]

// PortableExchangeEndpoint is one active artifact exchange endpoint, who may
// offer artifacts to whom, ready to register again in another workspace.
// Like a forwarding address book copied to a new office, it names people by
// their old staff numbers: the recipient and senders are the source's
// account IDs, provenance only. The restore registers it only for accounts
// the same restore brought over, with those accounts' grants in the
// destination, and under an endpoint ID the destination binds.
type PortableExchangeEndpoint struct {
	SchemaVersion   int                             `json:"schema_version"`
	Profile         string                          `json:"profile"`
	SourceTenant    string                          `json:"source_tenant_id"`
	SourcePartner   string                          `json:"source_partner_id"`
	Source          store.ExchangeEndpointReference `json:"source"`
	SourceRecipient string                          `json:"source_recipient"`
	SourceSenders   []string                        `json:"source_senders"`
	// Registration is the destination's create command without its ID or
	// participants: the destination names the endpoint's new ID, and the
	// restore fills in the participants it can map.
	Registration     store.ExchangeEndpointCommand `json:"destination_registration"`
	RequiredBindings []string                      `json:"required_bindings"`
}

// PreparePortableExchangeEndpoint writes the exact current revision ref of
// one active endpoint the caller may see (an account manager sees them all).
func (s *Service) PreparePortableExchangeEndpoint(ctx context.Context, scope store.Scope, ref store.ExchangeEndpointReference, output io.Writer) (*ExchangeEndpointExportReceipt, error) {
	if !store.ValidID(ref.ID) || ref.Revision < 1 {
		return nil, store.ErrExchangeInput
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	tx, err := s.DB.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer tx.Tx.Rollback(ctx)
	e, err := tx.CurrentExchangeEndpoint(ctx, ref.ID)
	if err != nil {
		return nil, err
	}
	if e.Revision != ref.Revision || e.Hash != ref.Hash {
		return nil, store.ErrRevision
	}
	if e.State != "active" {
		return nil, store.ErrState
	}
	var d store.ExchangeEndpointDefinition
	if err = json.Unmarshal(e.Definition, &d); err != nil || d.Recipient.Actor == "" || d.Recipient.Tenant != scope.Tenant || d.Recipient.Partner != scope.Partner {
		return nil, store.ErrIsolation
	}
	senders := make([]string, 0, len(d.Senders))
	for _, p := range d.Senders {
		if p.Tenant != scope.Tenant || p.Partner != scope.Partner || !store.ValidID(p.Actor) {
			return nil, store.ErrIsolation
		}
		senders = append(senders, p.Actor)
	}
	manifest := PortableExchangeEndpoint{
		SchemaVersion: 1, Profile: PortableExchangeEndpointProfile,
		SourceTenant: scope.Tenant, SourcePartner: scope.Partner, Source: ref,
		SourceRecipient: d.Recipient.Actor, SourceSenders: senders,
		Registration: store.ExchangeEndpointCommand{Operation: "create",
			Definition: &store.ExchangeEndpointDefinition{Schema: d.Schema, Profile: d.Profile, Senders: []store.ExchangeParticipant{}}},
		RequiredBindings: []string{"endpoint_id"},
	}
	return portability.WritePreparedJSON(ctx, tx, "PortableExchangeEndpointExportPrepared", ref.ID, ref, manifest, output)
}
