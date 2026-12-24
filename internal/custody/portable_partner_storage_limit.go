package custody

import (
	"context"
	"io"
	"time"

	"github.com/ctlplne/freightctl/internal/portability"
	"github.com/ctlplne/freightctl/internal/store"
)

const (
	PortablePartnerStorageLimitProfile = "freightctl-portable-partner-storage-limit-v1"
	// The same document without a partner: what every partner may store that
	// has no limit of its own.
	PortablePartnerStorageRuleProfile = "freightctl-portable-partner-storage-rule-v1"
)

// PartnerStorageLimitExportReference names one revision of what a partner
// may store, or without a partner of the tenant's rule for all of them.
type PartnerStorageLimitExportReference struct {
	Partner  string `json:"partner_id,omitempty"`
	Revision int64  `json:"revision"`
}

type PartnerStorageLimitExportReceipt = portability.JSONExportReceipt[PartnerStorageLimitExportReference]

// PortablePartnerStorageLimit is what one partner of a tenant may store,
// ready to apply to the partner that takes its place in another tenant: like
// the shelf space written into each roommate's contract, taken along to the
// next flat. SourcePartner is the partner whose administrator exported it,
// Source.Partner the one it limits; they may be the same. It replaces
// whatever limit that partner has in the destination, so the destination
// names the revision it reviewed (expected_revision, 0 for none).
//
// What the tenant as a whole may store is not here. That is not the tenant's
// own decision but its operator's, and the destination has another operator.
type PortablePartnerStorageLimit struct {
	SchemaVersion    int                                `json:"schema_version"`
	Profile          string                             `json:"profile"`
	SourceTenant     string                             `json:"source_tenant_id"`
	SourcePartner    string                             `json:"source_partner_id"`
	Source           PartnerStorageLimitExportReference `json:"source"`
	Registration     store.PartnerStorageCommand        `json:"destination_registration"`
	RequiredBindings []string                           `json:"required_bindings"`
}

// PreparePortablePartnerStorageLimit writes the limit or rule that ref names,
// if it is still the latest. Only a tenant administrator may ask.
func (s *Service) PreparePortablePartnerStorageLimit(ctx context.Context, scope store.Scope, ref PartnerStorageLimitExportReference, output io.Writer) (*PartnerStorageLimitExportReceipt, error) {
	if ref.Partner != "" && !store.ValidID(ref.Partner) || ref.Revision < 1 {
		return nil, store.ErrPartnerStorageInput
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	tx, err := s.DB.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer tx.Tx.Rollback(ctx)
	limit, err := tx.PartnerStorageLimitForExport(ctx, ref.Partner)
	if err != nil {
		return nil, err
	}
	if limit.Revision != ref.Revision {
		return nil, store.ErrRevision
	}
	manifest := PortablePartnerStorageLimit{
		SchemaVersion: 1, Profile: PortablePartnerStorageLimitProfile,
		SourceTenant: scope.Tenant, SourcePartner: scope.Partner, Source: ref,
		Registration:     store.PartnerStorageCommand{MaxBytes: limit.MaxBytes, MaxObjects: limit.MaxObjects},
		RequiredBindings: []string{"expected_revision"},
	}
	event, subject := "PortablePartnerStorageLimitExportPrepared", ref.Partner
	if ref.Partner == "" {
		manifest.Profile, event, subject = PortablePartnerStorageRuleProfile, "PortablePartnerStorageRuleExportPrepared", scope.Tenant
	}
	return portability.WritePreparedJSON(ctx, tx, event, subject, ref, manifest, output)
}
