package custody

import (
	"context"
	"io"
	"time"

	"github.com/ctlplne/freightctl/internal/portability"
	"github.com/ctlplne/freightctl/internal/store"
)

const PortableRetentionPolicyProfile = "freightctl-portable-retention-policy-v1"

// RetentionPolicyExportReference names one revision of a partner's
// retention policy.
type RetentionPolicyExportReference struct {
	Partner  string `json:"partner_id"`
	Revision int64  `json:"revision"`
}

type RetentionPolicyExportReceipt = portability.JSONExportReceipt[RetentionPolicyExportReference]

// PortableRetentionPolicy is a partner's retention policy, how long files
// are kept at least and when they become due for the sweep, ready to apply
// in another workspace: like the filing rules a records office keeps,
// moved with the files. Applying it replaces the destination's policy, so
// the destination names its current policy revision (expected_revision),
// proving it reviewed what it replaces; without that binding the
// destination keeps its own.
type PortableRetentionPolicy struct {
	SchemaVersion    int                            `json:"schema_version"`
	Profile          string                         `json:"profile"`
	SourceTenant     string                         `json:"source_tenant_id"`
	SourcePartner    string                         `json:"source_partner_id"`
	Source           RetentionPolicyExportReference `json:"source"`
	Registration     store.RetentionPolicyCommand   `json:"destination_registration"`
	RequiredBindings []string                       `json:"required_bindings"`
}

// PreparePortableRetentionPolicy writes the exact current revision ref of
// the caller's partner's retention policy.
func (s *Service) PreparePortableRetentionPolicy(ctx context.Context, scope store.Scope, ref RetentionPolicyExportReference, output io.Writer) (*RetentionPolicyExportReceipt, error) {
	if ref.Partner != scope.Partner || ref.Revision < 1 {
		return nil, store.ErrRetentionInput
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	tx, err := s.DB.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer tx.Tx.Rollback(ctx)
	p, err := tx.RetentionPolicyForExport(ctx)
	if err != nil {
		return nil, err
	}
	if p == nil {
		return nil, store.ErrNotFound
	}
	if p.Revision != ref.Revision {
		return nil, store.ErrRevision
	}
	manifest := PortableRetentionPolicy{
		SchemaVersion: 1, Profile: PortableRetentionPolicyProfile,
		SourceTenant: scope.Tenant, SourcePartner: scope.Partner, Source: ref,
		Registration:     store.RetentionPolicyCommand{MinimumSeconds: p.MinimumSeconds, ExpireAfterSeconds: p.ExpireAfterSeconds, ExpireRefusedAfterSeconds: p.ExpireRefusedAfterSeconds},
		RequiredBindings: []string{"expected_revision"},
	}
	return portability.WritePreparedJSON(ctx, tx, "PortableRetentionPolicyExportPrepared", ref.Partner, ref, manifest, output)
}
