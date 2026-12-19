package custody

import (
	"context"
	"io"
	"time"

	"github.com/ctlplne/freightctl/internal/portability"
	"github.com/ctlplne/freightctl/internal/store"
)

// PortableAccountGroupProfile names an account group's portable document:
// its label and its members, as the source's account IDs. Like a team list
// written before a move, the names only mean something once each old
// account is matched to its new one, so a restore keeps the members whose
// accounts it brought over and leaves the others out.
const PortableAccountGroupProfile = "freightctl-portable-account-group-v1"

type AccountGroupExportReference struct {
	ID       string `json:"group_id"`
	Revision int64  `json:"revision"`
}

type AccountGroupExportReceipt = portability.JSONExportReceipt[AccountGroupExportReference]

type PortableAccountGroup struct {
	SchemaVersion int                         `json:"schema_version"`
	Profile       string                      `json:"profile"`
	SourceTenant  string                      `json:"source_tenant_id"`
	SourcePartner string                      `json:"source_partner_id"`
	Source        AccountGroupExportReference `json:"source"`
	// SourceMembers are the source's account IDs: provenance, never
	// identities in the destination.
	SourceMembers []string `json:"source_members"`
	// Registration is the destination's create command without its ID or
	// members: the destination names the group's new ID, and the restore
	// fills in the members it can map.
	Registration     store.AccountGroupCommand `json:"destination_registration"`
	RequiredBindings []string                  `json:"required_bindings"`
}

func (s *Service) PreparePortableAccountGroup(ctx context.Context, scope store.Scope, ref AccountGroupExportReference, output io.Writer) (*AccountGroupExportReceipt, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	tx, err := s.DB.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer tx.Tx.Rollback(ctx)
	g, err := tx.AccountGroupForExport(ctx, ref.ID, ref.Revision)
	if err != nil {
		return nil, err
	}
	manifest := PortableAccountGroup{
		SchemaVersion: 1, Profile: PortableAccountGroupProfile,
		SourceTenant: scope.Tenant, SourcePartner: scope.Partner, Source: ref,
		SourceMembers:    g.Members,
		Registration:     store.AccountGroupCommand{Operation: "create", Group: &store.AccountGroupInput{Label: g.Label, Members: []string{}}},
		RequiredBindings: []string{"id"},
	}
	return portability.WritePreparedJSON(ctx, tx, "PortableAccountGroupExportPrepared", ref.ID, ref, manifest, output)
}
