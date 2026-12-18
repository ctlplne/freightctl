package checks

import (
	"context"
	"io"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

const PortablePGPKeyProfile = "freightctl-portable-openpgp-public-key-v1"

type PortablePGPKey struct {
	SchemaVersion    int                `json:"schema_version"`
	Profile          string             `json:"profile"`
	SourceTenant     string             `json:"source_tenant_id"`
	SourcePartner    string             `json:"source_partner_id"`
	Source           workflow.Reference `json:"source"`
	ObservedState    string             `json:"observed_state"`
	ValidUntil       *time.Time         `json:"valid_until,omitempty"`
	PublicSHA256     string             `json:"public_key_sha256"`
	Registration     PGPKeyRequest      `json:"destination_registration"`
	RequiredBindings []string           `json:"required_bindings"`
}

func (s *Service) PreparePortablePGPKey(ctx context.Context, scope store.Scope, ref workflow.Reference, output io.Writer) (*workflow.PortableExportReceipt, error) {
	if !store.ValidID(ref.ID) || ref.Version < 1 || !hashPattern.MatchString(ref.Hash) {
		return nil, ErrInput
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	tx, err := s.begin(ctx, scope, "admin", "pgp_manage")
	if err != nil {
		return nil, err
	}
	defer tx.Tx.Rollback(ctx)
	if tx.Root != "/" {
		return nil, store.ErrForbidden
	}
	row, err := tx.PGPKeySnapshot(ctx, ref.ID, ref.Version)
	if err != nil {
		return nil, err
	}
	if row.Hash != ref.Hash {
		return nil, store.ErrRevision
	}
	definition, err := decodeKey(row)
	if err != nil {
		return nil, err
	}
	if secure.InspectStoredPGPPublicPackets(definition.Packets) != nil || (definition.Purpose != "" && definition.Purpose != "encrypt") {
		return nil, store.ErrState
	}
	manifest := PortablePGPKey{
		SchemaVersion: 1, Profile: PortablePGPKeyProfile,
		SourceTenant: scope.Tenant, SourcePartner: scope.Partner, Source: ref, ObservedState: row.State,
		ValidUntil: definition.ValidUntil, PublicSHA256: secure.Digest(definition.Packets),
		Registration:     PGPKeyRequest{ExpectedVersion: -1, Fingerprint: definition.Fingerprint, PublicKey: definition.Packets, Purpose: definition.Purpose},
		RequiredBindings: []string{"expected_version"},
	}
	return workflow.WritePortableExport(ctx, tx, "PortablePGPPublicKeyExportPrepared", ref, manifest, output)
}

// PortablePGPKeyPage lists the OpenPGP public keys an estate export carries:
// the newest active revision of each key the partner registered.
type PortablePGPKeyPage struct {
	Keys []workflow.Reference `json:"keys"`
	Next string               `json:"next,omitempty"`
}

// PortablePGPKeys pages through the partner's active OpenPGP public keys,
// newest active revision of each, for the same administrator a single key
// export needs.
func (s *Service) PortablePGPKeys(ctx context.Context, scope store.Scope, after string, limit int) (*PortablePGPKeyPage, error) {
	if (after != "" && !store.ValidID(after)) || limit < 1 || limit > 100 {
		return nil, ErrInput
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	tx, err := s.begin(ctx, scope, "admin", "pgp_manage")
	if err != nil {
		return nil, err
	}
	defer tx.Tx.Rollback(ctx)
	if tx.Root != "/" {
		return nil, store.ErrForbidden
	}
	rows, err := tx.Tx.Query(ctx, `SELECT k.key_id::text,k.version,k.definition_hash FROM pgp_keys k
		WHERE k.state='active' AND ($1='' OR k.key_id>nullif($1,'')::uuid)
		AND k.version=(SELECT max(v.version) FROM pgp_keys v WHERE v.key_id=k.key_id AND v.state='active')
		ORDER BY k.key_id LIMIT $2`, after, limit+1)
	if err != nil {
		return nil, err
	}
	page := &PortablePGPKeyPage{Keys: []workflow.Reference{}}
	for rows.Next() {
		var ref workflow.Reference
		if err = rows.Scan(&ref.ID, &ref.Version, &ref.Hash); err != nil {
			rows.Close()
			return nil, err
		}
		page.Keys = append(page.Keys, ref)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	if len(page.Keys) > limit {
		page.Next = page.Keys[limit-1].ID
		page.Keys = page.Keys[:limit]
	}
	if err = tx.Reauthorize(ctx); err != nil {
		return nil, err
	}
	return page, tx.Tx.Commit(ctx)
}
