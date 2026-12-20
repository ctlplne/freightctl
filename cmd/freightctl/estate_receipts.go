package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/portability"
	"github.com/ctlplne/freightctl/internal/store"
)

// estateReceiptsReceipt is what estate-receipts-export prints: enough to
// check the archive and to ask for the next one, never its contents.
type estateReceiptsReceipt struct {
	Profile        string         `json:"profile"`
	Members        int            `json:"members"`
	Kinds          map[string]int `json:"kinds"`
	ManifestSHA256 string         `json:"manifest_sha256"`
	SHA256         string         `json:"sha256"`
	// Next is the --delivery-after value for the following archive; empty
	// when this one holds the last receipt.
	Next string `json:"next,omitempty"`
	// BlockedByAccessChange says an unfinished delivery is hidden from the
	// account by a grant change, as delivery-list says.
	BlockedByAccessChange bool `json:"blocked_by_access_change"`
}

// runEstateReceiptsExport writes one estate archive holding the portable
// receipt of each succeeded direct delivery the account may read, in
// delivery ID order after `after`, at most `limit` of them: like a box of
// delivery slips filed in order, one box at a time. Each member is exactly
// what delivery-receipt-export writes for that delivery (and records a
// preparation event the same way). Deliveries that have not succeeded have
// no receipt and are passed over. The archive verifies with estate-verify
// and stock tar and SHA-256, and estate-restore keeps its receipts as
// evidence without recreating anything.
func runEstateReceiptsExport(ctx context.Context, dsn, token, tenant, partner, output, after string, limit int, stdout io.Writer) error {
	if err := validatePortableOutput(output); err != nil {
		return err
	}
	if limit < 1 || limit > portability.MaxEstateMembers || (after != "" && !store.ValidID(after)) {
		return errors.New("estate-receipts-export needs --receipts-limit from 1 to 5000 and, to continue, a delivery UUID in --delivery-after")
	}
	secret, err := secure.ReadSecret(token, 64)
	if err != nil {
		return err
	}
	scope := store.Scope{Tenant: tenant, Partner: partner, TokenHash: secure.Digest(secret.Bytes)}
	secret.Close()
	db, err := store.Open(ctx, dsn)
	if err != nil {
		return err
	}
	defer db.Pool.Close()
	service := &delivery.Service{Custody: &custody.Service{DB: db}}
	manifest := portability.EstateManifest{Schema: 1, Profile: portability.EstateProfile, SourceTenant: tenant, SourcePartner: partner,
		CreatedAt: time.Now().UTC().Truncate(time.Second), Members: []portability.EstateMember{}, Skipped: []portability.EstateSkip{}}
	var bodies [][]byte
	receipt := &estateReceiptsReceipt{Profile: portability.EstateProfile, Kinds: map[string]int{}}
	last := ""
	for page := after; ; {
		listed, err := service.Deliveries(ctx, scope, page, 100)
		if err != nil {
			return err
		}
		receipt.BlockedByAccessChange = receipt.BlockedByAccessChange || listed.BlockedByAccessChange
		for _, d := range listed.Deliveries {
			if d.State != "succeeded" {
				continue
			}
			// One more receipt than fits means another archive follows.
			if len(manifest.Members) == limit {
				receipt.Next = last
				break
			}
			ref := delivery.ReceiptReference{ID: d.ID, Revision: d.Revision, Hash: d.Hash}
			var body bytes.Buffer
			if _, err = service.PreparePortableReceipt(ctx, scope, ref, &body); err != nil {
				return err
			}
			source, err := json.Marshal(ref)
			if err != nil {
				return err
			}
			manifest.Members = append(manifest.Members, portability.EstateMember{Name: "delivery-receipts/" + d.ID + ".json", Kind: "delivery_receipt",
				Source: source, Size: body.Len(), SHA256: secure.Digest(body.Bytes())})
			bodies = append(bodies, body.Bytes())
			last = d.ID
		}
		if receipt.Next != "" || listed.Next == "" {
			break
		}
		page = listed.Next
	}
	return writePortableArtifact(ctx, output, "estate-receipts", func(staged io.Writer) (*estateReceiptsReceipt, error) {
		report, err := portability.WriteEstate(staged, manifest, bodies)
		if err != nil {
			return nil, err
		}
		receipt.Members = len(manifest.Members)
		if receipt.Members > 0 {
			receipt.Kinds["delivery_receipt"] = receipt.Members
		}
		receipt.ManifestSHA256, receipt.SHA256 = report.ManifestSHA256, report.ArchiveSHA256
		return receipt, nil
	}, stdout)
}
