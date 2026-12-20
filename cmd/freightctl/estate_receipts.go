package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"time"

	"github.com/ctlplne/freightctl/internal/checks"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/portability"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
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

// runEstateRunHistoriesExport writes one estate archive holding the
// committed history of each workflow run the account started under its
// current grant, in run ID order after `after`, through each run's revision
// when listed: like a binder of job tickets, every state change a run went
// through. A run's history is one member per page of at most
// store.MaxWorkflowRunHistoryPage transitions (workflow-run-histories/
// <run>-v1.json, -v2 and so on), each exactly what
// workflow-run-history-export writes for that page, and a run is never
// split across archives: at most `limit` members, and the next archive
// starts with the run that did not fit. A run whose history cannot be read
// under the current grant stops the export with its ID rather than being
// left out silently.
func runEstateRunHistoriesExport(ctx context.Context, dsn, token, tenant, partner, storage, output, after string, limit int, stdout io.Writer) error {
	if err := validatePortableOutput(output); err != nil {
		return err
	}
	if limit < 1 || limit > portability.MaxEstateMembers || (after != "" && !store.ValidID(after)) {
		return errors.New("estate-run-histories-export needs --histories-limit from 1 to 5000 and, to continue, a run UUID in --run-after")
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
	// Reading a processing run's history observes its task, which checks
	// the custody storage the run was bound to, as workflow-run-history-
	// export does.
	c := &custody.Service{DB: db}
	if storage != "" {
		if disk, err := custody.OpenExisting(storage); err == nil {
			defer disk.Close()
			c.Disk = disk
		}
	}
	flows := &workflow.Service{Custody: c, Processor: &checks.Service{Custody: c}}
	manifest := portability.EstateManifest{Schema: 1, Profile: portability.EstateProfile, SourceTenant: tenant, SourcePartner: partner,
		CreatedAt: time.Now().UTC().Truncate(time.Second), Members: []portability.EstateMember{}, Skipped: []portability.EstateSkip{}}
	var bodies [][]byte
	receipt := &estateReceiptsReceipt{Profile: portability.EstateProfile, Kinds: map[string]int{}}
	last := ""
	page := int64(store.MaxWorkflowRunHistoryPage)
	for cursor := after; ; {
		listed, err := flows.Runs(ctx, scope, cursor, 100)
		if err != nil {
			return err
		}
		receipt.BlockedByAccessChange = receipt.BlockedByAccessChange || listed.BlockedByAccessChange
		for _, r := range listed.Runs {
			pages := int((r.Revision + page - 1) / page)
			if len(manifest.Members)+pages > limit {
				if len(manifest.Members) == 0 {
					return fmt.Errorf("run %s has %d history pages, more than --histories-limit %d", r.ID, pages, limit)
				}
				receipt.Next = last
				break
			}
			for k := 1; k <= pages; k++ {
				selection := workflow.RunHistorySelection{RunID: r.ID, WorkflowHash: r.Workflow.Hash, ThroughRevision: r.Revision,
					AfterRevision: int64(k-1) * page, Limit: store.MaxWorkflowRunHistoryPage}
				var body bytes.Buffer
				if _, err = flows.PreparePortableRunHistory(ctx, scope, selection, &body); err != nil {
					return fmt.Errorf("run %s: its history cannot be read under the current grant; continue after it with --run-after %s: %w", r.ID, r.ID, err)
				}
				source, err := json.Marshal(selection)
				if err != nil {
					return err
				}
				manifest.Members = append(manifest.Members, portability.EstateMember{Name: "workflow-run-histories/" + r.ID + "-v" + strconv.Itoa(k) + ".json",
					Kind: "workflow_run_history", Source: source, Size: body.Len(), SHA256: secure.Digest(body.Bytes())})
				bodies = append(bodies, body.Bytes())
			}
			last = r.ID
		}
		if receipt.Next != "" || listed.Next == "" {
			break
		}
		cursor = listed.Next
	}
	return writePortableArtifact(ctx, output, "estate-run-histories", func(staged io.Writer) (*estateReceiptsReceipt, error) {
		report, err := portability.WriteEstate(staged, manifest, bodies)
		if err != nil {
			return nil, err
		}
		receipt.Members = len(manifest.Members)
		if receipt.Members > 0 {
			receipt.Kinds["workflow_run_history"] = receipt.Members
		}
		receipt.ManifestSHA256, receipt.SHA256 = report.ManifestSHA256, report.ArchiveSHA256
		return receipt, nil
	}, stdout)
}

// runEstateExchangeEvidenceExport writes one estate archive holding the
// sender's evidence of each artifact exchange the account offered, in
// exchange ID order after `after`, at most `limit` of them: each member is
// exactly what exchange-trace-export writes for that exchange's outgoing
// view with the authorized-exchange-evidence-v4 profile (offer, custody
// acceptance, closure, lineage and the recipient's integrity report when
// recorded), like the counterfoils of every parcel one sent. A sender keeps
// this evidence after the recipient's view closes; a recipient's incoming
// evidence lasts only while its view is live and is exported one at a time.
func runEstateExchangeEvidenceExport(ctx context.Context, dsn, token, tenant, partner, output, after string, limit int, maxFile int64, settings custody.ExchangeSettings, stdout io.Writer) error {
	if err := validatePortableOutput(output); err != nil {
		return err
	}
	if limit < 1 || limit > portability.MaxEstateMembers || (after != "" && !store.ValidID(after)) {
		return errors.New("estate-exchange-evidence-export needs --evidence-limit from 1 to 5000 and, to continue, an exchange UUID in --evidence-after")
	}
	c := &custody.Service{MaxFile: maxFile, Exchanges: settings}
	if _, _, err := c.ExchangeLimits(); err != nil {
		return err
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
	c.DB = db
	manifest := portability.EstateManifest{Schema: 1, Profile: portability.EstateProfile, SourceTenant: tenant, SourcePartner: partner,
		CreatedAt: time.Now().UTC().Truncate(time.Second), Members: []portability.EstateMember{}, Skipped: []portability.EstateSkip{}}
	var bodies [][]byte
	receipt := &estateReceiptsReceipt{Profile: portability.EstateProfile, Kinds: map[string]int{}}
	last := ""
	for cursor := after; ; {
		page, err := db.OutgoingExchanges(ctx, scope, cursor, 100)
		if err != nil {
			return err
		}
		for _, x := range page.Exchanges {
			if len(manifest.Members) == limit {
				receipt.Next = last
				break
			}
			selection := store.ExchangeTraceExportSelection{ExchangeTraceRequest: store.ExchangeTraceRequest{ID: x.Exchange.ID, Direction: "outgoing", Profile: store.ExchangeEvidenceV4},
				RequestHash: x.Exchange.RequestHash}
			var body bytes.Buffer
			if _, err = c.PreparePortableExchangeTrace(ctx, scope, selection, &body); err != nil {
				return fmt.Errorf("exchange %s: %w", x.Exchange.ID, err)
			}
			source, err := json.Marshal(selection)
			if err != nil {
				return err
			}
			manifest.Members = append(manifest.Members, portability.EstateMember{Name: "exchange-evidence/" + x.Exchange.ID + ".json", Kind: "exchange_evidence",
				Source: source, Size: body.Len(), SHA256: secure.Digest(body.Bytes())})
			bodies = append(bodies, body.Bytes())
			last = x.Exchange.ID
		}
		if receipt.Next != "" || page.Next == "" {
			break
		}
		cursor = page.Next
	}
	return writePortableArtifact(ctx, output, "estate-exchange-evidence", func(staged io.Writer) (*estateReceiptsReceipt, error) {
		report, err := portability.WriteEstate(staged, manifest, bodies)
		if err != nil {
			return nil, err
		}
		receipt.Members = len(manifest.Members)
		if receipt.Members > 0 {
			receipt.Kinds["exchange_evidence"] = receipt.Members
		}
		receipt.ManifestSHA256, receipt.SHA256 = report.ManifestSHA256, report.ArchiveSHA256
		return receipt, nil
	}, stdout)
}
