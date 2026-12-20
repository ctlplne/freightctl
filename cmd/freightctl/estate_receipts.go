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
	// Skipped counts the AS2 MDNs the manifest names as left out.
	Skipped int `json:"skipped,omitempty"`
}

// estateMDNSource is an AS2 MDN member's source: the delivery reference
// as2-mdn-export takes and what that export says about the capture: the
// receiver certificate's SHA-256 pin, the signed report's SHA-256 and its
// disposition. With them, stock OpenSSL and the receiver's certificate
// check the member without freightctl.
type estateMDNSource struct {
	delivery.ReceiptReference
	Signer      string `json:"signer_sha256"`
	Report      string `json:"report_sha256"`
	Disposition string `json:"disposition"`
}

// errMDNTooLarge stops an MDN export larger than an estate member may be,
// before the export records that it was prepared.
var errMDNTooLarge = errors.New("the AS2 MDN is larger than an estate member may be")

// memberBuffer refuses to grow past one estate member.
type memberBuffer struct{ bytes.Buffer }

func (b *memberBuffer) Write(p []byte) (int, error) {
	if b.Len()+len(p) > portability.MaxEstateMemberBytes {
		return 0, errMDNTooLarge
	}
	return b.Buffer.Write(p)
}

// runEstateReceiptsExport writes one estate archive holding the portable
// receipt of each succeeded direct delivery the account may read, in
// delivery ID order after `after`, at most `limit` members: like a box of
// delivery slips filed in order, one box at a time. Each receipt is
// exactly what delivery-receipt-export writes for that delivery (and
// records a preparation event the same way). Deliveries that have not
// succeeded have no receipt and are passed over. An AS2 delivery whose
// receiver signed an MDN (positive or negative) also files that MDN,
// exactly the MIME bytes as2-mdn-export writes, when the export is given
// the custody storage holding it (withStorage); otherwise, or when it is
// larger than an estate member may be, the manifest names it as skipped.
// A delivery's members always share an archive. The archive verifies with
// estate-verify and stock tar and SHA-256, and estate-restore keeps its
// receipts and MDNs as evidence without recreating anything.
func runEstateReceiptsExport(ctx context.Context, dsn, token, tenant, partner, output, after, storage string, withStorage bool, limit int, stdout io.Writer) error {
	if err := validatePortableOutput(output); err != nil {
		return err
	}
	if limit < 1 || limit > portability.MaxEstateMembers || (after != "" && !store.ValidID(after)) || (withStorage && limit < 2) {
		return errors.New("estate-receipts-export needs --receipts-limit from 1 to 5000 (2 or more with --storage, which files a delivery's receipt and AS2 MDN together) and, to continue, a delivery UUID in --delivery-after")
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
	if withStorage {
		disk, err := custody.OpenExisting(storage)
		if err != nil {
			return err
		}
		defer disk.Close()
		service.Custody.Disk = disk
	}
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
			signed := false
			if d.Effect.Protocol == "as2" {
				// The receiver signed an MDN when the delivery recorded it.
				current, err := service.Status(ctx, scope, d.ID)
				if err != nil {
					return err
				}
				var observed struct {
					Code string `json:"code"`
				}
				signed = json.Unmarshal(current.Observation, &observed) == nil && observed.Code == "as2_signed_mdn_observed"
			}
			need := 0
			if d.State == "succeeded" {
				need++
			}
			if signed {
				need++
			}
			if need == 0 {
				continue
			}
			// A delivery that does not fit means another archive follows.
			if len(manifest.Members)+len(manifest.Skipped)+need > limit && len(manifest.Members)+len(manifest.Skipped) > 0 {
				receipt.Next = last
				break
			}
			ref := delivery.ReceiptReference{ID: d.ID, Revision: d.Revision, Hash: d.Hash}
			source, err := json.Marshal(ref)
			if err != nil {
				return err
			}
			if d.State == "succeeded" {
				var body bytes.Buffer
				if _, err = service.PreparePortableReceipt(ctx, scope, ref, &body); err != nil {
					return err
				}
				manifest.Members = append(manifest.Members, portability.EstateMember{Name: "delivery-receipts/" + d.ID + ".json", Kind: "delivery_receipt",
					Source: source, Size: body.Len(), SHA256: secure.Digest(body.Bytes())})
				bodies = append(bodies, body.Bytes())
				receipt.Kinds["delivery_receipt"]++
			}
			if signed {
				var body memberBuffer
				var exported *delivery.AS2ReceiptExport
				if withStorage {
					exported, err = service.ExportAS2Receipt(ctx, scope, ref, &body)
				}
				switch {
				case !withStorage:
					manifest.Skipped = append(manifest.Skipped, portability.EstateSkip{Kind: "as2_mdn", ID: d.ID, Reason: "no_storage"})
				case errors.Is(err, errMDNTooLarge):
					manifest.Skipped = append(manifest.Skipped, portability.EstateSkip{Kind: "as2_mdn", ID: d.ID, Reason: "too_large"})
				case err != nil:
					return fmt.Errorf("delivery %s AS2 MDN: %w", d.ID, err)
				default:
					mdnSource, err := json.Marshal(estateMDNSource{ReceiptReference: ref, Signer: exported.Capture.SignerSHA256,
						Report: exported.Receipt.ReportSHA256, Disposition: exported.Receipt.Disposition})
					if err != nil {
						return err
					}
					manifest.Members = append(manifest.Members, portability.EstateMember{Name: "as2-mdns/" + d.ID + ".mime", Kind: "as2_mdn",
						Source: mdnSource, Size: body.Len(), SHA256: secure.Digest(body.Bytes())})
					bodies = append(bodies, body.Bytes())
					receipt.Kinds["as2_mdn"]++
				}
			}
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
		receipt.Members, receipt.Skipped = len(manifest.Members), len(manifest.Skipped)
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

// runEstateExchangeEvidenceExport writes one estate archive holding
// artifact exchange evidence, in exchange ID order after `after`, at most
// `limit` members (and named skips). Outgoing (the default): the sender's
// evidence of each exchange the account offered, each member exactly what
// exchange-trace-export writes for its outgoing view with the
// authorized-exchange-evidence-v4 profile (offer, custody acceptance,
// closure, lineage and the recipient's integrity report when recorded),
// like the counterfoils of every parcel one sent; a sender keeps it after
// the recipient's view closes. Incoming: the recipient's evidence of each
// live view of one receiving endpoint, exactly what exchange-trace-export
// writes for its incoming view with the v3 profile, like the delivery
// notes of parcels waiting at one's door; it lasts only while the view is
// live, so a view whose bytes are withheld is named as skipped (held), as
// is one that closes during the export (closed).
func runEstateExchangeEvidenceExport(ctx context.Context, dsn, token, tenant, partner, output, direction, endpoint, after string, limit int, maxFile int64, settings custody.ExchangeSettings, stdout io.Writer) error {
	if err := validatePortableOutput(output); err != nil {
		return err
	}
	if limit < 1 || limit > portability.MaxEstateMembers || (after != "" && !store.ValidID(after)) {
		return errors.New("estate-exchange-evidence-export needs --evidence-limit from 1 to 5000 and, to continue, an exchange UUID in --evidence-after")
	}
	switch {
	case direction == "outgoing" && endpoint == "":
	case direction == "incoming" && store.ValidID(endpoint):
	default:
		return errors.New("estate-exchange-evidence-export needs --evidence-direction outgoing, or incoming with the receiving endpoint's UUID in --exchange-endpoint-id")
	}
	c := &custody.Service{MaxFile: maxFile, Exchanges: settings}
	limits, _, err := c.ExchangeLimits()
	if err != nil {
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
	file := func(selection store.ExchangeTraceExportSelection) error {
		var body bytes.Buffer
		_, err := c.PreparePortableExchangeTrace(ctx, scope, selection, &body)
		switch {
		case direction == "incoming" && errors.Is(err, store.ErrState):
			manifest.Skipped = append(manifest.Skipped, portability.EstateSkip{Kind: "exchange_evidence", ID: selection.ID, Reason: "held"})
			return nil
		case direction == "incoming" && errors.Is(err, store.ErrNotFound):
			manifest.Skipped = append(manifest.Skipped, portability.EstateSkip{Kind: "exchange_evidence", ID: selection.ID, Reason: "closed"})
			return nil
		case err != nil:
			return fmt.Errorf("exchange %s: %w", selection.ID, err)
		}
		source, err := json.Marshal(selection)
		if err != nil {
			return err
		}
		manifest.Members = append(manifest.Members, portability.EstateMember{Name: "exchange-evidence/" + selection.ID + ".json", Kind: "exchange_evidence",
			Source: source, Size: body.Len(), SHA256: secure.Digest(body.Bytes())})
		bodies = append(bodies, body.Bytes())
		return nil
	}
	full := func() bool { return len(manifest.Members)+len(manifest.Skipped) == limit }
	for cursor := after; ; {
		next := ""
		if direction == "outgoing" {
			page, err := db.OutgoingExchanges(ctx, scope, cursor, 100)
			if err != nil {
				return err
			}
			for _, x := range page.Exchanges {
				if full() {
					receipt.Next = last
					break
				}
				if err = file(store.ExchangeTraceExportSelection{ExchangeTraceRequest: store.ExchangeTraceRequest{ID: x.Exchange.ID, Direction: "outgoing",
					Profile: store.ExchangeEvidenceV4}, RequestHash: x.Exchange.RequestHash}); err != nil {
					return err
				}
				last = x.Exchange.ID
			}
			next = page.Next
		} else {
			page, err := db.IncomingExchanges(ctx, scope, endpoint, cursor, 100, limits)
			if err != nil {
				return err
			}
			for _, x := range page.Exchanges {
				if full() {
					receipt.Next = last
					break
				}
				if x.State != "offered" || x.Exchange == nil {
					// The bytes are withheld: the view is opaque, with no evidence
					// to file yet.
					manifest.Skipped = append(manifest.Skipped, portability.EstateSkip{Kind: "exchange_evidence", ID: x.ID, Reason: "held"})
				} else if err = file(store.ExchangeTraceExportSelection{ExchangeTraceRequest: store.ExchangeTraceRequest{ID: x.ID, Direction: "incoming",
					Profile: store.ExchangeEvidenceV3}, RequestHash: x.Exchange.RequestHash}); err != nil {
					return err
				}
				last = x.ID
			}
			next = page.Next
		}
		if receipt.Next != "" || next == "" {
			break
		}
		cursor = next
	}
	return writePortableArtifact(ctx, output, "estate-exchange-evidence", func(staged io.Writer) (*estateReceiptsReceipt, error) {
		report, err := portability.WriteEstate(staged, manifest, bodies)
		if err != nil {
			return nil, err
		}
		receipt.Members, receipt.Skipped = len(manifest.Members), len(manifest.Skipped)
		if receipt.Members > 0 {
			receipt.Kinds["exchange_evidence"] = receipt.Members
		}
		receipt.ManifestSHA256, receipt.SHA256 = report.ManifestSHA256, report.ArchiveSHA256
		return receipt, nil
	}, stdout)
}
