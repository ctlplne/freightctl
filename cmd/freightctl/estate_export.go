package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"strconv"
	"time"

	"github.com/ctlplne/freightctl/internal/checks"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/portability"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

// estateExportReceipt is what estate-export prints: enough to identify the
// archive independently, never its contents.
type estateExportReceipt struct {
	Profile        string                   `json:"profile"`
	Members        int                      `json:"members"`
	Kinds          map[string]int           `json:"kinds"`
	Skipped        []portability.EstateSkip `json:"skipped"`
	ManifestSHA256 string                   `json:"manifest_sha256"`
	SHA256         string                   `json:"sha256"`
}

// runEstateExport gathers every portable resource the account may read into
// one archive: for a tenant directory administrator, every other partner's
// registration (the partner mapping partner-export writes) and what each
// partner may store, then each
// account, each active account group, the newest active revision of each
// connection,
// the partner's current intake policy, each active output policy and
// OpenPGP public key, the newest approved revision of each workflow and the
// newest revision of
// each schedule, exactly as its own portable export writes it (and records,
// with a preparation event per resource). Members go in dependency order,
// so a restore meets every connection before the workflows that use it. A
// kind the account may not list is named as skipped rather than failing
// the export.
func runEstateExport(ctx context.Context, dsn, token, tenant, partner, output string, stdout io.Writer) error {
	if err := validatePortableOutput(output); err != nil {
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
	accounts := &custody.Service{DB: db}
	flows := workflow.Service{Custody: accounts}
	manifest := portability.EstateManifest{Schema: 1, Profile: portability.EstateProfile, SourceTenant: tenant, SourcePartner: partner,
		CreatedAt: time.Now().UTC().Truncate(time.Second), Members: []portability.EstateMember{}, Skipped: []portability.EstateSkip{}}
	var bodies [][]byte
	kinds := map[string]int{}
	add := func(kind, name string, source any, prepare func(io.Writer) error) error {
		if len(manifest.Members) >= portability.MaxEstateMembers {
			return store.ErrLimit
		}
		var body bytes.Buffer
		if err := prepare(&body); err != nil {
			return err
		}
		src, err := json.Marshal(source)
		if err != nil {
			return err
		}
		manifest.Members = append(manifest.Members, portability.EstateMember{Name: name, Kind: kind, Source: src, Size: body.Len(), SHA256: secure.Digest(body.Bytes())})
		bodies = append(bodies, body.Bytes())
		kinds[kind]++
		return nil
	}
	// forbidden reports whether a kind is closed to this account, which
	// leaves it out of the export instead of failing it. Only the first
	// page decides: authority lost part way through fails the export, so
	// a kind is never both partly exported and named as skipped.
	forbidden := func(kind, after string, err error) bool {
		if after == "" && errors.Is(err, store.ErrForbidden) {
			manifest.Skipped = append(manifest.Skipped, portability.EstateSkip{Kind: kind, Reason: "forbidden"})
			return true
		}
		return false
	}
	// The tenant's partner directory, like a building's list of tenants:
	// only a tenant directory administrator may read it, and everyone else
	// sees the kind skipped. The exporting partner is the estate's own
	// workspace (source_partner_id), so it is not a member; the restore
	// puts its contents into whichever partner runs it. A partner made at
	// installation or by deployment maintenance has no registration record
	// to carry and is named under skipped instead.
	for after := ""; ; {
		page, err := db.Partners(ctx, scope, after, 100)
		if err != nil {
			if forbidden("partner", after, err) {
				break
			}
			return err
		}
		for _, p := range page.Partners {
			switch {
			case p.ID == partner:
			case p.Event == "":
				manifest.Skipped = append(manifest.Skipped, portability.EstateSkip{Kind: "partner", Reason: "no_registration", ID: p.ID})
			default:
				// The member's source is the registration's own reference,
				// known once its export is prepared.
				var ref workflow.Reference
				if err = add("partner", "partners/"+p.ID+".json", &ref, func(w io.Writer) error {
					receipt, err := flows.PreparePortablePartner(ctx, scope, p.ID, p.Event, w)
					if err == nil {
						ref = receipt.Source
					}
					return err
				}); err != nil {
					return err
				}
			}
		}
		if after = page.Next; after == "" {
			break
		}
	}
	// What each partner may store, if it has a limit in force: the exporting
	// partner's own too, and that of a partner without a registration. It is
	// the same directory administrator's to see. A limit that was taken back
	// has nothing to carry. The rule for all partners without one goes along.
	for after := ""; ; {
		rule, limited, next, err := db.PartnerStorageLimits(ctx, scope, after, 100)
		if err != nil {
			if forbidden("partner_storage_limit", after, err) && forbidden("partner_storage_rule", after, err) {
				break
			}
			return err
		}
		if after == "" && rule != nil && (rule.MaxBytes != nil || rule.MaxObjects != nil) {
			ref := custody.PartnerStorageLimitExportReference{Revision: rule.Revision}
			if err = add("partner_storage_rule", "partner-storage-rules/"+scope.Tenant+"-v"+strconv.FormatInt(ref.Revision, 10)+".json", ref, func(w io.Writer) error {
				_, err := accounts.PreparePortablePartnerStorageLimit(ctx, scope, ref, w)
				return err
			}); err != nil {
				return err
			}
		}
		for _, p := range limited {
			if p.Limit == nil || p.Limit.MaxBytes == nil && p.Limit.MaxObjects == nil {
				continue
			}
			ref := custody.PartnerStorageLimitExportReference{Partner: p.ID, Revision: p.Limit.Revision}
			if err = add("partner_storage_limit", "partner-storage-limits/"+p.ID+"-v"+strconv.FormatInt(ref.Revision, 10)+".json", ref, func(w io.Writer) error {
				_, err := accounts.PreparePortablePartnerStorageLimit(ctx, scope, ref, w)
				return err
			}); err != nil {
				return err
			}
		}
		if after = next; after == "" {
			break
		}
	}
	for after := ""; ; {
		page, err := db.Accounts(ctx, scope, after, 100)
		if err != nil {
			if forbidden("account", after, err) {
				break
			}
			return err
		}
		for _, a := range page.Accounts {
			ref := custody.AccountExportReference{ID: a.ID, Revision: a.Revision}
			if err = add("account", "accounts/"+a.ID+".json", ref, func(w io.Writer) error {
				_, err := accounts.PreparePortableAccount(ctx, scope, ref, w)
				return err
			}); err != nil {
				return err
			}
		}
		if after = page.Next; after == "" {
			break
		}
	}
	// Each active account group, with its members as this workspace's
	// account IDs. Listing groups needs an account manager; a retired group
	// gives access to nobody and is left out.
	if groups, err := db.AccountGroups(ctx, scope); err != nil {
		if !forbidden("account_group", "", err) {
			return err
		}
	} else {
		for _, g := range groups {
			if g.State != "active" {
				continue
			}
			ref := custody.AccountGroupExportReference{ID: g.ID, Revision: g.Revision}
			if err = add("account_group", "account-groups/"+g.ID+".json", ref, func(w io.Writer) error {
				_, err := accounts.PreparePortableAccountGroup(ctx, scope, ref, w)
				return err
			}); err != nil {
				return err
			}
		}
	}
	// Each active artifact exchange endpoint, who may offer artifacts to
	// whom, with its recipient and senders as this workspace's account IDs.
	// An account manager sees them all, others only those they take part
	// in; a revoked endpoint lets nobody send and is left out.
	for after := ""; ; {
		page, err := db.ExchangeEndpoints(ctx, scope, after, 100)
		if err != nil {
			if forbidden("exchange_endpoint", after, err) {
				break
			}
			return err
		}
		for _, e := range page.Endpoints {
			if e.State != "active" {
				continue
			}
			ref := store.ExchangeEndpointReference{ID: e.ID, Revision: e.Revision, Hash: e.Hash}
			if err = add("exchange_endpoint", "exchange-endpoints/"+e.ID+".json", ref, func(w io.Writer) error {
				_, err := accounts.PreparePortableExchangeEndpoint(ctx, scope, ref, w)
				return err
			}); err != nil {
				return err
			}
		}
		if after = page.Next; after == "" {
			break
		}
	}
	for after := ""; ; {
		page, err := flows.CollectionConnections(ctx, scope, after, 100)
		if err != nil {
			if forbidden("connection", after, err) {
				break
			}
			return err
		}
		for _, c := range page.Connections {
			ref := workflow.Reference{ID: c.ID, Version: c.Version, Hash: c.Hash}
			if err = add("connection", "connections/"+c.ID+"-v"+strconv.Itoa(c.Version)+".json", ref, func(w io.Writer) error {
				_, err := flows.PreparePortableConnection(ctx, scope, ref, w)
				return err
			}); err != nil {
				return err
			}
		}
		if after = page.Next; after == "" {
			break
		}
	}
	// The partner's current intake policy, if it has one, and its active
	// output policies. Exporting them needs a partner administrator: a
	// first refusal names the kind as skipped.
	policies := &checks.Service{Custody: accounts}
	// A partner with no intake policy answers none, without an error, and
	// the newest one may be retired or revoked: only a policy in force is
	// carried, so a restore never revives one the source stopped.
	if current, err := policies.Policy(ctx, scope); err == nil && current != nil && current.State == "active" {
		ref := workflow.Reference{ID: current.ID, Version: current.Version, Hash: current.Hash}
		if err = add("intake_policy", "intake-policies/"+ref.ID+"-v"+strconv.Itoa(ref.Version)+".json", ref, func(w io.Writer) error {
			_, err := policies.PreparePortableIntakePolicy(ctx, scope, ref, w)
			return err
		}); err != nil && !forbidden("intake_policy", "", err) {
			return err
		}
	} else if err != nil && !errors.Is(err, store.ErrNotFound) && !forbidden("intake_policy", "", err) {
		return err
	}
	// The partner's retention policy, how long files are kept at least and
	// when they become due for the sweep. Reading it needs admin, inspect or
	// audit_read at the root; a partner that never set one keeps the
	// default and has nothing to carry.
	if retention, err := db.RetentionPolicy(ctx, scope); err != nil {
		if !forbidden("retention_policy", "", err) {
			return err
		}
	} else if retention != nil {
		ref := custody.RetentionPolicyExportReference{Partner: scope.Partner, Revision: retention.Revision}
		if err = add("retention_policy", "retention-policies/"+scope.Partner+"-v"+strconv.FormatInt(retention.Revision, 10)+".json", ref, func(w io.Writer) error {
			_, err := accounts.PreparePortableRetentionPolicy(ctx, scope, ref, w)
			return err
		}); err != nil {
			return err
		}
	}
	for after := ""; ; {
		page, err := policies.OutputPolicies(ctx, scope, after, 100)
		if err != nil {
			if forbidden("output_policy", after, err) {
				break
			}
			return err
		}
		closed := false
		for i, p := range page.Policies {
			ref := workflow.Reference{ID: p.ID, Version: p.Version, Hash: p.Hash}
			if err = add("output_policy", "output-policies/"+ref.ID+"-v"+strconv.Itoa(ref.Version)+".json", ref, func(w io.Writer) error {
				_, err := policies.PreparePortableOutputPolicy(ctx, scope, ref, w)
				return err
			}); err != nil {
				if i == 0 && forbidden("output_policy", after, err) {
					closed = true
					break
				}
				return err
			}
		}
		if after = page.Next; closed || after == "" {
			break
		}
	}
	for after := ""; ; {
		page, err := policies.PortablePGPKeys(ctx, scope, after, 100)
		if err != nil {
			if forbidden("pgp_key", after, err) {
				break
			}
			return err
		}
		for _, ref := range page.Keys {
			if err = add("pgp_key", "openpgp-keys/"+ref.ID+"-v"+strconv.Itoa(ref.Version)+".json", ref, func(w io.Writer) error {
				_, err := policies.PreparePortablePGPKey(ctx, scope, ref, w)
				return err
			}); err != nil {
				return err
			}
		}
		if after = page.Next; after == "" {
			break
		}
	}
	for after := ""; ; {
		page, err := flows.PortableWorkflows(ctx, scope, after, 100)
		if err != nil {
			if forbidden("workflow", after, err) {
				break
			}
			return err
		}
		for _, wf := range page.Workflows {
			ref := wf.Reference
			if err = add("workflow", "workflows/"+ref.ID+"-v"+strconv.Itoa(ref.Version)+".json", ref, func(w io.Writer) error {
				_, err := flows.PreparePortableWorkflow(ctx, scope, ref, w)
				return err
			}); err != nil {
				return err
			}
		}
		if after = page.Next; after == "" {
			break
		}
	}
	for after := ""; ; {
		page, err := flows.Schedules(ctx, scope, after, 100)
		if err != nil {
			if forbidden("schedule", after, err) {
				break
			}
			return err
		}
		for _, s := range page.Schedules {
			ref := workflow.Reference{ID: s.ID, Version: s.Version, Hash: s.Hash}
			if err = add("schedule", "schedules/"+s.ID+"-v"+strconv.Itoa(s.Version)+".json", ref, func(w io.Writer) error {
				_, err := flows.PreparePortableSchedule(ctx, scope, ref, w)
				return err
			}); err != nil {
				return err
			}
		}
		if after = page.Next; after == "" {
			break
		}
	}
	return writePortableArtifact(ctx, output, "estate", func(staged io.Writer) (*estateExportReceipt, error) {
		report, err := portability.WriteEstate(staged, manifest, bodies)
		if err != nil {
			return nil, err
		}
		return &estateExportReceipt{Profile: portability.EstateProfile, Members: len(manifest.Members), Kinds: kinds, Skipped: manifest.Skipped,
			ManifestSHA256: report.ManifestSHA256, SHA256: report.ArchiveSHA256}, nil
	}, stdout)
}

// runEstateVerify checks an estate archive offline, without a database: the
// manifest's format and every member's bytes, in order, with nothing else.
func runEstateVerify(args []string, stdout, stderr io.Writer) error {
	f := flag.NewFlagSet("estate-verify", flag.ContinueOnError)
	f.SetOutput(stderr)
	input := f.String("input", "", "estate archive (tar) to verify")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || *input == "" {
		return errors.New("estate-verify needs -input")
	}
	file, err := os.Open(*input)
	if err != nil {
		return err
	}
	defer file.Close()
	report, err := portability.VerifyEstate(file)
	if err != nil {
		return err
	}
	kinds := map[string]int{}
	for _, m := range report.Manifest.Members {
		kinds[m.Kind]++
	}
	return json.NewEncoder(stdout).Encode(map[string]any{"verified": true, "profile": report.Manifest.Profile, "source_tenant_id": report.Manifest.SourceTenant,
		"source_partner_id": report.Manifest.SourcePartner, "created_at": report.Manifest.CreatedAt, "members": len(report.Manifest.Members), "kinds": kinds,
		"skipped": report.Manifest.Skipped, "manifest_sha256": report.ManifestSHA256, "sha256": report.ArchiveSHA256})
}
