package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"mime"
	"net/mail"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/freightctl/internal/checks"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/portability"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

const estateRestoreProfile = "freightctl-estate-restore-report-v1"

var (
	estateDigest     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	errEstateRestore = errors.New("estate restore refused at least one member; the report says which and why")
)

// estateBindings holds the destination's own decisions for one estate
// archive. Members fills, by member name, exactly the fields that member's
// export lists under required_bindings (new account IDs, namespaces,
// permissions and token files; connection credentials and trust anchors).
// References names, by source ID, the destination revision that stands in
// for something the estate does not carry: a processing output policy, an
// OpenPGP key, or a revision other than the one exported.
type estateBindings struct {
	Schema     int                                   `json:"schema_version"`
	Estate     string                                `json:"estate_sha256"`
	Members    map[string]map[string]json.RawMessage `json:"members"`
	References map[string]workflow.Reference         `json:"references"`
}

// estateRestoreOutcome is what happened to one member: restored (made
// now), replayed (made by an earlier run with the same archive and
// bindings), unbound (it needs bindings or references this file does not
// give), waiting (its workflow must be approved in the destination first),
// kept (a delivery receipt, an AS2 MDN, a page of a run's history or an
// exchange's evidence: history that stays in the archive as evidence and
// is never recreated) or refused (the destination said no; detail says
// why).
type estateRestoreOutcome struct {
	Name        string              `json:"name"`
	Kind        string              `json:"kind"`
	Source      json.RawMessage     `json:"source"`
	Outcome     string              `json:"outcome"`
	Destination *workflow.Reference `json:"destination,omitempty"`
	// A new account's ID, or a restored partner's administrator account.
	AccountID string `json:"account_id,omitempty"`
	// A restored partner's new ID in the destination tenant.
	PartnerID string `json:"partner_id,omitempty"`
	// An account group's new ID, and the source accounts of its members
	// this run did not restore, which the group therefore leaves out.
	GroupID string `json:"group_id,omitempty"`
	// A restored exchange endpoint's ID in the destination.
	EndpointID string `json:"endpoint_id,omitempty"`
	// The destination's retention policy revision a restore saved.
	RetentionRevision int64 `json:"retention_revision,omitempty"`
	// The revision of the storage limit a restore gave the partner that
	// partner_id names, or without one of the rule for every partner.
	LimitRevision  int64    `json:"limit_revision,omitempty"`
	MembersLeftOut []string `json:"members_left_out,omitempty"`
	Detail         string   `json:"detail,omitempty"`
}

type estateRestoreReport struct {
	Profile string                 `json:"profile"`
	Estate  string                 `json:"estate_sha256"`
	Counts  map[string]int         `json:"counts"`
	Members []estateRestoreOutcome `json:"members"`
}

func readEstateBindings(path string) (*estateBindings, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("cannot open estate bindings")
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > 1<<20 {
		return nil, workflow.ErrInput
	}
	data, err := io.ReadAll(io.LimitReader(f, (1<<20)+1))
	if err != nil {
		return nil, err
	}
	var b estateBindings
	if decodeStrict(data, &b) != nil || b.Schema != 1 || !estateDigest.MatchString(b.Estate) {
		return nil, fmt.Errorf("estate bindings: %w", workflow.ErrInput)
	}
	for id, ref := range b.References {
		if !store.ValidID(id) || !store.ValidID(ref.ID) || ref.Version < 1 || !estateDigest.MatchString(ref.Hash) {
			return nil, fmt.Errorf("estate bindings reference %s: %w", id, workflow.ErrInput)
		}
	}
	return &b, nil
}

// decodeStrict decodes one JSON value with no unknown fields and nothing
// after it.
// sha256Hex is a lowercase SHA-256 digest.
var sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)

// signedMIME says body is one MIME message whose type is a signed S/MIME
// one, as an AS2 receiver signs an MDN: multipart/signed with a PKCS #7
// signature, or application/pkcs7-mime carrying signed data. It checks
// the shape only; the signature needs the receiver's certificate.
func signedMIME(body []byte) bool {
	message, err := mail.ReadMessage(bytes.NewReader(body))
	if err != nil {
		return false
	}
	media, params, err := mime.ParseMediaType(message.Header.Get("Content-Type"))
	if err != nil {
		return false
	}
	switch media {
	case "multipart/signed":
		protocol := strings.ToLower(params["protocol"])
		return params["boundary"] != "" && (protocol == "application/pkcs7-signature" || protocol == "application/x-pkcs7-signature")
	case "application/pkcs7-mime", "application/x-pkcs7-mime":
		return strings.EqualFold(params["smime-type"], "signed-data")
	}
	return false
}

func decodeStrict(data []byte, target any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(target); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return workflow.ErrInput
	}
	return nil
}

// bindFields fills a registration template's required fields from the
// destination's values and decodes the result strictly into target. Every
// name the export lists must be filled, and nothing else may be, so a
// bindings file cannot move a peer, widen a permission or change anything
// else the source recorded. Names starting with "--" are inputs the caller
// reads itself (a new token file); they are not written into the template.
func bindFields(template any, required []string, values map[string]json.RawMessage, target any) error {
	for name := range values {
		if !slices.Contains(required, name) {
			return fmt.Errorf("%q is not a binding this member asks for", name)
		}
	}
	raw, err := json.Marshal(template)
	if err != nil {
		return err
	}
	var document map[string]any
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if err = d.Decode(&document); err != nil {
		return err
	}
	for _, name := range required {
		value, ok := values[name]
		if !ok {
			return fmt.Errorf("binding %q is missing", name)
		}
		if strings.HasPrefix(name, "--") {
			var path string
			if json.Unmarshal(value, &path) != nil || path == "" {
				return fmt.Errorf("binding %q must name a file", name)
			}
			continue
		}
		var v any
		vd := json.NewDecoder(bytes.NewReader(value))
		vd.UseNumber()
		if vd.Decode(&v) != nil {
			return fmt.Errorf("binding %q is not JSON", name)
		}
		parts := strings.Split(name, ".")
		node := document
		for _, part := range parts[:len(parts)-1] {
			next, ok := node[part].(map[string]any)
			if !ok {
				if node[part] != nil {
					return fmt.Errorf("binding %q crosses a value", name)
				}
				next = map[string]any{}
				node[part] = next
			}
			node = next
		}
		node[parts[len(parts)-1]] = v
	}
	out, err := json.Marshal(document)
	if err != nil {
		return err
	}
	if err = workflow.Decode(out, target); err != nil {
		return fmt.Errorf("bindings do not fit this member's registration: %w", err)
	}
	return nil
}

// estateMember is one member decoded, checked against its manifest entry
// and bound to the destination's values.
type estateMember struct {
	partner      *workflow.PortablePartner
	partnerCmd   store.PartnerCommand
	account      *custody.PortableAccount
	group        *custody.PortableAccountGroup
	groupCmd     store.AccountGroupCommand
	connection   *workflow.PortableConnection
	intake       *checks.PortableIntakePolicy
	output       *checks.PortableOutputPolicy
	pgp          *checks.PortablePGPKey
	workflow     *workflow.PortableWorkflow
	schedule     *workflow.PortableSchedule
	receipt      *delivery.PortableReceipt
	history      *workflow.PortableRunHistory
	evidence     *custody.PortableExchangeTrace
	mdn          *estateMDNSource
	endpoint     *custody.PortableExchangeEndpoint
	endpointCmd  store.ExchangeEndpointCommand
	retention    *custody.PortableRetentionPolicy
	retentionCmd store.RetentionPolicyCommand
	limit        *custody.PortablePartnerStorageLimit
	limitCmd     store.PartnerStorageCommand
	accountCmd   store.AccountCommand
	tokenFile    string
	register     workflow.ConnectionRequest
	intakeReq    checks.PolicyRequest
	outputReq    checks.OutputPolicyRequest
	pgpReq       checks.PGPKeyRequest
	bound        bool
}

// decodeEstateMember reads a member as its kind's portable document and
// checks that it says what the manifest says: the same profile, source
// workspace and source revision. Its bindings, if any, must fit.
func decodeEstateMember(manifest portability.EstateManifest, m portability.EstateMember, body []byte, b *estateBindings) (*estateMember, error) {
	out := &estateMember{}
	values, bound := b.Members[m.Name]
	out.bound = bound
	var profile, tenant, partner string
	var source any
	switch m.Kind {
	case "partner":
		// A partner registration belongs to the tenant, so its file names
		// the source tenant but not the exporting partner; the manifest's
		// checksum vouches for which estate it came in.
		out.partner = &workflow.PortablePartner{}
		if err := decodeStrict(body, out.partner); err != nil || out.partner.Profile != workflow.PortablePartnerProfile {
			return nil, portability.ErrEstate
		}
		p := out.partner
		if p.SourceRegistration == nil || p.SourceRegistration.ID != p.Source.ID || !strings.HasSuffix(m.Name, "/"+p.Source.ID+".json") {
			return nil, portability.ErrEstate
		}
		profile, tenant, partner, source = p.Profile, p.SourceTenant, manifest.SourcePartner, p.Source
		if bound {
			if err := bindFields(p.Registration, p.RequiredBindings, values, &out.partnerCmd); err != nil {
				return nil, fmt.Errorf("%s: %w", m.Name, err)
			}
			if out.partnerCmd.Credential != "" {
				return nil, fmt.Errorf("%s: %w", m.Name, workflow.ErrInput)
			}
			// The destination may give the new partner's administrator
			// fewer permissions than the source registration did, never
			// one it did not have.
			for _, permission := range out.partnerCmd.Permissions {
				if !slices.Contains(p.SourceRegistration.Permissions, permission) {
					return nil, fmt.Errorf("%s: permission %q is wider than the source registration: %w", m.Name, permission, workflow.ErrInput)
				}
			}
			json.Unmarshal(values["--new-token-file"], &out.tokenFile)
		}
	case "account":
		out.account = &custody.PortableAccount{}
		if err := decodeStrict(body, out.account); err != nil {
			return nil, portability.ErrEstate
		}
		p := out.account
		profile, tenant, partner, source = p.Profile, p.SourceTenant, p.SourcePartner, p.Source
		if bound {
			if err := bindFields(p.Registration, p.RequiredBindings, values, &out.accountCmd); err != nil {
				return nil, fmt.Errorf("%s: %w", m.Name, err)
			}
			if out.accountCmd.Operation != "create" || out.accountCmd.CredentialHash != "" {
				return nil, fmt.Errorf("%s: %w", m.Name, workflow.ErrInput)
			}
			json.Unmarshal(values["--new-token-file"], &out.tokenFile)
		}
		if profile != custody.PortableAccountProfile {
			return nil, portability.ErrEstate
		}
	case "account_group":
		out.group = &custody.PortableAccountGroup{}
		if err := decodeStrict(body, out.group); err != nil || out.group.Profile != custody.PortableAccountGroupProfile {
			return nil, portability.ErrEstate
		}
		p := out.group
		profile, tenant, partner, source = p.Profile, p.SourceTenant, p.SourcePartner, p.Source
		if bound {
			if err := bindFields(p.Registration, p.RequiredBindings, values, &out.groupCmd); err != nil {
				return nil, fmt.Errorf("%s: %w", m.Name, err)
			}
			if out.groupCmd.Operation != "create" || !store.ValidID(out.groupCmd.ID) || out.groupCmd.Group == nil || len(out.groupCmd.Group.Members) != 0 {
				return nil, fmt.Errorf("%s: %w", m.Name, workflow.ErrInput)
			}
		}
		for _, a := range p.SourceMembers {
			if !store.ValidID(a) {
				return nil, portability.ErrEstate
			}
		}
	case "connection":
		out.connection = &workflow.PortableConnection{}
		if err := decodeStrict(body, out.connection); err != nil {
			return nil, portability.ErrEstate
		}
		p := out.connection
		profile, tenant, partner, source = p.Profile, p.SourceTenant, p.SourcePartner, p.Source
		if bound {
			if err := bindFields(p.Registration, p.RequiredBindings, values, &out.register); err != nil {
				return nil, fmt.Errorf("%s: %w", m.Name, err)
			}
		}
		if profile != workflow.PortableConnectionProfile {
			return nil, portability.ErrEstate
		}
	case "intake_policy":
		// The export asks for expected_version (the destination's current
		// intake version, 0 for none) on purpose: replacing what a whole
		// partner accepts is never implied.
		out.intake = &checks.PortableIntakePolicy{}
		if err := decodeStrict(body, out.intake); err != nil || out.intake.Profile != checks.PortableIntakePolicyProfile {
			return nil, portability.ErrEstate
		}
		p := out.intake
		profile, tenant, partner, source = p.Profile, p.SourceTenant, p.SourcePartner, p.Source
		if bound {
			if err := bindFields(p.Registration, p.RequiredBindings, values, &out.intakeReq); err != nil {
				return nil, fmt.Errorf("%s: %w", m.Name, err)
			}
			if out.intakeReq.ExpectedVersion < 0 {
				return nil, fmt.Errorf("%s: expected_version must name the destination's current intake version: %w", m.Name, workflow.ErrInput)
			}
		}
	case "output_policy":
		out.output = &checks.PortableOutputPolicy{}
		if err := decodeStrict(body, out.output); err != nil || out.output.Profile != checks.PortableOutputPolicyProfile {
			return nil, portability.ErrEstate
		}
		p := out.output
		profile, tenant, partner, source = p.Profile, p.SourceTenant, p.SourcePartner, p.Source
		if bound {
			if err := bindFields(p.Registration, p.RequiredBindings, values, &out.outputReq); err != nil {
				return nil, fmt.Errorf("%s: %w", m.Name, err)
			}
		}
	case "pgp_key":
		// A public key, but registering it still asks for expected_version
		// (0 for a new key in the destination), so it is never implied.
		out.pgp = &checks.PortablePGPKey{}
		if err := decodeStrict(body, out.pgp); err != nil || out.pgp.Profile != checks.PortablePGPKeyProfile {
			return nil, portability.ErrEstate
		}
		p := out.pgp
		profile, tenant, partner, source = p.Profile, p.SourceTenant, p.SourcePartner, p.Source
		if bound {
			if err := bindFields(p.Registration, p.RequiredBindings, values, &out.pgpReq); err != nil {
				return nil, fmt.Errorf("%s: %w", m.Name, err)
			}
			if out.pgpReq.ExpectedVersion < 0 {
				return nil, fmt.Errorf("%s: expected_version must be 0 or the destination key's current version: %w", m.Name, workflow.ErrInput)
			}
		}
	case "delivery_receipt":
		// A receipt records what a receiver said about one delivery in the
		// source. It is kept as evidence; nothing in the destination can be
		// made from it, so it takes no bindings.
		if bound {
			return nil, fmt.Errorf("%s: delivery receipts are kept as evidence and take no bindings: %w", m.Name, workflow.ErrInput)
		}
		out.receipt = &delivery.PortableReceipt{}
		if err := decodeStrict(body, out.receipt); err != nil || out.receipt.Profile != delivery.PortableReceiptProfile ||
			!strings.HasSuffix(m.Name, "/"+out.receipt.Source.ID+".json") {
			return nil, portability.ErrEstate
		}
		p := out.receipt
		profile, tenant, partner, source = p.Profile, p.SourceTenant, p.SourcePartner, p.Source
	case "workflow_run_history":
		// One page of a run's committed transitions, kept like a receipt.
		if bound {
			return nil, fmt.Errorf("%s: run histories are kept as evidence and take no bindings: %w", m.Name, workflow.ErrInput)
		}
		out.history = &workflow.PortableRunHistory{}
		if err := decodeStrict(body, out.history); err != nil || out.history.Profile != workflow.PortableRunHistoryProfile ||
			!strings.HasPrefix(m.Name, "workflow-run-histories/"+out.history.Selection.RunID+"-v") {
			return nil, portability.ErrEstate
		}
		p := out.history
		profile, tenant, partner, source = p.Profile, p.SourceTenant, p.SourcePartner, p.Selection
	case "exchange_evidence":
		// The sender's evidence of one artifact exchange, kept like a receipt.
		if bound {
			return nil, fmt.Errorf("%s: exchange evidence is kept as evidence and takes no bindings: %w", m.Name, workflow.ErrInput)
		}
		out.evidence = &custody.PortableExchangeTrace{}
		if err := decodeStrict(body, out.evidence); err != nil || out.evidence.Profile != custody.PortableExchangeTraceProfile || out.evidence.Evidence == nil ||
			out.evidence.Evidence.ID != out.evidence.Source.ID || !strings.HasSuffix(m.Name, "/"+out.evidence.Source.ID+".json") {
			return nil, portability.ErrEstate
		}
		p := out.evidence
		profile, tenant, partner, source = p.Profile, p.Evidence.Tenant, p.Evidence.Partner, p.Source
	case "retention_policy":
		// The partner's retention policy. Applying it replaces the
		// destination's, so it takes the destination's current revision.
		out.retention = &custody.PortableRetentionPolicy{}
		if err := decodeStrict(body, out.retention); err != nil || out.retention.Profile != custody.PortableRetentionPolicyProfile ||
			m.Name != "retention-policies/"+out.retention.Source.Partner+"-v"+strconv.FormatInt(out.retention.Source.Revision, 10)+".json" ||
			out.retention.Source.Partner != out.retention.SourcePartner || !store.ValidRetentionCommand(out.retention.Registration) {
			return nil, portability.ErrEstate
		}
		p := out.retention
		profile, tenant, partner, source = p.Profile, p.SourceTenant, p.SourcePartner, p.Source
		if bound {
			if err := bindFields(p.Registration, p.RequiredBindings, values, &out.retentionCmd); err != nil {
				return nil, fmt.Errorf("%s: %w", m.Name, err)
			}
		}
	case "partner_storage_limit", "partner_storage_rule":
		// What a partner may store. It replaces the limit of the partner
		// that takes its place, so it takes that one's current revision. The
		// rule for every partner without a limit names none, and replaces the
		// destination's rule.
		out.limit = &custody.PortablePartnerStorageLimit{}
		err := decodeStrict(body, out.limit)
		want, name := custody.PortablePartnerStorageLimitProfile, "partner-storage-limits/"+out.limit.Source.Partner
		if m.Kind == "partner_storage_rule" {
			want, name = custody.PortablePartnerStorageRuleProfile, "partner-storage-rules/"+manifest.SourceTenant
		}
		if err != nil || out.limit.Profile != want || (out.limit.Source.Partner == "") != (m.Kind == "partner_storage_rule") ||
			m.Name != name+"-v"+strconv.FormatInt(out.limit.Source.Revision, 10)+".json" ||
			!store.ValidPartnerStorageCommand(out.limit.Registration) || out.limit.Registration.MaxBytes == nil && out.limit.Registration.MaxObjects == nil {
			return nil, portability.ErrEstate
		}
		p := out.limit
		profile, tenant, partner, source = p.Profile, p.SourceTenant, p.SourcePartner, p.Source
		if bound {
			if err := bindFields(p.Registration, p.RequiredBindings, values, &out.limitCmd); err != nil {
				return nil, fmt.Errorf("%s: %w", m.Name, err)
			}
			if out.limitCmd.ExpectedRevision < 0 {
				return nil, fmt.Errorf("%s: expected_revision must be the revision of the limit or rule it replaces, 0 for none: %w", m.Name, workflow.ErrInput)
			}
		}
	case "exchange_endpoint":
		// Who may offer artifacts to whom: the recipient and senders are
		// the source's account IDs, mapped at restore to the accounts this
		// run brings over. The destination binds the endpoint's new ID.
		out.endpoint = &custody.PortableExchangeEndpoint{}
		if err := decodeStrict(body, out.endpoint); err != nil || out.endpoint.Profile != custody.PortableExchangeEndpointProfile ||
			!strings.HasSuffix(m.Name, "/"+out.endpoint.Source.ID+".json") || out.endpoint.Registration.Definition == nil {
			return nil, portability.ErrEstate
		}
		p := out.endpoint
		profile, tenant, partner, source = p.Profile, p.SourceTenant, p.SourcePartner, p.Source
		if bound {
			if err := bindFields(p.Registration, p.RequiredBindings, values, &out.endpointCmd); err != nil {
				return nil, fmt.Errorf("%s: %w", m.Name, err)
			}
		}
	case "as2_mdn":
		// The receiver's own signed MDN for one source delivery, the exact
		// MIME as2-mdn-export writes, kept as evidence. The manifest's source
		// names the delivery and what the export checked (the receiver
		// certificate's pin, the signed report's digest, the disposition);
		// stock OpenSSL and the receiver's certificate check the signature.
		if bound {
			return nil, fmt.Errorf("%s: AS2 MDNs are kept as evidence and take no bindings: %w", m.Name, workflow.ErrInput)
		}
		out.mdn = &estateMDNSource{}
		if err := decodeStrict(m.Source, out.mdn); err != nil || !store.ValidID(out.mdn.ID) || out.mdn.Revision < 1 || !sha256Hex.MatchString(out.mdn.Hash) ||
			!sha256Hex.MatchString(out.mdn.Signer) || !sha256Hex.MatchString(out.mdn.Report) || out.mdn.Disposition == "" || len(out.mdn.Disposition) > 256 ||
			m.Name != "as2-mdns/"+out.mdn.ID+".mime" || !signedMIME(body) {
			return nil, portability.ErrEstate
		}
		tenant, partner, source = manifest.SourceTenant, manifest.SourcePartner, out.mdn
	case "workflow", "schedule":
		if bound {
			return nil, fmt.Errorf("%s: workflows and schedules are rebound through references, not member bindings: %w", m.Name, workflow.ErrInput)
		}
		if m.Kind == "workflow" {
			out.workflow = &workflow.PortableWorkflow{}
			if err := decodeStrict(body, out.workflow); err != nil || out.workflow.Profile != workflow.PortableWorkflowProfile {
				return nil, portability.ErrEstate
			}
			p := out.workflow
			tenant, partner, source = p.SourceTenant, p.SourcePartner, p.Source
		} else {
			out.schedule = &workflow.PortableSchedule{}
			if err := decodeStrict(body, out.schedule); err != nil || out.schedule.Profile != workflow.PortableScheduleProfile {
				return nil, portability.ErrEstate
			}
			p := out.schedule
			tenant, partner, source = p.SourceTenant, p.SourcePartner, p.Source
		}
	default:
		return nil, portability.ErrEstate
	}
	declared, err := json.Marshal(source)
	if err != nil || tenant != manifest.SourceTenant || partner != manifest.SourcePartner || !bytes.Equal(declared, m.Source) {
		return nil, portability.ErrEstate
	}
	return out, nil
}

// estateRebinder says what stands in for a workflow's source reference in
// the destination: the connection, output policy or OpenPGP key this run
// restored from exactly that source revision, else the bindings file's
// reference for that source ID, else nothing (the workflow stays unbound).
// A processing step whose output is checked against the partner's intake
// policy revision (instead of a producer-bound output policy) is pointed
// at the intake policy restored from exactly that revision. Something
// restored from another revision of the same ID is never substituted.
func estateRebinder(connections, outputs, intakes, keys map[workflow.Reference]workflow.Reference, references map[string]workflow.Reference) func(string, workflow.Reference) (workflow.Reference, bool) {
	return func(kind string, source workflow.Reference) (workflow.Reference, bool) {
		if to, ok := connections[source]; ok && kind == "connection" {
			return to, true
		}
		if to, ok := outputs[source]; ok && kind == "processing_output_policy" {
			return to, true
		}
		if to, ok := intakes[source]; ok && kind == "processing_output_policy" {
			return to, true
		}
		if to, ok := keys[source]; ok && kind == "public_encryption_key" {
			return to, true
		}
		to, ok := references[source.ID]
		return to, ok
	}
}

// estateRestoreKey names a member's ordinary command for idempotency: the
// same archive restored again replays what the first run made.
func estateRestoreKey(archive, name string) string {
	return "estate:" + archive[:32] + ":" + strings.TrimSuffix(strings.ReplaceAll(name, "/", ":"), ".json")
}

// runEstateRestore rebuilds an estate archive in the destination through
// the ordinary commands, in dependency order: partner-create for each bound
// partner registration (a tenant directory administrator's command, with
// no permission the source registration lacked), partner-storage-limit for
// each bound limit (on the partner that takes the source partner's place) and
// for the bound rule for every partner,
// account-create for each
// bound account, account-group-save for each bound group (with the members
// whose accounts this run restored), exchange-endpoint-command for each
// bound exchange endpoint (its recipient and senders mapped the same way,
// with their grants in the destination), connection-register for each bound
// connection,
// intake-policy-register, processing-output-policy-register and
// pgp-key-register for each bound policy or key, workflow-draft for each
// workflow whose references all resolve (connections, output policies,
// intake policy revisions and keys restored in the same run are used
// automatically), and
// workflow-schedule-draft for each schedule whose workflow is approved in
// the destination. Nothing is approved or activated: every workflow and
// schedule lands as a draft for the destination's own review. A first
// pass changes nothing; it checks the archive, that the bindings are for
// it, and that every binding fits. Running it again with the same archive
// and bindings replays what was made and continues what was waiting.
func runEstateRestore(args []string, stdout io.Writer) error {
	f := flag.NewFlagSet("estate-restore", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	tenant := f.String("tenant", "", "destination tenant UUID")
	partner := f.String("partner", "", "destination partner UUID")
	token := f.String("token-file", ".private/partner.token", "protected destination token")
	dsn := f.String("dsn-file", ".private/pg-runtime.dsn", "protected destination runtime database reference")
	storage := f.String("storage", ".private/custody", "private destination custody root")
	maxFile := f.Int64("max-file-bytes", 64<<20, "maximum upload bytes")
	maxStored := f.Int64("max-stored-bytes", 1<<30, "total custody quota, including retained orphans")
	storedObjects(f)
	input := f.String("input", "", "estate archive from estate-export")
	bindingsFile := f.String("bindings-file", "", "protected destination bindings for that archive")
	// The exchange settings, as the exchange commands take them: restoring
	// an exchange endpoint checks it against the same limits.
	exchangeEnabled := f.Bool("exchange-enabled", true, "enable registered artifact receive views; permissions are still required")
	exchangeLifetime := f.Duration("exchange-max-lifetime", 24*time.Hour, "maximum new receive-view lifetime; positive whole seconds")
	exchangeSenders := f.Int("exchange-max-senders", 16, "maximum explicit senders per receive endpoint, 1 to 128")
	exchangeViews := f.Int("exchange-max-open-views", 128, "maximum unexpired receive views per sender, 1 to 10000")
	exchangeEndpoints := f.Int("exchange-max-endpoints", 1000, "maximum registered receive endpoint IDs per partner, 1 to 10000")
	if err := f.Parse(args); err != nil || f.NArg() != 0 || *input == "" || *bindingsFile == "" || !store.ValidID(*tenant) || !store.ValidID(*partner) ||
		*maxFile < 1 || *maxFile > 1<<30 || *maxStored < *maxFile {
		return errors.New("estate-restore needs -tenant, -partner, -input and -bindings-file")
	}
	exchangeSettings := custody.ExchangeSettings{}
	if *exchangeEnabled {
		exchangeSettings = custody.ExchangeSettings{MaxLifetime: *exchangeLifetime, MaxSenders: *exchangeSenders, MaxOpenViews: *exchangeViews, MaxEndpoints: *exchangeEndpoints}
	}
	exchangeLimits, _, exchangeErr := (&custody.Service{MaxFile: *maxFile, Exchanges: exchangeSettings}).ExchangeLimits()
	exchangeOn := exchangeErr == nil
	bindings, err := readEstateBindings(*bindingsFile)
	if err != nil {
		return err
	}
	archive, err := os.Open(*input)
	if err != nil {
		return errors.New("cannot open estate archive")
	}
	defer archive.Close()
	forArchive := func(r *portability.EstateReport) error {
		if r.ArchiveSHA256 != bindings.Estate {
			return fmt.Errorf("these bindings are for another estate archive: %w", workflow.ErrInput)
		}
		return nil
	}
	names := map[string]bool{}
	var manifest portability.EstateManifest
	if _, err = portability.ReadEstate(archive, func(r *portability.EstateReport) error {
		manifest = r.Manifest
		return forArchive(r)
	}, func(m portability.EstateMember, body []byte) error {
		names[m.Name] = true
		_, err := decodeEstateMember(manifest, m, body, bindings)
		return err
	}); err != nil {
		return err
	}
	for name := range bindings.Members {
		if !names[name] {
			return fmt.Errorf("estate bindings name %q, which the archive does not hold: %w", name, workflow.ErrInput)
		}
	}

	ctx := context.Background()
	secret, err := secure.ReadSecret(*token, 64)
	if err != nil {
		return err
	}
	scope := store.Scope{Tenant: *tenant, Partner: *partner, TokenHash: secure.Digest(secret.Bytes)}
	secret.Close()
	db, err := store.Open(ctx, *dsn)
	if err != nil {
		return err
	}
	defer db.Pool.Close()
	identity, err := db.Identity(ctx, scope)
	if err != nil {
		return err
	}
	c := &custody.Service{DB: db, MaxFile: *maxFile, MaxStored: *maxStored}
	disk, err := custody.OpenExisting(*storage)
	if err != nil {
		return err
	}
	defer disk.Close()
	c.Disk = disk
	flows := &workflow.Service{Custody: c, Processor: &checks.Service{Custody: c}}

	report := estateRestoreReport{Profile: estateRestoreProfile, Estate: bindings.Estate, Counts: map[string]int{}, Members: []estateRestoreOutcome{}}
	connections := map[workflow.Reference]workflow.Reference{}
	outputs := map[workflow.Reference]workflow.Reference{}
	intakes := map[workflow.Reference]workflow.Reference{}
	// The destination account each source account was restored as, for
	// account groups' members.
	restoredAccounts := map[string]string{}
	// The destination partner that takes each source partner's place: whoever
	// runs the restore stands for whoever exported.
	restoredPartners := map[string]string{manifest.SourcePartner: scope.Partner}
	keys := map[workflow.Reference]workflow.Reference{}
	workflows := map[workflow.Reference]workflow.Reference{}
	policies := &checks.Service{Custody: c}
	if _, err = archive.Seek(0, io.SeekStart); err != nil {
		return err
	}
	_, err = portability.ReadEstate(archive, forArchive, func(m portability.EstateMember, body []byte) error {
		member, err := decodeEstateMember(manifest, m, body, bindings)
		if err != nil {
			return err
		}
		key := estateRestoreKey(bindings.Estate, m.Name)
		outcome := estateRestoreOutcome{Name: m.Name, Kind: m.Kind, Source: m.Source}
		made := func(replayed bool) {
			outcome.Outcome = "restored"
			if replayed {
				outcome.Outcome = "replayed"
			}
		}
		refuse := func(err error) {
			outcome.Outcome, outcome.Detail = "refused", err.Error()
		}
		switch {
		case member.receipt != nil:
			outcome.Outcome, outcome.Detail = "kept", "a delivery receipt is history: it stays in this archive as evidence and is not recreated"
		case member.history != nil:
			outcome.Outcome, outcome.Detail = "kept", "a run's history is history: it stays in this archive as evidence and is not recreated"
		case member.evidence != nil:
			outcome.Outcome, outcome.Detail = "kept", "an exchange's evidence is history: it stays in this archive as evidence and is not recreated"
		case member.mdn != nil:
			outcome.Outcome, outcome.Detail = "kept", "an AS2 MDN is the receiver's signed receipt: it stays in this archive as evidence; stock OpenSSL and the receiver's certificate verify it"
		case member.partner != nil:
			if !member.bound {
				outcome.Outcome, outcome.Detail = "unbound", "bind "+strings.Join(member.partner.RequiredBindings, ", ")
				break
			}
			credential, err := secure.ReadSecret(member.tokenFile, 64)
			if err != nil {
				refuse(errors.New("cannot read the new partner administrator's token file"))
				break
			}
			if len(credential.Bytes) != 64 {
				credential.Close()
				refuse(store.ErrPartnerInput)
				break
			}
			member.partnerCmd.Credential = secure.Digest(credential.Bytes)
			credential.Close()
			result, err := db.RegisterPartner(ctx, scope, key, member.partnerCmd)
			if err != nil {
				refuse(err)
				break
			}
			made(result.Replayed)
			outcome.PartnerID, outcome.AccountID = result.Partner.ID, result.Partner.Admin
			restoredPartners[member.partner.Source.ID] = result.Partner.ID
		case member.account != nil:
			if !member.bound {
				outcome.Outcome, outcome.Detail = "unbound", "bind "+strings.Join(member.account.RequiredBindings, ", ")
				break
			}
			credential, err := secure.ReadSecret(member.tokenFile, 64)
			if err != nil {
				refuse(errors.New("cannot read the new account's token file"))
				break
			}
			if len(credential.Bytes) != 64 {
				credential.Close()
				refuse(store.ErrAccountInput)
				break
			}
			member.accountCmd.CredentialHash = secure.Digest(credential.Bytes)
			credential.Close()
			result, err := db.ChangeAccount(ctx, scope, key, member.accountCmd)
			if err != nil {
				refuse(err)
				break
			}
			made(result.Replayed)
			outcome.AccountID = result.Account.ID
			restoredAccounts[member.account.Source.ID] = result.Account.ID
		case member.group != nil:
			if !member.bound {
				outcome.Outcome, outcome.Detail = "unbound", "bind "+strings.Join(member.group.RequiredBindings, ", ")
				break
			}
			// Each member keeps its place only if this run restored its
			// account: the new group names the destination account.
			cmd := member.groupCmd
			in := *cmd.Group
			in.Members = []string{}
			for _, a := range member.group.SourceMembers {
				if to, ok := restoredAccounts[a]; ok {
					in.Members = append(in.Members, to)
				} else {
					outcome.MembersLeftOut = append(outcome.MembersLeftOut, a)
				}
			}
			cmd.Group = &in
			result, err := db.ChangeAccountGroup(ctx, scope, cmd)
			if err != nil {
				refuse(err)
				break
			}
			made(result.Replayed)
			outcome.GroupID = result.Group.ID
		case member.retention != nil:
			if !member.bound {
				outcome.Outcome, outcome.Detail = "unbound", "bind "+strings.Join(member.retention.RequiredBindings, ", ")+" to replace this partner's retention policy; without it the destination keeps its own"
				break
			}
			result, err := db.SetRetentionPolicy(ctx, scope, key, member.retentionCmd)
			if err != nil {
				refuse(err)
				break
			}
			made(result.Replayed)
			if result.Policy != nil {
				outcome.RetentionRevision = result.Policy.Revision
			}
		case member.limit != nil && member.limit.Source.Partner == "":
			if !member.bound {
				outcome.Outcome, outcome.Detail = "unbound", "bind "+strings.Join(member.limit.RequiredBindings, ", ")+" to limit what every partner without a limit of its own may store; without it the destination keeps its own rule"
				break
			}
			result, err := c.SetPartnerStorageRule(ctx, scope, key, member.limitCmd)
			if err != nil {
				refuse(err)
				break
			}
			made(result.Replayed)
			outcome.LimitRevision = result.Revision
		case member.limit != nil:
			limited := member.limit.Source.Partner
			if limited != manifest.SourcePartner && !names["partners/"+limited+".json"] {
				outcome.Outcome, outcome.Detail = "unbound", "this archive does not carry partner "+limited+", so nothing says which partner takes its place; give that one its limit with partner-storage-limit"
				break
			}
			if !member.bound {
				outcome.Outcome, outcome.Detail = "unbound", "bind "+strings.Join(member.limit.RequiredBindings, ", ")+" to limit what the partner in the place of "+limited+" may store; without it the destination keeps its own rule"
				break
			}
			target, ok := restoredPartners[limited]
			if !ok {
				outcome.Outcome, outcome.Detail = "waiting", "restore partner "+limited+", which this limit is for, in this run first"
				break
			}
			result, err := c.SetPartnerStorage(ctx, scope, key, target, member.limitCmd)
			if err != nil {
				refuse(err)
				break
			}
			made(result.Replayed)
			outcome.PartnerID, outcome.LimitRevision = target, result.Revision
		case member.endpoint != nil:
			if !member.bound {
				outcome.Outcome, outcome.Detail = "unbound", "bind "+strings.Join(member.endpoint.RequiredBindings, ", ")
				break
			}
			if !exchangeOn {
				refuse(fmt.Errorf("artifact exchange is disabled in this restore: %w", store.ErrExchangeInput))
				break
			}
			// Each participant keeps its place only if this run restored its
			// account, with that account's grant in the destination.
			participant := func(source string) (store.ExchangeParticipant, bool, error) {
				to, ok := restoredAccounts[source]
				if !ok {
					return store.ExchangeParticipant{}, false, nil
				}
				a, err := db.Account(ctx, scope, to)
				if err != nil {
					return store.ExchangeParticipant{}, false, err
				}
				return store.ExchangeParticipant{Tenant: scope.Tenant, Partner: scope.Partner, Actor: to, AuthorityRevision: a.AuthorityRevision,
					RootPolicyDigest: secure.Digest([]byte(a.Root))}, true, nil
			}
			recipient, ok, err := participant(member.endpoint.SourceRecipient)
			if err != nil {
				refuse(err)
				break
			}
			if !ok {
				outcome.Outcome, outcome.Detail = "waiting", "restore account "+member.endpoint.SourceRecipient+", the endpoint's recipient, in this run first"
				break
			}
			cmd := member.endpointCmd
			definition := *cmd.Definition
			definition.Recipient, definition.Senders = recipient, []store.ExchangeParticipant{}
			for _, source := range member.endpoint.SourceSenders {
				sender, ok, err := participant(source)
				if err != nil {
					refuse(err)
					break
				}
				if ok {
					definition.Senders = append(definition.Senders, sender)
				} else {
					outcome.MembersLeftOut = append(outcome.MembersLeftOut, source)
				}
			}
			if outcome.Outcome == "refused" {
				break
			}
			cmd.Definition = &definition
			result, err := db.RegisterExchangeEndpoint(ctx, scope, key, cmd, exchangeLimits, exchangeSettings.MaxEndpoints)
			if err != nil {
				refuse(err)
				break
			}
			made(result.Replayed)
			outcome.EndpointID = result.Endpoint.ID
		case member.connection != nil:
			if !member.bound {
				outcome.Outcome, outcome.Detail = "unbound", "bind "+strings.Join(member.connection.RequiredBindings, ", ")
				break
			}
			result, err := flows.RegisterConnection(ctx, scope, key, member.register)
			var view workflow.ConnectionView
			if err == nil {
				err = json.Unmarshal(result.Resource, &view)
			}
			if err != nil {
				refuse(err)
				break
			}
			made(result.Replayed)
			destination := workflow.Reference{ID: view.ID, Version: view.Version, Hash: view.Hash}
			outcome.Destination = &destination
			connections[member.connection.Source] = destination
		case member.intake != nil:
			if !member.bound {
				outcome.Outcome, outcome.Detail = "unbound", "bind "+strings.Join(member.intake.RequiredBindings, ", ")
				break
			}
			result, err := policies.Register(ctx, scope, key, member.intakeReq)
			var policy store.Configuration
			if err == nil {
				err = json.Unmarshal(result.Resource, &policy)
			}
			if err != nil {
				refuse(err)
				break
			}
			made(result.Replayed)
			outcome.Destination = &workflow.Reference{ID: policy.ID, Version: policy.Version, Hash: policy.Hash}
			intakes[member.intake.Source] = *outcome.Destination
		case member.output != nil:
			if !member.bound {
				outcome.Outcome, outcome.Detail = "unbound", "bind "+strings.Join(member.output.RequiredBindings, ", ")
				break
			}
			result, err := policies.RegisterOutputPolicy(ctx, scope, key, member.outputReq)
			var record checks.OutputPolicyRecord
			if err == nil {
				err = json.Unmarshal(result.Resource, &record)
			}
			if err == nil && record.Policy == nil {
				err = store.ErrState
			}
			if err != nil {
				refuse(err)
				break
			}
			made(result.Replayed)
			destination := workflow.Reference{ID: record.Policy.ID, Version: record.Policy.Version, Hash: record.Policy.Hash}
			outcome.Destination = &destination
			outputs[member.output.Source] = destination
		case member.pgp != nil:
			if !member.bound {
				outcome.Outcome, outcome.Detail = "unbound", "bind "+strings.Join(member.pgp.RequiredBindings, ", ")
				break
			}
			result, err := policies.RegisterPGPKey(ctx, scope, key, member.pgpReq)
			var view checks.PGPKeyView
			if err == nil {
				err = json.Unmarshal(result.Resource, &view)
			}
			if err != nil {
				refuse(err)
				break
			}
			made(result.Replayed)
			destination := workflow.Reference{ID: view.ID, Version: view.Version, Hash: view.Hash}
			outcome.Destination = &destination
			keys[member.pgp.Source] = destination
		case member.workflow != nil:
			draft, missing, err := member.workflow.RebindDraft(estateRebinder(connections, outputs, intakes, keys, bindings.References))
			if err != nil {
				refuse(err)
				break
			}
			if len(missing) > 0 {
				wanted := make([]string, 0, len(missing))
				for _, d := range missing {
					wanted = append(wanted, fmt.Sprintf("%s %s v%d", d.Kind, d.ID, d.Version))
				}
				outcome.Outcome, outcome.Detail = "unbound", "add references for "+strings.Join(wanted, ", ")
				break
			}
			result, err := flows.Draft(ctx, scope, key, draft)
			var drafted store.Configuration
			if err == nil {
				err = json.Unmarshal(result.Resource, &drafted)
			}
			if err != nil {
				refuse(err)
				break
			}
			made(result.Replayed)
			destination := workflow.Reference{ID: drafted.ID, Version: drafted.Version, Hash: drafted.Hash}
			outcome.Destination = &destination
			workflows[member.workflow.Source] = destination
		case member.schedule != nil:
			selection := member.schedule.Selection
			destination, ok := workflows[selection.Workflow]
			if !ok {
				destination, ok = bindings.References[selection.Workflow.ID]
			}
			if !ok {
				outcome.Outcome, outcome.Detail = "unbound", fmt.Sprintf("add a reference for workflow %s v%d", selection.Workflow.ID, selection.Workflow.Version)
				break
			}
			current, err := flows.Configuration(ctx, scope, destination.ID, destination.Version)
			if err != nil {
				refuse(err)
				break
			}
			if current.Hash != destination.Hash {
				refuse(store.ErrRevision)
				break
			}
			if current.State != "approved" {
				outcome.Outcome, outcome.Detail = "waiting", fmt.Sprintf("approve workflow %s v%d in the destination, then run estate-restore again", destination.ID, destination.Version)
				break
			}
			// A schedule that reads the namespace keeps its recorded directory;
			// the destination must have it before the schedule can be drafted.
			if selection.Arrival == nil && selection.Source.Directory != "" {
				if _, err = c.StatPath(ctx, scope, selection.Source.Directory); errors.Is(err, store.ErrNotFound) {
					outcome.Outcome, outcome.Detail = "waiting", fmt.Sprintf("create directory %s in the destination namespace, then run estate-restore again", selection.Source.Directory)
					break
				} else if err != nil {
					refuse(err)
					break
				}
			}
			selection.Workflow, selection.ExpectedAuthority = destination, identity.AuthorityRevision
			preview, err := flows.PreviewSchedule(ctx, scope, selection)
			if err != nil {
				refuse(err)
				break
			}
			result, err := flows.DraftSchedule(ctx, scope, key, workflow.ScheduleDraftRequest{Selection: selection, Hash: preview.Hash})
			var resource workflow.ScheduleResource
			if err == nil {
				err = json.Unmarshal(result.Resource, &resource)
			}
			if err != nil {
				refuse(err)
				break
			}
			made(result.Replayed)
			outcome.Destination = &workflow.Reference{ID: resource.Schedule.ID, Version: resource.Schedule.Version, Hash: resource.Schedule.Hash}
		}
		report.Counts[outcome.Outcome]++
		report.Members = append(report.Members, outcome)
		return nil
	})
	// What was made before a stop is still reported; running again with
	// the same files replays it.
	if encodeErr := json.NewEncoder(stdout).Encode(report); err == nil {
		err = encodeErr
	}
	if err != nil {
		return err
	}
	if report.Counts["refused"] > 0 {
		return errEstateRestore
	}
	return nil
}
