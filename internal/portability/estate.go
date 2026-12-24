package portability

import (
	"archive/tar"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

// A whole-estate export puts every portable resource one account may read
// (the tenant's partner registrations and what each partner may store when
// that account is a tenant directory administrator, accounts, account groups, connections, intake
// and output policies, OpenPGP public keys, workflows, schedules) into one
// archive that ordinary tar and sha256sum can open: manifest.json first,
// naming each member's kind, source, size and SHA-256, then the members in
// that order. Each member is exactly what the resource's own portable
// export writes. Members are grouped by kind in dependency order
// (partners, their storage limits, accounts, account groups, connections, intake policies,
// output policies, OpenPGP keys, workflows, schedules), so a restore can
// rebind each member to the ones before it in a single pass.
const (
	EstateProfile    = "freightctl-portable-estate-v1"
	MaxEstateMembers = 5000
	maxEstateMember  = 64 << 10
	// MaxEstateMemberBytes is the largest member an estate archive holds.
	MaxEstateMemberBytes = maxEstateMember
	maxEstateManifest    = 2 << 20
	maxEstateArchive     = maxEstateManifest + MaxEstateMembers*(maxEstateMember+1024) + 2048
)

var ErrEstate = errors.New("estate archive format, bounds or integrity check failed")

type EstateMember struct {
	Name   string          `json:"name"`
	Kind   string          `json:"kind"`
	Source json.RawMessage `json:"source"`
	Size   int             `json:"size_bytes"`
	SHA256 string          `json:"sha256"`
}

// EstateSkip names what was left out, and why. Reason forbidden: the
// exporting account may not read that kind at all (no ID). Reason
// no_registration: a partner made at installation or by deployment
// maintenance rather than registered through partner-create has no
// registration record to carry, so the estate names its ID instead of
// silently dropping it.
type EstateSkip struct {
	Kind   string `json:"kind"`
	Reason string `json:"reason"`
	ID     string `json:"id,omitempty"`
}

type EstateManifest struct {
	Schema        int            `json:"schema_version"`
	Profile       string         `json:"profile"`
	SourceTenant  string         `json:"source_tenant_id"`
	SourcePartner string         `json:"source_partner_id"`
	CreatedAt     time.Time      `json:"created_at"`
	Members       []EstateMember `json:"members"`
	Skipped       []EstateSkip   `json:"skipped"`
}

type EstateReport struct {
	Manifest       EstateManifest
	ManifestSHA256 string
	ArchiveSHA256  string
}

var (
	// Partner registrations come first: each one is a whole other
	// workspace of the tenant and depends on nothing else in the estate.
	// Account groups come right after accounts: a group's members are
	// accounts, so a restore makes the accounts first. Delivery receipts
	// workflow run histories and artifact exchange evidence come last: they
	// are history kept as evidence, and estate-receipts-export,
	// estate-run-histories-export and estate-exchange-evidence-export write
	// them in archives of their own, a page at a time. A run history member
	// is one page of a run's transitions, -v1 the first. An AS2 MDN is the
	// receiver's own signed receipt, filed beside the delivery's receipt
	// (the same rank, so each delivery's evidence stays together) as the
	// exact MIME bytes as2-mdn-export writes, which stock OpenSSL verifies.
	estateKinds = map[string]string{"partner": "partners/", "account": "accounts/", "account_group": "account-groups/", "connection": "connections/", "intake_policy": "intake-policies/",
		"output_policy": "output-policies/", "pgp_key": "openpgp-keys/", "workflow": "workflows/", "schedule": "schedules/", "delivery_receipt": "delivery-receipts/",
		"as2_mdn": "as2-mdns/", "workflow_run_history": "workflow-run-histories/", "exchange_evidence": "exchange-evidence/",
		"exchange_endpoint": "exchange-endpoints/", "retention_policy": "retention-policies/", "partner_storage_limit": "partner-storage-limits/",
		"partner_storage_rule": "partner-storage-rules/"}
	estateOrder = map[string]int{"partner": 0, "account": 1, "account_group": 2, "connection": 3, "intake_policy": 4, "output_policy": 5, "pgp_key": 6, "workflow": 7, "schedule": 8,
		"delivery_receipt": 9, "as2_mdn": 9, "workflow_run_history": 10, "exchange_evidence": 11,
		// An exchange endpoint names accounts, so it comes after them, with
		// the account groups.
		"exchange_endpoint": 2,
		// The partner's retention policy, a filing rule like the intake policy.
		"retention_policy": 4,
		// What a partner may store names that partner, so it comes after the
		// partners, with the accounts.
		"partner_storage_limit": 1,
		// The tenant's one rule for the partners without such a limit, filed
		// under the tenant's ID.
		"partner_storage_rule": 1}
	estateName  = regexp.MustCompile(`^(?:(partners|accounts|account-groups|exchange-endpoints|retention-policies|partner-storage-limits|partner-storage-rules|connections|intake-policies|output-policies|openpgp-keys|workflows|schedules|delivery-receipts|workflow-run-histories|exchange-evidence)/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(-v[1-9][0-9]{0,8})?\.json|as2-mdns/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.mime)$`)
	sha256Shape = regexp.MustCompile(`^[0-9a-f]{64}$`)
	uuidShape   = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

func estateManifestBytes(m EstateManifest) ([]byte, error) {
	if m.Schema != 1 || m.Profile != EstateProfile || len(m.Members) > MaxEstateMembers || m.CreatedAt.IsZero() {
		return nil, ErrEstate
	}
	seen := map[string]bool{}
	rank := 0
	for _, member := range m.Members {
		prefix, ok := estateKinds[member.Kind]
		if !ok || !estateName.MatchString(member.Name) || len(member.Name) < len(prefix) || member.Name[:len(prefix)] != prefix || seen[member.Name] ||
			member.Size < 1 || member.Size > maxEstateMember || !sha256Shape.MatchString(member.SHA256) || len(member.Source) == 0 || len(member.Source) > 1024 ||
			estateOrder[member.Kind] < rank {
			return nil, ErrEstate
		}
		seen[member.Name] = true
		rank = estateOrder[member.Kind]
	}
	unregistered, unfiled := map[string]bool{}, map[string]bool{}
	for _, skip := range m.Skipped {
		if _, ok := estateKinds[skip.Kind]; !ok {
			return nil, ErrEstate
		}
		switch skip.Reason {
		case "forbidden":
			if skip.ID != "" {
				return nil, ErrEstate
			}
		case "no_registration":
			// Only a partner can lack a registration, each is named once,
			// and never the exporting partner, whose estate this is.
			if skip.Kind != "partner" || !uuidShape.MatchString(skip.ID) || unregistered[skip.ID] || skip.ID == m.SourcePartner {
				return nil, ErrEstate
			}
			unregistered[skip.ID] = true
		case "held", "closed":
			// A recipient's live view left out, named by its exchange once:
			// its bytes are withheld, so the view is opaque, or it closed
			// during the export.
			if skip.Kind != "exchange_evidence" || !uuidShape.MatchString(skip.ID) || unfiled[skip.ID] {
				return nil, ErrEstate
			}
			unfiled[skip.ID] = true
		case "no_storage", "too_large":
			// An AS2 MDN left out, named by its delivery once: the export
			// was not given the custody storage that holds it, or it is
			// larger than an estate member may be (as2-mdn-export still
			// writes it on its own).
			if skip.Kind != "as2_mdn" || !uuidShape.MatchString(skip.ID) || unfiled[skip.ID] {
				return nil, ErrEstate
			}
			unfiled[skip.ID] = true
		default:
			return nil, ErrEstate
		}
	}
	data, err := json.Marshal(m)
	if err != nil {
		return nil, ErrEstate
	}
	data = append(data, '\n')
	if len(data) > maxEstateManifest {
		return nil, ErrEstate
	}
	return data, nil
}

func writeEstateMember(archive *tar.Writer, member EstateMember, body []byte) error {
	if len(body) != member.Size || secure.Digest(body) != member.SHA256 {
		return ErrEstate
	}
	if err := writeHeader(archive, member.Name, int64(len(body))); err != nil {
		return err
	}
	_, err := archive.Write(body)
	return err
}

// WriteEstate writes the canonical USTAR stream: manifest.json, then each
// member's exact bytes. The caller owns private staging and publication.
func WriteEstate(output io.Writer, m EstateManifest, bodies [][]byte) (*EstateReport, error) {
	if len(bodies) != len(m.Members) {
		return nil, ErrEstate
	}
	data, err := estateManifestBytes(m)
	if err != nil {
		return nil, err
	}
	hash := secure.NewDigest()
	archive := tar.NewWriter(io.MultiWriter(output, hash))
	if err = writeManifest(archive, data); err != nil {
		return nil, err
	}
	for i, member := range m.Members {
		if err = writeEstateMember(archive, member, bodies[i]); err != nil {
			return nil, err
		}
	}
	if err = archive.Close(); err != nil {
		return nil, err
	}
	return &EstateReport{Manifest: m, ManifestSHA256: secure.Digest(data), ArchiveSHA256: hex.EncodeToString(hash.Sum(nil))}, nil
}

// VerifyEstate reads without extracting and re-encodes the canonical
// archive into a second digest, so hidden headers, other metadata,
// padding or entries the manifest does not name cannot pass.
func VerifyEstate(input io.Reader) (*EstateReport, error) {
	raw := &io.LimitedReader{R: input, N: maxEstateArchive + 1}
	hash := secure.NewDigest()
	archive := tar.NewReader(io.TeeReader(raw, hash))
	header, err := archive.Next()
	if err != nil || header.Typeflag != tar.TypeReg || header.Name != "manifest.json" || header.Size < 1 || header.Size > maxEstateManifest {
		return nil, ErrEstate
	}
	data, err := io.ReadAll(archive)
	if err != nil {
		return nil, ErrEstate
	}
	var m EstateManifest
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&m) != nil {
		return nil, ErrEstate
	}
	canonical, err := estateManifestBytes(m)
	if err != nil || !bytes.Equal(data, canonical) {
		return nil, ErrEstate
	}
	expected := secure.NewDigest()
	reencode := tar.NewWriter(expected)
	if writeManifest(reencode, data) != nil {
		return nil, ErrEstate
	}
	for _, member := range m.Members {
		header, err := archive.Next()
		if err != nil || header.Typeflag != tar.TypeReg || header.Name != member.Name || header.Size != int64(member.Size) {
			return nil, ErrEstate
		}
		body, err := io.ReadAll(io.LimitReader(archive, int64(member.Size)+1))
		if err != nil || writeEstateMember(reencode, member, body) != nil {
			return nil, ErrEstate
		}
	}
	var extra [1]byte
	_, end := archive.Next()
	n, trailing := raw.Read(extra[:])
	digest := hash.Sum(nil)
	if end != io.EOF || n != 0 || trailing != io.EOF || raw.N <= 0 || reencode.Close() != nil || !bytes.Equal(digest, expected.Sum(nil)) {
		return nil, ErrEstate
	}
	return &EstateReport{Manifest: m, ManifestSHA256: secure.Digest(data), ArchiveSHA256: hex.EncodeToString(digest)}, nil
}

// ReadEstate verifies a whole estate archive first, hands the result to
// verified (which may refuse it), then reads the archive again from the
// start and hands each member's bytes to visit in manifest order. Nothing
// is visited unless the whole archive verified, and each member is checked
// again against the verified manifest as it is read, so a file changed
// between the two passes stops before the changed member is used.
func ReadEstate(input io.ReadSeeker, verified func(*EstateReport) error, visit func(EstateMember, []byte) error) (*EstateReport, error) {
	report, err := VerifyEstate(input)
	if err != nil {
		return nil, err
	}
	if verified != nil {
		if err = verified(report); err != nil {
			return nil, err
		}
	}
	if _, err = input.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	archive := tar.NewReader(io.LimitReader(input, maxEstateArchive+1))
	header, err := archive.Next()
	if err != nil || header.Name != "manifest.json" || header.Size < 1 || header.Size > maxEstateManifest {
		return nil, ErrEstate
	}
	data, err := io.ReadAll(archive)
	if err != nil || secure.Digest(data) != report.ManifestSHA256 {
		return nil, ErrEstate
	}
	for _, member := range report.Manifest.Members {
		header, err := archive.Next()
		if err != nil || header.Typeflag != tar.TypeReg || header.Name != member.Name || header.Size != int64(member.Size) {
			return nil, ErrEstate
		}
		body, err := io.ReadAll(io.LimitReader(archive, int64(member.Size)+1))
		if err != nil || len(body) != member.Size || secure.Digest(body) != member.SHA256 {
			return nil, ErrEstate
		}
		if err = visit(member, body); err != nil {
			return nil, err
		}
	}
	return report, nil
}
