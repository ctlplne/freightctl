package portability

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"errors"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

func estateFixture(t *testing.T) (EstateManifest, [][]byte) {
	t.Helper()
	bodies := [][]byte{[]byte(`{"profile":"freightctl-portable-account-v1"}` + "\n"), []byte(`{"profile":"freightctl-portable-workflow-v1"}` + "\n")}
	m := EstateManifest{Schema: 1, Profile: EstateProfile, SourceTenant: "11111111-1111-4111-8111-111111111111", SourcePartner: "22222222-2222-4222-8222-222222222222",
		CreatedAt: time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC),
		Members: []EstateMember{
			{Name: "accounts/33333333-3333-4333-8333-333333333333.json", Kind: "account", Source: json.RawMessage(`{"id":"33333333-3333-4333-8333-333333333333","revision":2}`), Size: len(bodies[0]), SHA256: secure.Digest(bodies[0])},
			{Name: "workflows/44444444-4444-4444-8444-444444444444-v3.json", Kind: "workflow", Source: json.RawMessage(`{"id":"44444444-4444-4444-8444-444444444444","version":3}`), Size: len(bodies[1]), SHA256: secure.Digest(bodies[1])},
		},
		Skipped: []EstateSkip{{Kind: "schedule", Reason: "forbidden"}}}
	return m, bodies
}

// An estate archive round-trips through its verifier, and any change the
// manifest does not account for is refused: a changed member, an added
// entry, members out of order, an unknown manifest field or a member whose
// name does not match its kind.
func TestEstateArchiveVerifiesOnlyAsWritten(t *testing.T) {
	m, bodies := estateFixture(t)
	var out bytes.Buffer
	report, err := WriteEstate(&out, m, bodies)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := VerifyEstate(bytes.NewReader(out.Bytes()))
	if err != nil || verified.ArchiveSHA256 != report.ArchiveSHA256 || verified.ManifestSHA256 != report.ManifestSHA256 || len(verified.Manifest.Members) != 2 {
		t.Fatalf("verify: %+v %v", verified, err)
	}
	refused := func(name string, archive []byte) {
		t.Helper()
		if _, err := VerifyEstate(bytes.NewReader(archive)); !errors.Is(err, ErrEstate) {
			t.Errorf("%s verified", name)
		}
	}
	changed := bytes.Clone(out.Bytes())
	i := bytes.Index(changed, bodies[1])
	changed[i+5] ^= 1
	refused("a changed member", changed)

	var grown bytes.Buffer
	w := tar.NewWriter(&grown)
	r := tar.NewReader(bytes.NewReader(out.Bytes()))
	for {
		h, err := r.Next()
		if err != nil {
			break
		}
		w.WriteHeader(h)
		var body bytes.Buffer
		body.ReadFrom(r)
		w.Write(body.Bytes())
	}
	w.WriteHeader(&tar.Header{Name: "schedules/55555555-5555-4555-8555-555555555555-v1.json", Typeflag: tar.TypeReg, Mode: 0600, Size: 2, Format: tar.FormatUSTAR})
	w.Write([]byte("{}"))
	w.Close()
	refused("an added entry", grown.Bytes())

	// Kinds go in dependency order: a workflow before an account is not
	// written, so a restore never meets a member before what it depends on.
	swapped := m
	swapped.Members = []EstateMember{m.Members[1], m.Members[0]}
	if _, err = WriteEstate(&bytes.Buffer{}, swapped, [][]byte{bodies[1], bodies[0]}); !errors.Is(err, ErrEstate) {
		t.Fatal("kinds out of dependency order were written")
	}
	var mixed bytes.Buffer
	mw := tar.NewWriter(&mixed)
	data, _ := estateManifestBytes(m)
	writeManifest(mw, data)
	writeEstateMember(mw, m.Members[1], bodies[1])
	mw.Close()
	refused("members out of order", mixed.Bytes())

	var extra bytes.Buffer
	xw := tar.NewWriter(&extra)
	withField := bytes.Replace(data, []byte(`"schema_version":1`), []byte(`"schema_version":1,"note":"x"`), 1)
	writeManifest(xw, withField)
	writeEstateMember(xw, m.Members[0], bodies[0])
	writeEstateMember(xw, m.Members[1], bodies[1])
	xw.Close()
	refused("an unknown manifest field", extra.Bytes())

	wrongKind := m
	wrongKind.Members = []EstateMember{m.Members[0], m.Members[1]}
	wrongKind.Members[0].Kind = "workflow"
	if _, err = WriteEstate(&bytes.Buffer{}, wrongKind, bodies); !errors.Is(err, ErrEstate) {
		t.Fatal("a member whose name does not match its kind was written")
	}
	badBody := [][]byte{bodies[0], []byte("{}\n")}
	if _, err = WriteEstate(&bytes.Buffer{}, m, badBody); !errors.Is(err, ErrEstate) {
		t.Fatal("a body that differs from its manifest entry was written")
	}
}

// Policies sit between connections and workflows: a policy after a
// workflow, or under another kind's folder, is not written.
func TestEstatePoliciesComeBeforeTheWorkflowsThatUseThem(t *testing.T) {
	m, bodies := estateFixture(t)
	policy := []byte(`{"profile":"freightctl-portable-output-policy-v1"}` + "\n")
	intake := []byte(`{"profile":"freightctl-portable-intake-policy-v1"}` + "\n")
	member := func(name, kind string, body []byte) EstateMember {
		return EstateMember{Name: name, Kind: kind, Source: json.RawMessage(`{"id":"x"}`), Size: len(body), SHA256: secure.Digest(body)}
	}
	in := member("intake-policies/55555555-5555-4555-8555-555555555555-v2.json", "intake_policy", intake)
	out := member("output-policies/66666666-6666-4666-8666-666666666666-v1.json", "output_policy", policy)
	ordered := m
	ordered.Members = []EstateMember{m.Members[0], in, out, m.Members[1]}
	var buf bytes.Buffer
	if _, err := WriteEstate(&buf, ordered, [][]byte{bodies[0], intake, policy, bodies[1]}); err != nil {
		t.Fatal(err)
	}
	if report, err := VerifyEstate(bytes.NewReader(buf.Bytes())); err != nil || len(report.Manifest.Members) != 4 {
		t.Fatal("policies in order did not verify", err)
	}
	late := m
	late.Members = []EstateMember{m.Members[0], m.Members[1], out}
	if _, err := WriteEstate(&bytes.Buffer{}, late, [][]byte{bodies[0], bodies[1], policy}); !errors.Is(err, ErrEstate) {
		t.Fatal("an output policy after a workflow was written")
	}
	misfiled := m
	wrong := out
	wrong.Kind = "intake_policy"
	misfiled.Members = []EstateMember{m.Members[0], wrong, m.Members[1]}
	if _, err := WriteEstate(&bytes.Buffer{}, misfiled, [][]byte{bodies[0], policy, bodies[1]}); !errors.Is(err, ErrEstate) {
		t.Fatal("an output policy filed as an intake policy was written")
	}
}

// Partner registrations come before everything else, and a partner with no
// registration to carry is named once by ID under skipped, never the
// exporting partner and never for another kind or reason.
func TestEstatePartnersComeFirstAndUnregisteredOnesAreNamed(t *testing.T) {
	m, bodies := estateFixture(t)
	partner := []byte(`{"profile":"freightctl-portable-partner-v1"}` + "\n")
	member := EstateMember{Name: "partners/55555555-5555-4555-8555-555555555555.json", Kind: "partner", Source: json.RawMessage(`{"id":"55555555-5555-4555-8555-555555555555"}`),
		Size: len(partner), SHA256: secure.Digest(partner)}
	first := m
	first.Members = []EstateMember{member, m.Members[0], m.Members[1]}
	first.Skipped = []EstateSkip{{Kind: "partner", Reason: "no_registration", ID: "66666666-6666-4666-8666-666666666666"}, {Kind: "schedule", Reason: "forbidden"}}
	var buf bytes.Buffer
	if _, err := WriteEstate(&buf, first, [][]byte{partner, bodies[0], bodies[1]}); err != nil {
		t.Fatal(err)
	}
	report, err := VerifyEstate(bytes.NewReader(buf.Bytes()))
	if err != nil || len(report.Manifest.Members) != 3 || report.Manifest.Skipped[0].ID != "66666666-6666-4666-8666-666666666666" {
		t.Fatalf("partners first did not verify: %+v %v", report, err)
	}
	late := m
	late.Members = []EstateMember{m.Members[0], member, m.Members[1]}
	if _, err = WriteEstate(&bytes.Buffer{}, late, [][]byte{bodies[0], partner, bodies[1]}); !errors.Is(err, ErrEstate) {
		t.Fatal("a partner after an account was written")
	}
	for name, skipped := range map[string][]EstateSkip{
		"no ID":                    {{Kind: "partner", Reason: "no_registration"}},
		"not a partner":            {{Kind: "account", Reason: "no_registration", ID: "66666666-6666-4666-8666-666666666666"}},
		"forbidden with an ID":     {{Kind: "partner", Reason: "forbidden", ID: "66666666-6666-4666-8666-666666666666"}},
		"named twice":              {{Kind: "partner", Reason: "no_registration", ID: "66666666-6666-4666-8666-666666666666"}, {Kind: "partner", Reason: "no_registration", ID: "66666666-6666-4666-8666-666666666666"}},
		"the exporting partner":    {{Kind: "partner", Reason: "no_registration", ID: m.SourcePartner}},
		"an unknown reason":        {{Kind: "partner", Reason: "lost", ID: "66666666-6666-4666-8666-666666666666"}},
		"an ID that is not a UUID": {{Kind: "partner", Reason: "no_registration", ID: "../66666666"}},
	} {
		bad := m
		bad.Skipped = skipped
		if _, err := WriteEstate(&bytes.Buffer{}, bad, bodies); !errors.Is(err, ErrEstate) {
			t.Errorf("%s was written", name)
		}
	}
}

// Delivery receipts come after every resource, under their own folder: a
// receipt before a workflow, or filed as another kind, is not written.
func TestEstateReceiptsComeLast(t *testing.T) {
	m, bodies := estateFixture(t)
	body := []byte(`{"profile":"freightctl-portable-delivery-receipt-v1"}` + "\n")
	receipt := EstateMember{Name: "delivery-receipts/77777777-7777-4777-8777-777777777777.json", Kind: "delivery_receipt",
		Source: json.RawMessage(`{"id":"77777777-7777-4777-8777-777777777777"}`), Size: len(body), SHA256: secure.Digest(body)}
	last := m
	last.Members = []EstateMember{m.Members[0], m.Members[1], receipt}
	if _, err := WriteEstate(&bytes.Buffer{}, last, [][]byte{bodies[0], bodies[1], body}); err != nil {
		t.Fatal(err)
	}
	early := m
	early.Members = []EstateMember{m.Members[0], receipt, m.Members[1]}
	if _, err := WriteEstate(&bytes.Buffer{}, early, [][]byte{bodies[0], body, bodies[1]}); !errors.Is(err, ErrEstate) {
		t.Fatal("a receipt before a workflow was written")
	}
	misfiled := receipt
	misfiled.Kind = "schedule"
	wrong := m
	wrong.Members = []EstateMember{m.Members[0], m.Members[1], misfiled}
	if _, err := WriteEstate(&bytes.Buffer{}, wrong, [][]byte{bodies[0], bodies[1], body}); !errors.Is(err, ErrEstate) {
		t.Fatal("a receipt filed as a schedule was written")
	}
}

// Run history pages come after delivery receipts, each page under its run
// with a -v page number.
func TestEstateRunHistoriesComeAfterReceipts(t *testing.T) {
	m, bodies := estateFixture(t)
	receiptBody := []byte(`{"profile":"freightctl-portable-delivery-receipt-v1"}` + "\n")
	historyBody := []byte(`{"profile":"freightctl-portable-workflow-run-history-v1"}` + "\n")
	receipt := EstateMember{Name: "delivery-receipts/77777777-7777-4777-8777-777777777777.json", Kind: "delivery_receipt",
		Source: json.RawMessage(`{"id":"77777777-7777-4777-8777-777777777777"}`), Size: len(receiptBody), SHA256: secure.Digest(receiptBody)}
	history := EstateMember{Name: "workflow-run-histories/88888888-8888-4888-8888-888888888888-v1.json", Kind: "workflow_run_history",
		Source: json.RawMessage(`{"run_id":"88888888-8888-4888-8888-888888888888"}`), Size: len(historyBody), SHA256: secure.Digest(historyBody)}
	ordered := m
	ordered.Members = []EstateMember{m.Members[0], m.Members[1], receipt, history}
	if _, err := WriteEstate(&bytes.Buffer{}, ordered, [][]byte{bodies[0], bodies[1], receiptBody, historyBody}); err != nil {
		t.Fatal(err)
	}
	swapped := m
	swapped.Members = []EstateMember{m.Members[0], m.Members[1], history, receipt}
	if _, err := WriteEstate(&bytes.Buffer{}, swapped, [][]byte{bodies[0], bodies[1], historyBody, receiptBody}); !errors.Is(err, ErrEstate) {
		t.Fatal("a run history before a receipt was written")
	}
}

// Exchange evidence comes after run histories, under its own folder.
func TestEstateExchangeEvidenceComesLast(t *testing.T) {
	m, bodies := estateFixture(t)
	historyBody := []byte(`{"profile":"freightctl-portable-workflow-run-history-v1"}` + "\n")
	evidenceBody := []byte(`{"profile":"freightctl-portable-exchange-evidence-v1"}` + "\n")
	history := EstateMember{Name: "workflow-run-histories/88888888-8888-4888-8888-888888888888-v1.json", Kind: "workflow_run_history",
		Source: json.RawMessage(`{"run_id":"88888888-8888-4888-8888-888888888888"}`), Size: len(historyBody), SHA256: secure.Digest(historyBody)}
	evidence := EstateMember{Name: "exchange-evidence/99999999-9999-4999-8999-999999999999.json", Kind: "exchange_evidence",
		Source: json.RawMessage(`{"exchange_id":"99999999-9999-4999-8999-999999999999"}`), Size: len(evidenceBody), SHA256: secure.Digest(evidenceBody)}
	ordered := m
	ordered.Members = []EstateMember{m.Members[0], m.Members[1], history, evidence}
	if _, err := WriteEstate(&bytes.Buffer{}, ordered, [][]byte{bodies[0], bodies[1], historyBody, evidenceBody}); err != nil {
		t.Fatal(err)
	}
	swapped := m
	swapped.Members = []EstateMember{m.Members[0], m.Members[1], evidence, history}
	if _, err := WriteEstate(&bytes.Buffer{}, swapped, [][]byte{bodies[0], bodies[1], evidenceBody, historyBody}); !errors.Is(err, ErrEstate) {
		t.Fatal("exchange evidence before a run history was written")
	}
}

// An AS2 MDN is filed as the exact MIME beside its delivery's receipt (the
// same rank, so receipts and MDNs interleave per delivery), only under
// as2-mdns/ with a .mime name; one left out is named once by its delivery
// as no_storage or too_large, and only as an AS2 MDN.
func TestEstateAS2MDNsSitBesideTheirReceipts(t *testing.T) {
	m, bodies := estateFixture(t)
	receiptBody := []byte(`{"profile":"freightctl-portable-delivery-receipt-v1"}` + "\n")
	mdnBody := []byte("Content-Type: multipart/signed; protocol=\"application/pkcs7-signature\"; boundary=b\r\n\r\n--b--\r\n")
	historyBody := []byte(`{"profile":"freightctl-portable-workflow-run-history-v1"}` + "\n")
	receipt := func(id string) EstateMember {
		return EstateMember{Name: "delivery-receipts/" + id + ".json", Kind: "delivery_receipt",
			Source: json.RawMessage(`{"id":"` + id + `"}`), Size: len(receiptBody), SHA256: secure.Digest(receiptBody)}
	}
	mdn := func(id string) EstateMember {
		return EstateMember{Name: "as2-mdns/" + id + ".mime", Kind: "as2_mdn",
			Source: json.RawMessage(`{"id":"` + id + `"}`), Size: len(mdnBody), SHA256: secure.Digest(mdnBody)}
	}
	history := EstateMember{Name: "workflow-run-histories/88888888-8888-4888-8888-888888888888-v1.json", Kind: "workflow_run_history",
		Source: json.RawMessage(`{"run_id":"88888888-8888-4888-8888-888888888888"}`), Size: len(historyBody), SHA256: secure.Digest(historyBody)}
	const one, two = "77777777-7777-4777-8777-777777777777", "77777777-7777-4777-8777-777777777778"
	write := func(members []EstateMember, skipped []EstateSkip) error {
		x := m
		x.Members = append([]EstateMember{m.Members[0], m.Members[1]}, members...)
		x.Skipped = skipped
		all := [][]byte{bodies[0], bodies[1]}
		for _, member := range members {
			switch member.Kind {
			case "as2_mdn":
				all = append(all, mdnBody)
			case "workflow_run_history":
				all = append(all, historyBody)
			default:
				all = append(all, receiptBody)
			}
		}
		_, err := WriteEstate(&bytes.Buffer{}, x, all)
		return err
	}
	if err := write([]EstateMember{receipt(one), mdn(one), receipt(two), mdn(two)}, []EstateSkip{{Kind: "as2_mdn", ID: "77777777-7777-4777-8777-777777777779", Reason: "no_storage"},
		{Kind: "as2_mdn", ID: "77777777-7777-4777-8777-77777777777a", Reason: "too_large"}}); err != nil {
		t.Fatal("a delivery's receipt and MDN side by side", err)
	}
	if err := write([]EstateMember{mdn(one), history}, nil); err != nil {
		t.Fatal("an MDN alone, before a run history", err)
	}
	if err := write([]EstateMember{history, mdn(one)}, nil); !errors.Is(err, ErrEstate) {
		t.Fatal("an MDN after a run history was written")
	}
	asJSON := mdn(one)
	asJSON.Name = "as2-mdns/" + one + ".json"
	elsewhere := mdn(one)
	elsewhere.Name = "delivery-receipts/" + one + ".mime"
	misfiled := receipt(one)
	misfiled.Name = "as2-mdns/" + one + ".mime"
	for name, member := range map[string]EstateMember{"a .json MDN": asJSON, "a .mime outside as2-mdns": elsewhere, "a receipt under as2-mdns": misfiled} {
		if err := write([]EstateMember{member}, nil); !errors.Is(err, ErrEstate) {
			t.Fatalf("%s was written", name)
		}
	}
	for name, skipped := range map[string][]EstateSkip{
		"no ID":            {{Kind: "as2_mdn", Reason: "no_storage"}},
		"not an MDN":       {{Kind: "delivery_receipt", ID: one, Reason: "no_storage"}},
		"named twice":      {{Kind: "as2_mdn", ID: one, Reason: "no_storage"}, {Kind: "as2_mdn", ID: one, Reason: "too_large"}},
		"unknown reason":   {{Kind: "as2_mdn", ID: one, Reason: "unsigned"}},
		"partner reason":   {{Kind: "as2_mdn", ID: one, Reason: "no_registration"}},
		"too large, no ID": {{Kind: "as2_mdn", Reason: "too_large"}},
	} {
		if err := write(nil, skipped); !errors.Is(err, ErrEstate) {
			t.Fatalf("a skip with %s was written", name)
		}
	}
}

// A recipient's live view left out of an incoming evidence archive is
// named once by its exchange, as held (its bytes are withheld, so the view
// is opaque) or closed (it closed during the export), and only as exchange
// evidence.
func TestEstateIncomingEvidenceNamesHeldAndClosedViews(t *testing.T) {
	m, bodies := estateFixture(t)
	const one, two = "99999999-9999-4999-8999-999999999999", "99999999-9999-4999-8999-99999999999a"
	write := func(skipped []EstateSkip) error {
		x := m
		x.Skipped = skipped
		_, err := WriteEstate(&bytes.Buffer{}, x, bodies)
		return err
	}
	if err := write([]EstateSkip{{Kind: "exchange_evidence", ID: one, Reason: "held"}, {Kind: "exchange_evidence", ID: two, Reason: "closed"}}); err != nil {
		t.Fatal("held and closed views", err)
	}
	for name, skipped := range map[string][]EstateSkip{
		"no ID":            {{Kind: "exchange_evidence", Reason: "held"}},
		"not evidence":     {{Kind: "delivery_receipt", ID: one, Reason: "held"}},
		"an MDN reason":    {{Kind: "exchange_evidence", ID: one, Reason: "no_storage"}},
		"named twice":      {{Kind: "exchange_evidence", ID: one, Reason: "held"}, {Kind: "exchange_evidence", ID: one, Reason: "closed"}},
		"not a UUID":       {{Kind: "exchange_evidence", ID: "x", Reason: "closed"}},
		"closed as an MDN": {{Kind: "as2_mdn", ID: one, Reason: "closed"}},
	} {
		if err := write(skipped); !errors.Is(err, ErrEstate) {
			t.Fatalf("a skip with %s was written", name)
		}
	}
}

// An exchange endpoint is carried as a member right after the accounts it
// names, with the account groups; a kind the caller may not list is
// skipped as forbidden, and no endpoint is merely named to register again.
func TestEstateExchangeEndpointsComeWithTheAccountGroups(t *testing.T) {
	m, bodies := estateFixture(t)
	const one = "55555555-5555-4555-8555-555555555555"
	body := []byte(`{"profile":"freightctl-portable-exchange-endpoint-v1"}` + "\n")
	endpoint := EstateMember{Name: "exchange-endpoints/" + one + ".json", Kind: "exchange_endpoint", Source: json.RawMessage(`{"id":"` + one + `"}`), Size: len(body), SHA256: secure.Digest(body)}
	write := func(members []EstateMember, extra [][]byte, skipped []EstateSkip) error {
		x := m
		x.Members = members
		x.Skipped = skipped
		_, err := WriteEstate(&bytes.Buffer{}, x, extra)
		return err
	}
	// The fixture's members are an account and a workflow.
	if err := write([]EstateMember{m.Members[0], endpoint, m.Members[1]}, [][]byte{bodies[0], body, bodies[1]}, nil); err != nil {
		t.Fatal("an endpoint after its accounts", err)
	}
	if err := write([]EstateMember{endpoint, m.Members[0]}, [][]byte{body, bodies[0]}, nil); !errors.Is(err, ErrEstate) {
		t.Fatal("an endpoint before the accounts it names was written")
	}
	if err := write(nil, nil, []EstateSkip{{Kind: "exchange_endpoint", Reason: "forbidden"}}); err != nil {
		t.Fatal("endpoints the caller may not list", err)
	}
	if err := write(nil, nil, []EstateSkip{{Kind: "exchange_endpoint", ID: one, Reason: "re_register"}}); !errors.Is(err, ErrEstate) {
		t.Fatal("an endpoint named to register again was written")
	}
	misnamed := endpoint
	misnamed.Name = "exchange-endpoints/" + one + ".mime"
	if err := write([]EstateMember{misnamed}, [][]byte{body}, nil); !errors.Is(err, ErrEstate) {
		t.Fatal("an endpoint with a .mime name was written")
	}
}

// The partner's retention policy is filed with the intake policy, under its
// partner ID and revision, after the accounts and before the workflows.
func TestEstateRetentionPolicySitsWithTheIntakePolicy(t *testing.T) {
	m, bodies := estateFixture(t)
	const partner = "77777777-7777-4777-8777-777777777777"
	body := []byte(`{"profile":"freightctl-portable-retention-policy-v1"}` + "\n")
	policy := EstateMember{Name: "retention-policies/" + partner + "-v3.json", Kind: "retention_policy", Source: json.RawMessage(`{"partner_id":"` + partner + `","revision":3}`),
		Size: len(body), SHA256: secure.Digest(body)}
	write := func(members []EstateMember, extra [][]byte) error {
		x := m
		x.Members = members
		_, err := WriteEstate(&bytes.Buffer{}, x, extra)
		return err
	}
	// The fixture's members are an account and a workflow.
	if err := write([]EstateMember{m.Members[0], policy, m.Members[1]}, [][]byte{bodies[0], body, bodies[1]}); err != nil {
		t.Fatal("a retention policy between the accounts and the workflows", err)
	}
	if err := write([]EstateMember{m.Members[0], m.Members[1], policy}, [][]byte{bodies[0], bodies[1], body}); !errors.Is(err, ErrEstate) {
		t.Fatal("a retention policy after a workflow was written")
	}
	misfiled := policy
	misfiled.Name = "intake-policies/" + partner + "-v3.json"
	if err := write([]EstateMember{misfiled}, [][]byte{body}); !errors.Is(err, ErrEstate) {
		t.Fatal("a retention policy under intake-policies/ was written")
	}
}

// What a partner may store is filed under that partner's ID and the limit's
// revision, after the partners, so that a restore knows the partner already,
// and before anything that follows the accounts.
func TestEstatePartnerStorageLimitFollowsThePartners(t *testing.T) {
	m, bodies := estateFixture(t)
	const partner = "77777777-7777-4777-8777-777777777777"
	member := func(name, kind string) (EstateMember, []byte) {
		body := []byte(`{"kind":"` + kind + `"}` + "\n")
		return EstateMember{Name: name, Kind: kind, Source: json.RawMessage(`{"partner_id":"` + partner + `"}`), Size: len(body), SHA256: secure.Digest(body)}, body
	}
	registered, registeredBody := member("partners/"+partner+".json", "partner")
	limit, limitBody := member("partner-storage-limits/"+partner+"-v2.json", "partner_storage_limit")
	misfiled, _ := member("partners/"+partner+".json", "partner_storage_limit")
	rule, ruleBody := member("partner-storage-rules/"+partner+"-v2.json", "partner_storage_rule")
	write := func(members []EstateMember, extra [][]byte) error {
		x := m
		x.Members = members
		_, err := WriteEstate(&bytes.Buffer{}, x, extra)
		return err
	}
	// The fixture's members are an account and a workflow.
	if err := write([]EstateMember{registered, rule, limit, m.Members[0], m.Members[1]}, [][]byte{registeredBody, ruleBody, limitBody, bodies[0], bodies[1]}); err != nil {
		t.Fatal("a limit between the partners and the accounts", err)
	}
	for name, c := range map[string]struct {
		members []EstateMember
		bodies  [][]byte
	}{
		"before its partner": {[]EstateMember{limit, registered}, [][]byte{limitBody, registeredBody}},
		"after a workflow":   {[]EstateMember{m.Members[1], limit}, [][]byte{bodies[1], limitBody}},
		"among the partners": {[]EstateMember{misfiled}, [][]byte{limitBody}},
		"of a rule":          {[]EstateMember{m.Members[1], rule}, [][]byte{bodies[1], ruleBody}},
	} {
		if err := write(c.members, c.bodies); !errors.Is(err, ErrEstate) {
			t.Errorf("a limit %s was written: %v", name, err)
		}
	}
}
