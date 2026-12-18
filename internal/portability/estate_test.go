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
