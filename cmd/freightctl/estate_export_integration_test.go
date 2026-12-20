//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/portability"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
	"github.com/jackc/pgx/v5"
)

// estateSingle names one archive member and the resource's own export
// command (without --output) that must write the same bytes.
type estateSingle struct {
	member string
	args   []string
}

// qualifyEstateExport runs estate-export in the middle of a real journey,
// then checks the archive with estate-verify and with stock tar alone: the
// manifest comes first, every member's SHA-256 matches it, each member
// named in singles is byte for byte what that resource's own export
// writes, and a changed byte is refused. want holds the minimum count per
// kind; connections must match what the account itself can list, and
// workflows what the journey's database (ownerDSN, the owner's reference
// file) holds as approved for this account.
func qualifyEstateExport(t *testing.T, ctx context.Context, service *custody.Service, scope store.Scope, ownerDSN string, command func(string, ...string) ([]byte, error), want map[string]int, singles ...estateSingle) estateExportReceipt {
	t.Helper()
	dir := privateCLIDirectory(t)
	archive := filepath.Join(dir, "estate.tar")
	raw, err := command("estate-export", "--output", archive)
	var receipt estateExportReceipt
	if err != nil || json.Unmarshal(raw, &receipt) != nil || receipt.Profile != portability.EstateProfile {
		t.Fatalf("estate export: %v %s", err, raw)
	}
	for kind, n := range want {
		if receipt.Kinds[kind] < n {
			t.Fatalf("estate holds %d %s members, want at least %d", receipt.Kinds[kind], kind, n)
		}
	}
	// Count independently, as the database owner: every account in the
	// workspace, and each connection with an active revision, workflow with
	// an approved revision and schedule this account owns. The estate holds
	// one member for each, whatever a workflow's source or the authority
	// revision that approved it.
	identity, err := service.DB.Identity(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	// Nothing is skipped but the tenant's partner directory, which only a
	// tenant directory administrator may read, and the exchange endpoints,
	// each named to register again in the destination.
	skipped := []portability.EstateSkip{{Kind: "partner", Reason: "forbidden"}}
	if identity.TenantAdministration {
		skipped = []portability.EstateSkip{}
	}
	for after := ""; ; {
		endpoints, err := service.DB.ExchangeEndpoints(ctx, scope, after, 100)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range endpoints.Endpoints {
			skipped = append(skipped, portability.EstateSkip{Kind: "exchange_endpoint", ID: e.ID, Reason: "re_register"})
		}
		if after = endpoints.Next; after == "" {
			break
		}
	}
	if !slices.Equal(receipt.Skipped, skipped) {
		t.Fatalf("estate export skipped %v, want %v", receipt.Skipped, skipped)
	}
	ref, err := secure.ReadSecret(ownerDSN, 4096)
	if err != nil {
		t.Fatal(err)
	}
	owner, err := pgx.Connect(ctx, string(ref.Bytes))
	ref.Close()
	if err != nil {
		t.Fatal("admin connection failed")
	}
	defer owner.Close(ctx)
	for kind, query := range map[string]string{
		"account":       `SELECT count(*) FROM credentials WHERE tenant_id=$1 AND partner_id=$2 AND $3::uuid IS NOT NULL`,
		"connection":    `SELECT count(DISTINCT connection_id) FROM connection_revisions WHERE tenant_id=$1 AND partner_id=$2 AND actor_id=$3 AND state='active'`,
		"workflow":      `SELECT count(DISTINCT workflow_id) FROM workflow_revisions WHERE tenant_id=$1 AND partner_id=$2 AND actor_id=$3 AND state='approved'`,
		"schedule":      `SELECT count(DISTINCT schedule_id) FROM workflow_schedules WHERE tenant_id=$1 AND partner_id=$2 AND actor_id=$3`,
		"intake_policy": `SELECT count(*) FROM intake_policies WHERE tenant_id=$1 AND partner_id=$2 AND state='active' AND $3::uuid IS NOT NULL`,
		"output_policy": `SELECT count(*) FROM intake_policies WHERE tenant_id=$1 AND partner_id=$2 AND state='output_active' AND $3::uuid IS NOT NULL`,
	} {
		var n int
		if err = owner.QueryRow(ctx, query, scope.Tenant, scope.Partner, identity.Actor).Scan(&n); err != nil || receipt.Kinds[kind] != n {
			t.Fatalf("estate holds %d %s members, the database holds %d (%v)", receipt.Kinds[kind], kind, n, err)
		}
	}
	requireSealedCLIOutput(t, archive)
	data, err := os.ReadFile(archive)
	if err != nil || secure.Digest(data) != receipt.SHA256 {
		t.Fatal("the published archive differs from the receipt", err)
	}
	var verified bytes.Buffer
	if err = runEstateVerify([]string{"-input", archive}, &verified, &bytes.Buffer{}); err != nil || !strings.Contains(verified.String(), `"verified":true`) ||
		!strings.Contains(verified.String(), receipt.SHA256) {
		t.Fatalf("estate-verify: %v %s", err, verified.String())
	}
	// Stock tar lists the manifest first and every member after it.
	listing, err := exec.Command("tar", "-tf", archive).Output()
	if err != nil {
		t.Fatal(err)
	}
	names := strings.Fields(string(listing))
	if len(names) != receipt.Members+1 || names[0] != "manifest.json" {
		t.Fatalf("tar lists %d entries starting %q, want %d after manifest.json", len(names), names[0], receipt.Members)
	}
	manifestRaw, err := exec.Command("tar", "-xOf", archive, "manifest.json").Output()
	if err != nil {
		t.Fatal(err)
	}
	var manifest portability.EstateManifest
	if err = json.Unmarshal(manifestRaw, &manifest); err != nil || secure.Digest(manifestRaw) != receipt.ManifestSHA256 || manifest.SourceTenant != scope.Tenant {
		t.Fatal("the manifest stock tar extracts", err)
	}
	bodies := map[string][]byte{}
	for i, member := range manifest.Members {
		body, err := exec.Command("tar", "-xOf", archive, member.Name).Output()
		if err != nil || names[i+1] != member.Name || len(body) != member.Size || secure.Digest(body) != member.SHA256 {
			t.Fatalf("member %s as stock tar extracts it: %v", member.Name, err)
		}
		bodies[member.Name] = body
	}
	for i, single := range singles {
		alone := filepath.Join(dir, "single-"+strconv.Itoa(i)+".json")
		if _, err = command(single.args[0], append(append([]string{}, single.args[1:]...), "--output", alone)...); err != nil {
			t.Fatal(single.args[0], err)
		}
		got, err := os.ReadFile(alone)
		if err != nil || bodies[single.member] == nil || !bytes.Equal(got, bodies[single.member]) {
			t.Fatalf("the estate's %s differs from %s's artifact: %v", single.member, single.args[0], err)
		}
	}
	// A changed byte inside a member is refused.
	tampered := filepath.Join(dir, "tampered.tar")
	changed := bytes.Clone(data)
	last := bodies[manifest.Members[len(manifest.Members)-1].Name]
	i := bytes.Index(changed, last)
	changed[i+len(last)/2] ^= 1
	if err = os.WriteFile(tampered, changed, 0o600); err != nil {
		t.Fatal(err)
	}
	if err = runEstateVerify([]string{"-input", tampered}, &bytes.Buffer{}, &bytes.Buffer{}); err == nil {
		t.Fatal("a tampered estate archive verified")
	}
	t.Logf("estate export: %d members %v, archive SHA-256 %s", receipt.Members, receipt.Kinds, receipt.SHA256)
	return receipt
}

// qualifyEstateExportBoundary exports as an administrator who can read a
// registered connection, then as an ordinary account: the second export
// still succeeds, names every kind it may not read as skipped, and holds
// none of the administrator's resources.
func qualifyEstateExportBoundary(t *testing.T, ctx context.Context, service *custody.Service, scope store.Scope, ownerDSN, administrator, ordinary string, command func(string, string, ...string) ([]byte, error)) {
	t.Helper()
	flows := workflow.Service{Custody: service}
	connections, err := flows.CollectionConnections(ctx, scope, "", 100)
	if err != nil || len(connections.Connections) == 0 {
		t.Fatal("the journey left no connection to export", err)
	}
	c := connections.Connections[0]
	qualifyEstateExport(t, ctx, service, scope, ownerDSN, func(name string, extra ...string) ([]byte, error) { return command(administrator, name, extra...) },
		map[string]int{"account": 2, "connection": 1, "workflow": 1},
		estateSingle{member: "connections/" + c.ID + "-v" + strconv.Itoa(c.Version) + ".json",
			args: []string{"connection-export", "--connection-id", c.ID, "--version", strconv.Itoa(c.Version), "--definition-hash", c.Hash}})
	archive := filepath.Join(privateCLIDirectory(t), "ordinary-estate.tar")
	raw, err := command(ordinary, "estate-export", "--output", archive)
	var receipt estateExportReceipt
	if err != nil || json.Unmarshal(raw, &receipt) != nil || receipt.Kinds["account"] != 0 || receipt.Kinds["connection"] != 0 || len(receipt.Skipped) == 0 {
		t.Fatalf("ordinary estate export: %v %s", err, raw)
	}
	data, err := os.ReadFile(archive)
	if err != nil || bytes.Contains(data, []byte(c.ID)) || secure.Digest(data) != receipt.SHA256 {
		t.Fatal("an ordinary account's estate holds the administrator's connection", err)
	}
	t.Logf("ordinary estate: %d members %v, skipped %v", receipt.Members, receipt.Kinds, receipt.Skipped)
}
