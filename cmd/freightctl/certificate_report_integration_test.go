//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/jackc/pgx/v5"
)

// TestCertificateReportReadsEveryCertificateRecentDeliveriesPin seeds, on
// real PostgreSQL, deliveries whose definitions pin certificates by
// reference and SHA-256, and runs certificate-report as their owner: it
// reports each certificate once with how many recent deliveries use it,
// soonest expiry first, says which expire soon, have expired or no longer
// match their pin, leaves out older deliveries and other accounts' ones,
// and writes the textfile the shipped alerts read.
func TestCertificateReportReadsEveryCertificateRecentDeliveriesPin(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("real PostgreSQL references required")
	}
	dir := t.TempDir()
	scope := store.Scope{Tenant: secure.NewID(), Partner: secure.NewID()}
	owner, reader := filepath.Join(dir, "owner"), filepath.Join(dir, "reader")
	for _, p := range []string{owner, reader} {
		if err := secure.WriteToken(p); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Provision(ctx, adminRef, scope.Tenant, scope.Partner, owner); err != nil {
		t.Fatal(err)
	}
	digest := func(p string) string {
		s, err := secure.ReadSecret(p, 64)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		return secure.Digest(s.Bytes)
	}
	scope.TokenHash = digest(owner)
	db, err := store.Open(ctx, runtimeRef)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Pool.Close()
	if _, err = db.ChangeAccount(ctx, scope, "report-reader", store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: digest(reader),
		Policy: &store.AccountPolicy{Label: "reader", Root: "/", Permissions: []string{"read", "list"}}}); err != nil {
		t.Fatal(err)
	}
	tx, err := db.Begin(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	actor := tx.Actor
	tx.Tx.Rollback(ctx)

	// Four certificates by protected reference: expiring in three days,
	// expired an hour ago, a year away, and one whose file changed after it
	// was pinned.
	cert := func(name string, notAfter time.Time) (string, string) {
		t.Helper()
		path := filepath.Join(dir, name+".crt")
		if err := secure.DevCertificateValid(path, filepath.Join(dir, name+".key"), notAfter.Add(-48*time.Hour), notAfter); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return path, secure.Digest(raw)
	}
	now := time.Now()
	soonRef, soonPin := cert("receiver", now.Add(72*time.Hour))
	expiredRef, expiredPin := cert("eerp", now.Add(-time.Hour))
	fineRef, finePin := cert("receipt", now.Add(365*24*time.Hour))
	changedRef, changedPin := cert("changed", now.Add(30*24*time.Hour))
	// The file is replaced after it was pinned: a renewed certificate put in
	// place without re-pinning the definitions that name it.
	if err = os.Remove(changedRef); err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(filepath.Join(dir, "changed.key")); err != nil {
		t.Fatal(err)
	}
	cert("changed", now.Add(60*24*time.Hour))
	oldRef, oldPin := cert("old", now.Add(24*time.Hour))
	// AS2 keeps its own signing and the partner's encryption certificate
	// files out of the definition: only their pins are recorded.
	signerRef, signerPin := cert("as2-signer", now.Add(10*24*time.Hour))
	recipientRef, recipientPin := cert("as2-recipient", now.Add(200*24*time.Hour))

	ref, err := secure.ReadSecret(adminRef, 4096)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := pgx.Connect(ctx, string(ref.Bytes))
	ref.Close()
	if err != nil {
		t.Fatal("admin connection failed")
	}
	defer admin.Close(ctx)
	seed := func(by string, changedAt time.Time, definition string) {
		t.Helper()
		row, err := admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer row.Rollback(ctx)
		if _, err = row.Exec(ctx, `SET LOCAL session_replication_role=replica`); err != nil {
			t.Fatal(err)
		}
		delivery, event := secure.NewID(), secure.NewID()
		if _, err = row.Exec(ctx, `INSERT INTO events(tenant_id,partner_id,event_id,actor_id,kind,resource_id,payload,happened_at) VALUES($1,$2,$3,$4,'DeliveryTransitioned',$5,'{}',$6)`,
			scope.Tenant, scope.Partner, event, by, delivery, changedAt); err != nil {
			t.Fatal(err)
		}
		if _, err = row.Exec(ctx, `INSERT INTO delivery_intents(tenant_id,partner_id,delivery_id,actor_id,file_id,definition,definition_hash,state,revision,fence,attempts,next_at,observation,changed_event_id)
			VALUES($1,$2,$3,$4,gen_random_uuid(),$5::jsonb,repeat('a',64),'succeeded',2,1,1,clock_timestamp(),'{"code":"seeded"}',$6)`,
			scope.Tenant, scope.Partner, delivery, by, definition, event); err != nil {
			t.Fatal(err)
		}
		if err = row.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	as4 := `{"as4":{"keys":{"receiver_certificate_reference":"` + soonRef + `","receiver_certificate_sha256":"` + soonPin + `"}}}`
	seed(actor, now.Add(-2*time.Hour), as4)
	seed(actor, now.Add(-time.Hour), as4)
	seed(actor, now.Add(-time.Hour), `{"oftp2":{"eerp_certificate_reference":"`+expiredRef+`","eerp_certificate_sha256":"`+expiredPin+`"}}`)
	seed(actor, now.Add(-time.Hour), `{"as2":{"receipt_signer_certificate_reference":"`+fineRef+`","receipt_signer_certificate_sha256":"`+finePin+`"}}`)
	seed(actor, now.Add(-time.Hour), `{"as3":{"recipient_certificate_reference":"`+changedRef+`","recipient_certificate_sha256":"`+changedPin+`"}}`)
	seed(actor, now.Add(-40*24*time.Hour), `{"as1":{"receipt_signer_certificate_reference":"`+oldRef+`","receipt_signer_certificate_sha256":"`+oldPin+`"}}`)
	seed(actor, now.Add(-time.Hour), `{"as2":{"signer_certificate_sha256":"`+signerPin+`","recipient_certificate_sha256":"`+recipientPin+`"}}`)
	// AS2 messages prepared but not yet sent pin certificates too: one
	// pins the same two, one a partner certificate no delivery pins yet,
	// and one was prepared before the window.
	prepare := func(by string, preparedAt time.Time, definition string) {
		t.Helper()
		row, err := admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer row.Rollback(ctx)
		if _, err = row.Exec(ctx, `SET LOCAL session_replication_role=replica`); err != nil {
			t.Fatal(err)
		}
		prepared, event := secure.NewID(), secure.NewID()
		if _, err = row.Exec(ctx, `INSERT INTO events(tenant_id,partner_id,event_id,actor_id,kind,resource_id,payload,happened_at) VALUES($1,$2,$3,$4,'AS2MessagePrepared',$5,'{}',$6)`,
			scope.Tenant, scope.Partner, event, by, prepared, preparedAt); err != nil {
			t.Fatal(err)
		}
		if _, err = row.Exec(ctx, `INSERT INTO as2_prepared_messages(tenant_id,partner_id,actor_id,prepared_id,request_key,definition_wire,definition_hash,file_id,storage_id,size_bytes,sha256,evidence,event_id)
			VALUES($1,$2,$3,$4,$5,$6,encode(sha256(convert_to($6,'UTF8')),'hex'),gen_random_uuid(),gen_random_uuid(),100,repeat('b',64),'{}',$7)`,
			scope.Tenant, scope.Partner, by, prepared, "prepare-"+prepared[:8], definition, event); err != nil {
			t.Fatal(err)
		}
		if err = row.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	preparedRef, preparedPin := cert("as2-prepared-recipient", now.Add(4*24*time.Hour))
	prepare(actor, now.Add(-30*time.Minute), `{"schema_version":1,"signer_certificate_sha256":"`+signerPin+`","recipient_certificate_sha256":"`+recipientPin+`"}`)
	prepare(actor, now.Add(-20*time.Minute), `{"schema_version":1,"signer_certificate_sha256":"`+signerPin+`","recipient_certificate_sha256":"`+preparedPin+`"}`)
	prepare(actor, now.Add(-40*24*time.Hour), `{"schema_version":1,"recipient_certificate_sha256":"`+oldPin+`"}`)

	metrics := filepath.Join(dir, "pinned.prom")
	var stdout, stderr bytes.Buffer
	args := []string{"-dsn-file", runtimeRef, "-token-file", owner, "-tenant", scope.Tenant, "-partner", scope.Partner, "-since", "720h", "-metrics-file", metrics}
	if err = runCertificateReport(args, &stdout, &stderr); err != nil {
		t.Fatal(err, stderr.String())
	}
	var report struct {
		Deliveries   int                 `json:"deliveries"`
		Preparations int                 `json:"as2_preparations"`
		Certificates []pinnedCertificate `json:"certificates"`
	}
	if err = json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	// The certificate only a preparation pins is listed for the operator
	// to supply; the rest are as before, counting their preparations.
	var onlyPrepared []pinnedCertificate
	for i := 0; i < len(report.Certificates); i++ {
		if c := report.Certificates[i]; c.SHA256 == preparedPin {
			onlyPrepared = append(onlyPrepared, c)
			report.Certificates = append(report.Certificates[:i], report.Certificates[i+1:]...)
			i--
		}
	}
	if report.Preparations != 2 || len(onlyPrepared) != 1 || onlyPrepared[0].Role != "as2/recipient" || onlyPrepared[0].Deliveries != 0 ||
		onlyPrepared[0].Preparations != 1 || onlyPrepared[0].State != "reference_not_recorded" {
		t.Fatalf("AS2 preparations: %d %+v", report.Preparations, onlyPrepared)
	}
	want := []struct{ role, state string }{{"oftp2/eerp", "expired"}, {"as4/receiver", "expires_soon"}, {"as2/receipt_signer", "ok"},
		{"as2/recipient", "reference_not_recorded"}, {"as2/signer", "reference_not_recorded"}, {"as3/recipient", "reference_changed"}}
	if report.Deliveries != 6 || len(report.Certificates) != len(want) {
		t.Fatalf("report: %s", stdout.String())
	}
	for i, w := range want {
		c := report.Certificates[i]
		if c.Role != w.role || c.State != w.state {
			t.Fatalf("certificate %d: %+v, want %s %s", i, c, w.role, w.state)
		}
	}
	if receiver := report.Certificates[1]; receiver.Deliveries != 2 || receiver.Subject == "" || receiver.NotAfter.IsZero() {
		t.Fatalf("the receiver certificate two deliveries pin: %+v", receiver)
	}
	if signer := report.Certificates[4]; signer.SHA256 != signerPin || signer.Deliveries != 1 || signer.Preparations != 2 {
		t.Fatalf("the AS2 signing certificate a delivery and two preparations pin: %+v", signer)
	}
	text, err := os.ReadFile(metrics)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{
		`freightctl_pinned_certificate_expiry_timestamp_seconds{role="as4/receiver",certificate_sha256="` + soonPin[:16] + `"} `,
		`freightctl_pinned_certificate_expiry_timestamp_seconds{role="oftp2/eerp",certificate_sha256="` + expiredPin[:16] + `"} `,
		`freightctl_pinned_certificate_expiry_timestamp_seconds{role="as2/receipt_signer",certificate_sha256="` + finePin[:16] + `"} `,
		"freightctl_pinned_certificates_readable 0\n",
		"freightctl_pinned_certificates_without_reference 3\n",
	} {
		if !strings.Contains(string(text), line) {
			t.Fatalf("textfile lacks %q:\n%s", line, text)
		}
	}
	if strings.Contains(string(text), changedPin[:16]) || strings.Contains(string(text), oldPin[:16]) {
		t.Fatalf("textfile names a changed or old certificate:\n%s", text)
	}
	// Given the AS2 certificate files, the report matches them to the
	// recorded pins by SHA-256 and reads them like any other; a file no
	// delivery pins changes nothing.
	stdout.Reset()
	if err = runCertificateReport(append(args, "-certificate-file", signerRef, "-certificate-file", recipientRef, "-certificate-file", oldRef, "-certificate-file", preparedRef), &stdout, &stderr); err != nil {
		t.Fatal(err, stderr.String())
	}
	report.Certificates = nil
	if err = json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	states := map[string]pinnedCertificate{}
	var prepared []pinnedCertificate
	for _, c := range report.Certificates {
		if c.SHA256 == preparedPin {
			prepared = append(prepared, c)
			continue
		}
		states[c.Role] = c
	}
	if len(prepared) != 1 || prepared[0].State != "expires_soon" || prepared[0].Reference != preparedRef || prepared[0].Subject == "" {
		t.Fatalf("the supplied certificate only a preparation pins: %+v", prepared)
	}
	if s := states["as2/signer"]; s.State != "expires_soon" || s.Reference != signerRef || s.Subject == "" {
		t.Fatalf("the supplied AS2 signing certificate: %+v", s)
	}
	if r := states["as2/recipient"]; r.State != "ok" || r.Reference != recipientRef {
		t.Fatalf("the supplied AS2 encryption certificate: %+v", r)
	}
	if len(report.Certificates)-len(prepared) != len(want) || states["as1/receipt_signer"].Role != "" {
		t.Fatalf("a supplied file no recent delivery pins was reported: %s", stdout.String())
	}
	// An account that may not deliver may not read what deliveries pin.
	stdout.Reset()
	if err = runCertificateReport([]string{"-dsn-file", runtimeRef, "-token-file", reader, "-tenant", scope.Tenant, "-partner", scope.Partner}, &stdout, &stderr); err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("a reader's report: %v %s", err, stdout.String())
	}
}
