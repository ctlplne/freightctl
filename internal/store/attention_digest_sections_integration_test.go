//go:build integration

package store

import (
	"errors"
	"slices"
	"strings"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/jackc/pgx/v5/pgconn"
)

// TestAttentionDigestNamesTheSectionsItMails proves migration 165 on real
// PostgreSQL: a digest may name the sections it counts and mails; the
// choice is checked, kept in the Attention list's order, part of the
// creation event and of the fixed definition, and handed to the worker.
func TestAttentionDigestNamesTheSectionsItMails(t *testing.T) {
	f := newBrowserFixture(t)
	ctx := f.ctx
	mail := &NotificationMail{Address: "127.0.0.1:2525", ServerName: "relay.freightctl.test", CAReference: "/etc/freightctl/relay-ca.pem", CASHA256: strings.Repeat("a", 64),
		From: "freightctl@corp.example", To: "ops@partner.example"}
	for name, bad := range map[string][]string{
		"unknown section":  {"no_such_section"},
		"repeated section": {"held_files", "held_files"},
		"too many":         append(slices.Clone(AttentionSectionKinds), "held_files"),
	} {
		if _, err := f.db.CreateAttentionDigest(ctx, f.scope, AttentionDigestInput{ID: secure.NewID(), Mail: mail, HorizonSeconds: 86400, EverySeconds: 3600, Sections: bad}); !errors.Is(err, ErrDigestInput) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	in := AttentionDigestInput{ID: secure.NewID(), Mail: mail, HorizonSeconds: 86400, EverySeconds: 3600, Sections: []string{"partner_certificate_expiry", "held_files"}}
	d, err := f.db.CreateAttentionDigest(ctx, f.scope, in)
	if err != nil || !slices.Equal(d.Sections, []string{"held_files", "partner_certificate_expiry"}) {
		t.Fatalf("digest with sections: %+v %v", d, err)
	}
	reordered := in
	reordered.Sections = []string{"held_files", "partner_certificate_expiry"}
	if again, err := f.db.CreateAttentionDigest(ctx, f.scope, reordered); err != nil || again.ID != in.ID {
		t.Fatal("the same choice in another order did not answer the same digest", err)
	}
	other := in
	other.Sections = []string{"held_files"}
	if _, err = f.db.CreateAttentionDigest(ctx, f.scope, other); !errors.Is(err, ErrConflict) {
		t.Fatal("the same digest ID with another choice was not refused", err)
	}
	// The database knows every section the program does.
	each, err := f.db.CreateAttentionDigest(ctx, f.scope, AttentionDigestInput{ID: secure.NewID(), Mail: mail, HorizonSeconds: 86400, EverySeconds: 3600, Sections: AttentionSectionKinds})
	if err != nil || !slices.Equal(each.Sections, AttentionSectionKinds) {
		t.Fatalf("a digest naming every section: %+v %v", each, err)
	}
	if err = f.db.RevokeAttentionDigest(ctx, f.scope, each.ID); err != nil {
		t.Fatal(err)
	}
	all, err := f.db.CreateAttentionDigest(ctx, f.scope, AttentionDigestInput{ID: secure.NewID(), Mail: mail, HorizonSeconds: 86400, EverySeconds: 3600})
	if err != nil || all.Sections != nil {
		t.Fatalf("a digest naming no sections: %+v %v", all, err)
	}
	listed, err := f.db.AttentionDigests(ctx, f.scope)
	if err != nil || len(listed) != 3 {
		t.Fatal(listed, err)
	}
	for _, l := range listed {
		if l.ID == in.ID && !slices.Equal(l.Sections, d.Sections) || l.ID == all.ID && l.Sections != nil {
			t.Fatalf("listed digest %s sections %v", l.ID, l.Sections)
		}
	}
	if queued, err := f.db.TickAttentionDigests(ctx, f.scope); err != nil || queued != 2 {
		t.Fatal("tick", queued, err)
	}
	seen := map[string][]string{}
	for range 2 {
		j, err := f.db.ClaimAttentionDigest(ctx, f.scope, 30*1e9)
		if err != nil {
			t.Fatal(err)
		}
		seen[j.DigestID] = j.Sections
	}
	if !slices.Equal(seen[in.ID], d.Sections) || seen[all.ID] != nil {
		t.Fatalf("worker jobs carry sections %v", seen)
	}

	// The database refuses what the Go side never sends: another choice
	// after creation, a creation event that leaves the choice out, and a
	// choice of unknown sections.
	tx, err := f.db.Begin(ctx, f.scope)
	if err != nil {
		t.Fatal(err)
	}
	actor := tx.Actor
	tx.Tx.Rollback(ctx)
	admin, err := connect(ctx, f.adminPath)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	refusal := func(sql string, args ...any) string {
		t.Helper()
		tx, err := admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		if _, err = tx.Exec(ctx, `SELECT set_config('freightctl.actor_id',$1,true),set_config('freightctl.tenant_id',$2,true),set_config('freightctl.partner_id',$3,true)`,
			actor, f.scope.Tenant, f.scope.Partner); err != nil {
			t.Fatal(err)
		}
		_, err = tx.Exec(ctx, sql, args...)
		var pg *pgconn.PgError
		if !errors.As(err, &pg) {
			return "accepted"
		}
		return pg.Code
	}
	if got := refusal(`UPDATE attention_digests SET sections=ARRAY['held_files'] WHERE digest_id=$1`, in.ID); got != "23514" {
		t.Fatalf("changing a digest's sections: %s", got)
	}
	event := secure.NewID()
	id := secure.NewID()
	if got := refusal(`WITH e AS (INSERT INTO events(tenant_id,partner_id,event_id,actor_id,kind,resource_id,payload,happened_at)
		VALUES($1::uuid,$2::uuid,$3::uuid,$4::uuid,'AttentionDigestCreated',$5::uuid,jsonb_build_object('digest_id',$5::text,'horizon_seconds',86400,'every_seconds',3600,'mail_sha256',$6::text),clock_timestamp()) RETURNING event_id)
		INSERT INTO attention_digests(tenant_id,partner_id,digest_id,owner_actor_id,mail,mail_sha256,horizon_seconds,every_seconds,next_due_at,state,created_event_id,sections)
		SELECT $1::uuid,$2::uuid,$5::uuid,$4::uuid,$7::jsonb,$6::text,86400,3600,clock_timestamp(),'active',event_id,ARRAY['held_files'] FROM e`,
		f.scope.Tenant, f.scope.Partner, event, actor, id, d.MailSHA256, `{"address":"127.0.0.1:2525","server_name":"relay.freightctl.test","ca_reference":"/etc/freightctl/relay-ca.pem","ca_sha256":"`+strings.Repeat("a", 64)+`","starttls":false,"user":"","password_reference":"","password_sha256":"","from":"freightctl@corp.example","to":"ops@partner.example"}`); got != "23514" {
		t.Fatalf("a creation event without the choice: %s", got)
	}
	if got := refusal(`UPDATE attention_digests SET sections=ARRAY['no_such_section'] WHERE digest_id=$1`, all.ID); got != "23514" {
		t.Fatalf("an unknown section: %s", got)
	}
}
