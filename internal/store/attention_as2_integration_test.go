//go:build integration

package store

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

// TestAttentionWarnsOfAnAS2ReceiverCertificate proves on real PostgreSQL
// that the partner_certificate_expiry section reads synchronous AS2, pushed
// AS4 and JetStream receipts as it reads FTPS and WebDAV ones: the newest
// successful delivery to an endpoint records when the endpoint's
// certificate expires, and a date inside the horizon, or already past, is
// listed under the endpoint's address. The delivery rows stand in for ones
// the workers finished (cmd/freightctl TestNativeAS2HTTPDelivery and the
// stock Holodeck and nats-server tests in internal/api prove the workers
// record it).
func TestAttentionWarnsOfAnAS2ReceiverCertificate(t *testing.T) {
	f := newBrowserFixture(t)
	ctx := f.ctx
	tx, err := f.db.Begin(ctx, f.scope)
	if err != nil {
		t.Fatal(err)
	}
	actor := tx.Actor
	_ = tx.Tx.Rollback(ctx)
	admin, err := connect(ctx, f.adminPath)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	seed := func(protocol, address string, notAfter time.Time) {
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
		if _, err = row.Exec(ctx, `INSERT INTO events(tenant_id,partner_id,event_id,actor_id,kind,resource_id,payload,happened_at) VALUES($1,$2,$3,$4,'DeliveryTransitioned',$5,'{}',clock_timestamp())`,
			f.scope.Tenant, f.scope.Partner, event, actor, delivery); err != nil {
			t.Fatal(err)
		}
		if _, err = row.Exec(ctx, `INSERT INTO delivery_intents(tenant_id,partner_id,delivery_id,actor_id,file_id,definition,definition_hash,state,revision,fence,attempts,next_at,observation,changed_event_id)
			VALUES($1,$2,$3,$4,gen_random_uuid(),CASE $8::text WHEN 'as2' THEN jsonb_build_object('as2',jsonb_build_object('target',jsonb_build_object('address',$5::text)))
			ELSE jsonb_build_object($8::text,jsonb_build_object('destination',jsonb_build_object('address',$5::text))) END,repeat('a',64),'succeeded',2,1,1,clock_timestamp(),
			jsonb_build_object('code',CASE $8::text WHEN 'as2' THEN 'as2_signed_mdn_observed' WHEN 'as4' THEN 'as4_receipt_verified' ELSE 'jetstream_stream_receipt_observed' END,'receiver_certificate_not_after',$6::text),$7)`,
			f.scope.Tenant, f.scope.Partner, delivery, actor, address, notAfter.UTC().Format(time.RFC3339), event, protocol); err != nil {
			t.Fatal(err)
		}
		if err = row.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	seed("as2", "127.0.0.1:4080", time.Now().Add(48*time.Hour))
	seed("as2", "127.0.0.1:4081", time.Now().Add(400*24*time.Hour))
	seed("as4", "127.0.0.1:4082", time.Now().Add(-time.Hour))
	seed("jetstream", "127.0.0.1:4222", time.Now().Add(5*24*time.Hour))
	a, err := f.db.Attention(ctx, f.scope, 7*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	var section AttentionSection
	for _, s := range a.Sections {
		if s.Kind == "partner_certificate_expiry" {
			section = s
		}
	}
	// Soonest first: the AS4 endpoint whose certificate expired an hour
	// ago, the AS2 one expiring in two days, then the NATS server expiring
	// in five.
	if !section.Visible || len(section.Items) != 3 || section.Items[0].Label != "127.0.0.1:4082" || section.Items[0].Detail != "expired" ||
		section.Items[1].Label != "127.0.0.1:4080" || section.Items[1].Detail != "expires_soon" ||
		section.Items[2].Label != "127.0.0.1:4222" || section.Items[2].Detail != "expires_soon" {
		t.Fatalf("AS2, AS4 and JetStream receiver certificate warnings: %+v", section)
	}
}

// TestAS2ReceiptMayRecordTheReceiverCertificateExpiry proves migration
// 159's validator: an otherwise valid positive AS2 receipt may carry
// receiver_certificate_not_after as a UTC time to the second, nothing else
// in that field, and still validates without it.
func TestAS2ReceiptMayRecordTheReceiverCertificateExpiry(t *testing.T) {
	f := newBrowserFixture(t)
	ctx := f.ctx
	admin, err := connect(ctx, f.adminPath)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	hex := func(c string) string { return strings.Repeat(c, 64) }
	definition := map[string]any{"profile": "freightctl-as2-https-sync-mdn-v1", "receipt_signer_certificate_sha256": hex("c"),
		"message": map[string]any{"prepared_id": secure.NewID(), "envelope_sha256": hex("e"), "message_id": "<x@freightctl.test>", "signed_entity_sha256": hex("s")}}
	message := definition["message"].(map[string]any)
	observation := func(extra map[string]any) []byte {
		o := map[string]any{"code": "as2_signed_mdn_observed", "prepared_id": message["prepared_id"], "envelope_sha256": hex("e"),
			"mdn": map[string]any{"profile": "as2-signed-disposition-sha256-v1", "disposition": "processed", "original_message_id_sha256": secure.Digest([]byte("<x@freightctl.test>")),
				"content_mic_sha256": hex("s"), "content_mic_status": "matched", "signer_certificate_sha256": hex("c"), "signed_report_sha256": hex("a"), "signature_sha256": hex("b"),
				"receiver_durability": "unknown", "business_acceptance": "unknown"}}
		for k, v := range extra {
			o[k] = v
		}
		b, _ := json.Marshal(o)
		return b
	}
	a, _ := json.Marshal(definition)
	for name, c := range map[string]struct {
		extra map[string]any
		want  bool
	}{
		"without the expiry":    {nil, true},
		"with the expiry":       {map[string]any{"receiver_certificate_not_after": "2084-01-29T16:00:00Z"}, true},
		"a malformed expiry":    {map[string]any{"receiver_certificate_not_after": "soon"}, false},
		"a fractional expiry":   {map[string]any{"receiver_certificate_not_after": "2084-01-29T16:00:00.5Z"}, false},
		"a numeric expiry":      {map[string]any{"receiver_certificate_not_after": 3600}, false},
		"another unknown field": {map[string]any{"receiver_certificate": "x"}, false},
	} {
		var got bool
		if err = admin.QueryRow(ctx, `SELECT freightctl_as2_mdn_observation($1::jsonb,$2::jsonb,true)`, string(a), string(observation(c.extra))).Scan(&got); err != nil || got != c.want {
			t.Fatalf("%s: got %v want %v (%v)", name, got, c.want, err)
		}
	}
}
