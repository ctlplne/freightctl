//go:build integration

package store

import (
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

// TestATenantAdministratorLimitsAPartner: whoever administers the tenant
// decides how much one of its partners may store, and nobody else does: not
// the partner, not an ordinary administrator, not the administrator of
// another tenant, and not a server that writes the row by itself. Each
// decision stands in the journal, follows the one that was seen, and is made
// once per key.
func TestATenantAdministratorLimitsAPartner(t *testing.T) {
	ctx, adminPath, runtimePath, password := migrationDatabase(t)
	if err := Migrate(ctx, adminPath, password); err != nil {
		t.Fatal(err)
	}
	db, err := Open(ctx, runtimePath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Pool.Close()
	administrator := func(grant bool) (Scope, *Identity) {
		t.Helper()
		file := filepath.Join(t.TempDir(), "manager.token")
		if err := secure.WriteToken(file); err != nil {
			t.Fatal(err)
		}
		scope := Scope{Tenant: secure.NewID(), Partner: secure.NewID()}
		if err := Provision(ctx, adminPath, scope.Tenant, scope.Partner, file); err != nil {
			t.Fatal(err)
		}
		token, err := secure.ReadSecret(file, 64)
		if err != nil {
			t.Fatal(err)
		}
		scope.TokenHash = secure.Digest(token.Bytes)
		token.Close()
		identity, err := db.Identity(ctx, scope)
		if err != nil {
			t.Fatal(err)
		}
		if grant {
			if _, err = AdministerTenant(ctx, adminPath, scope.Tenant, scope.Partner, "grant", TenantAdminCommand{Operation: "grant", Actor: identity.Actor, ExpectedAuthority: identity.AuthorityRevision}); err != nil {
				t.Fatal(err)
			}
		}
		return scope, identity
	}
	scope, manager := administrator(true)
	foreign, _ := administrator(true)
	ordinary, _ := administrator(false)
	c := PartnerCommand{ExpectedAuthority: 1, ExpectedTenant: 1, Partner: secure.NewID(), Admin: secure.NewID(), Label: "Payroll", AdminLabel: "Its administrator",
		Credential: secure.Digest([]byte("synthetic partner token")), Permissions: slices.Clone(DefaultPermissions)}
	if _, err = db.RegisterPartner(ctx, scope, "enroll", c); err != nil {
		t.Fatal(err)
	}
	partner := Scope{Tenant: scope.Tenant, Partner: c.Partner, TokenHash: c.Credential}
	number := func(n int64) *int64 { return &n }

	for who, s := range map[string]Scope{"the partner": partner, "an ordinary administrator": ordinary} {
		if _, err = db.SetPartnerStorageLimit(ctx, s, "limit", c.Partner, PartnerStorageCommand{MaxBytes: number(5)}); !errors.Is(err, ErrForbidden) {
			t.Fatal(who, "set a limit", err)
		}
		if _, _, err = db.PartnerStorageLimits(ctx, s, "", 50); !errors.Is(err, ErrForbidden) {
			t.Fatal(who, "read the limits", err)
		}
	}
	if _, err = db.SetPartnerStorageLimit(ctx, foreign, "limit", c.Partner, PartnerStorageCommand{MaxBytes: number(5)}); !errors.Is(err, ErrNotFound) {
		t.Fatal("another tenant's administrator", err)
	}
	for _, wrong := range []struct {
		key, target string
		c           PartnerStorageCommand
	}{
		{"k", "somebody", PartnerStorageCommand{MaxBytes: number(5)}}, {"", c.Partner, PartnerStorageCommand{MaxBytes: number(5)}},
		{"k", c.Partner, PartnerStorageCommand{MaxBytes: number(0)}}, {"k", c.Partner, PartnerStorageCommand{MaxObjects: number(-1)}},
		{"k", c.Partner, PartnerStorageCommand{MaxBytes: number(1 << 53)}}, {"k", c.Partner, PartnerStorageCommand{ExpectedRevision: -1, MaxBytes: number(5)}},
	} {
		if _, err = db.SetPartnerStorageLimit(ctx, scope, wrong.key, wrong.target, wrong.c); !errors.Is(err, ErrPartnerStorageInput) {
			t.Fatal("accepted", wrong, err)
		}
	}

	first, err := db.SetPartnerStorageLimit(ctx, scope, "first", c.Partner, PartnerStorageCommand{MaxBytes: number(5000), MaxObjects: number(7)})
	if err != nil || first.Revision != 1 || *first.MaxBytes != 5000 || *first.MaxObjects != 7 || first.SetBy != manager.Actor || first.Replayed {
		t.Fatalf("%+v %v", first, err)
	}
	again, err := db.SetPartnerStorageLimit(ctx, scope, "first", c.Partner, PartnerStorageCommand{MaxBytes: number(5000), MaxObjects: number(7)})
	if err != nil || !again.Replayed || again.Revision != 1 || !again.SetAt.Equal(first.SetAt) {
		t.Fatalf("the same key: %+v %v", again, err)
	}
	if _, err = db.SetPartnerStorageLimit(ctx, scope, "first", c.Partner, PartnerStorageCommand{MaxBytes: number(5001), MaxObjects: number(7)}); !errors.Is(err, ErrConflict) {
		t.Fatal("the same key for another decision", err)
	}
	if _, err = db.SetPartnerStorageLimit(ctx, scope, "late", c.Partner, PartnerStorageCommand{MaxBytes: number(9)}); !errors.Is(err, ErrRevision) {
		t.Fatal("a decision that does not know the limit it replaces", err)
	}
	// Of two administrators who saw the same limit only one replaces it.
	var group sync.WaitGroup
	outcomes := make([]error, 4)
	for i := range outcomes {
		group.Add(1)
		go func() {
			defer group.Done()
			_, outcomes[i] = db.SetPartnerStorageLimit(ctx, scope, "race-"+string(rune('a'+i)), c.Partner, PartnerStorageCommand{ExpectedRevision: 1, MaxObjects: number(int64(i + 1))})
		}()
	}
	group.Wait()
	won := 0
	for _, err := range outcomes {
		if err == nil {
			won++
		} else if !errors.Is(err, ErrRevision) {
			t.Fatal(err)
		}
	}
	if won != 1 {
		t.Fatal("decisions that won", won)
	}

	entries, next, err := db.PartnerStorageLimits(ctx, scope, "", 1)
	if err != nil || len(entries) != 1 || next != entries[0].ID {
		t.Fatal(entries, next, err)
	}
	rest, next, err := db.PartnerStorageLimits(ctx, scope, next, 100)
	if err != nil || len(rest) != 1 || next != "" {
		t.Fatal(rest, next, err)
	}
	for _, e := range append(entries, rest...) {
		limited := e.ID == c.Partner
		if limited != (e.Limit != nil) || limited && (e.Label != "Payroll" || e.Limit.Revision != 2 || e.Limit.MaxBytes != nil || e.Limit.MaxObjects == nil || e.Limit.SetBy != manager.Actor) {
			t.Fatalf("%+v %+v", e, e.Limit)
		}
	}
	known := func() (found *StorageLimit) {
		t.Helper()
		limits, err := db.StorageLimits(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range limits {
			if l.Partner == c.Partner {
				if l.Tenant != scope.Tenant || found != nil {
					t.Fatal(limits)
				}
				found = &l
			}
		}
		return found
	}
	if l := known(); l == nil || l.MaxBytes != nil || l.MaxObjects == nil {
		t.Fatalf("what a server hears: %+v", l)
	}
	if none, err := db.SetPartnerStorageLimit(ctx, scope, "none", c.Partner, PartnerStorageCommand{ExpectedRevision: 2}); err != nil || none.Revision != 3 || none.MaxBytes != nil || none.MaxObjects != nil {
		t.Fatalf("%+v %v", none, err)
	}
	if l := known(); l != nil {
		t.Fatalf("a limit that was taken back: %+v", l)
	}

	// Three decisions, three events, each where the administrator works.
	inside := func(s Scope, do func(*Transaction) error) error {
		t.Helper()
		x, err := db.Begin(ctx, s)
		if err != nil {
			t.Fatal(err)
		}
		defer x.Tx.Rollback(ctx)
		if err = do(x); err != nil {
			return err
		}
		return x.Tx.Commit(ctx)
	}
	if err = inside(scope, func(x *Transaction) error {
		var events int
		if err := x.Tx.QueryRow(ctx, `SELECT count(*) FROM events e JOIN partner_storage_limits l USING(tenant_id,partner_id,event_id,actor_id)
			WHERE e.kind='PartnerStorageLimitSet' AND e.resource_id=l.target_partner_id AND e.payload->'max_objects'=coalesce(to_jsonb(l.max_objects),'null')`).Scan(&events); err != nil || events != 3 {
			t.Fatal("events", events, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for who, s := range map[string]Scope{"the partner": partner, "another tenant": foreign} {
		if err = inside(s, func(x *Transaction) error {
			var rows int
			if err := x.Tx.QueryRow(ctx, `SELECT count(*) FROM partner_storage_limits`).Scan(&rows); err != nil || rows != 0 {
				t.Fatal(who, "sees", rows, err)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}

	// What the program would not do, PostgreSQL refuses as well.
	row := func(x *Transaction, target string, revision int64, event string, bytes any) error {
		_, err := x.Tx.Exec(ctx, `INSERT INTO partner_storage_limits(tenant_id,target_partner_id,revision,max_bytes,partner_id,actor_id,event_id,request_key,request_hash,set_at)
			VALUES($1,$2,$3,$4,$5,$6,$7,'forged',$8,now())`, x.Scope.Tenant, target, revision, bytes, x.Scope.Partner, x.Actor, event, secure.Digest(nil))
		return err
	}
	said := func(x *Transaction, target string, revision, bytes int64) string {
		t.Helper()
		event, err := x.Append(ctx, "PartnerStorageLimitSet", target, map[string]any{"partner_id": target, "revision": revision, "max_bytes": bytes, "max_objects": nil, "request_key": "forged", "request_hash": secure.Digest(nil)})
		if err != nil {
			t.Fatal(err)
		}
		return event
	}
	for what, forge := range map[string]struct {
		as  Scope
		do  func(*Transaction) error
		say string
	}{
		"a limit its partner lifts itself": {partner, func(x *Transaction) error { return row(x, c.Partner, 4, said(x, c.Partner, 4, 9), 9) }, "tenant administrator"},
		"a limit without its event":        {scope, func(x *Transaction) error { return row(x, c.Partner, 4, secure.NewID(), 9) }, "exact event"},
		"another number than its event":    {scope, func(x *Transaction) error { return row(x, c.Partner, 4, said(x, c.Partner, 4, 8), 9) }, "exact event"},
		"a limit out of turn":              {scope, func(x *Transaction) error { return row(x, c.Partner, 5, said(x, c.Partner, 5, 9), 9) }, "follows"},
		"an event without its limit":       {scope, func(x *Transaction) error { said(x, c.Partner, 4, 9); return nil }, "requires its limit"},
		"a changed limit": {scope, func(x *Transaction) error {
			_, err := x.Tx.Exec(ctx, `UPDATE partner_storage_limits SET max_bytes=1`)
			return err
		}, "permission denied"},
	} {
		if err := inside(forge.as, forge.do); err == nil || !strings.Contains(err.Error(), forge.say) {
			t.Fatal(what, err)
		}
	}
	admin, err := connect(ctx, adminPath)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	for _, forbidden := range []string{`UPDATE partner_storage_limits SET max_bytes=1`, `DELETE FROM partner_storage_limits`, `TRUNCATE partner_storage_limits`} {
		if _, err = admin.Exec(ctx, forbidden); err == nil || !strings.Contains(err.Error(), "only ever added") {
			t.Fatal(forbidden, err)
		}
	}
	// A right row with its event is accepted, so the refusals above are not
	// for some other reason.
	if err = inside(scope, func(x *Transaction) error { return row(x, c.Partner, 4, said(x, c.Partner, 4, 9), 9) }); err != nil {
		t.Fatal(err)
	}
	// An administrator whose authority over the tenant ended decides nothing.
	if _, err = AdministerTenant(ctx, adminPath, scope.Tenant, scope.Partner, "revoke", TenantAdminCommand{Operation: "revoke", Actor: manager.Actor, ExpectedRevision: 1, ExpectedAuthority: manager.AuthorityRevision}); err != nil {
		t.Fatal(err)
	}
	if _, err = db.SetPartnerStorageLimit(ctx, scope, "first", c.Partner, PartnerStorageCommand{MaxBytes: number(5000), MaxObjects: number(7)}); !errors.Is(err, ErrForbidden) {
		t.Fatal("after the authority ended", err)
	}
}
