//go:build integration

package checks

import (
	"errors"
	"slices"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/jackc/pgx/v5/pgconn"
)

// TestRefusedFilesExpireSooner: a partner's files that failed their check go
// after a day, although the account that deletes them can see nobody's
// checks. A file that still waits, one that was released and a young or held
// refused one stay, whoever asks and however: the service and PostgreSQL
// itself refuse. The limit for all files goes on beside it.
func TestRefusedFilesExpireSooner(t *testing.T) {
	f := setup(t)
	s, _, waiting := policyAndFile(t, f, goodCSV, true)
	db := f.wf.Custody.DB
	age := func(days int, ids ...string) {
		t.Helper()
		if tag, err := f.admin.Exec(f.ctx, `UPDATE events SET happened_at=happened_at-$3*interval '1 day' WHERE tenant_id=$1 AND event_id IN (SELECT accepted_event_id FROM files WHERE file_id=ANY($2::uuid[]))`, f.scope.Tenant, ids, days); err != nil || tag.RowsAffected() != int64(len(ids)) {
			t.Fatal("turn the clock back", err)
		}
	}
	sender := colleague(t, f, "/", "write", "list")
	refuse := func(path string) string {
		t.Helper()
		id := upload(t, f, sender, path, badCSV).ID
		if _, err := s.Run(f.ctx, f.scope, id, secure.NewID()); err != nil {
			t.Fatal(err)
		}
		if view, err := s.Get(f.ctx, f.scope, id); err != nil || view.Check.State != "rejected" {
			t.Fatal(view, err)
		}
		return id
	}
	old, held, young := refuse("/old.csv"), refuse("/held.csv"), refuse("/young.csv")
	age(2, old, held, waiting.ID)

	day, tenDays := int64(24*3600), int64(10*24*3600)
	cleaner := colleague(t, f, "/", "admin", "manage_paths", "audit_read")
	owner := colleague(t, f, "/", "admin", "accounts_manage")
	if _, err := db.PlaceLegalHold(f.ctx, cleaner, "hold", held, "CASE-9"); err != nil {
		t.Fatal(err)
	}
	worker := &custody.RetentionWorker{Service: f.wf.Custody, Scope: cleaner}
	if _, err := db.SetRetentionPolicy(f.ctx, owner, "all", store.RetentionPolicyCommand{ExpireAfterSeconds: &tenDays}); err != nil {
		t.Fatal(err)
	}
	if r, err := worker.Once(f.ctx); err != nil || len(r.Deleted)+len(r.Skipped) != 0 {
		t.Fatal("without a limit of their own", r, err)
	}
	if v, err := db.FileRetention(f.ctx, cleaner, old); err != nil || !v.Refused || v.State != "deletable" || !v.ExpiresAt.Equal(v.AcceptedAt.Add(240*3600e9)) {
		t.Fatalf("a refused file under the limit for all: %+v %v", v, err)
	}

	// Never later than all files, never before the minimum, never at once.
	short, late, century := int64(3599), tenDays+1, int64(store.MaxRetentionSeconds+1)
	for name, c := range map[string]store.RetentionPolicyCommand{
		"within the hour":       {ExpectedRevision: 1, ExpireRefusedAfterSeconds: &short},
		"later than all":        {ExpectedRevision: 1, ExpireAfterSeconds: &tenDays, ExpireRefusedAfterSeconds: &late},
		"before the minimum":    {ExpectedRevision: 1, MinimumSeconds: 2 * day, ExpireRefusedAfterSeconds: &day},
		"in more than 10 years": {ExpectedRevision: 1, ExpireRefusedAfterSeconds: &century},
	} {
		if _, err := db.SetRetentionPolicy(f.ctx, owner, "wrong", c); !errors.Is(err, store.ErrRetentionInput) {
			t.Error(name, err)
		}
		// The administrator, past the triggers that would refuse it earlier.
		x, err := f.admin.Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = x.Exec(f.ctx, `SET LOCAL session_replication_role=replica`); err != nil {
			t.Fatal(err)
		}
		_, err = x.Exec(f.ctx, `INSERT INTO retention_policies(tenant_id,partner_id,revision,minimum_seconds,expire_after_seconds,expire_refused_after_seconds,actor_id,changed_event_id) VALUES($1,$2,2,$3,$4,$5,$6,$6)`,
			f.scope.Tenant, f.scope.Partner, c.MinimumSeconds, c.ExpireAfterSeconds, c.ExpireRefusedAfterSeconds, secure.NewID())
		var refused *pgconn.PgError
		if !errors.As(err, &refused) || refused.ConstraintName != "retention_policies_refused_check" {
			t.Error("PostgreSQL took a limit", name, err)
		}
		x.Rollback(f.ctx)
	}
	set, err := db.SetRetentionPolicy(f.ctx, owner, "refused", store.RetentionPolicyCommand{ExpectedRevision: 1, ExpireRefusedAfterSeconds: &day})
	if err != nil || set.Policy.ExpireRefusedAfterSeconds == nil || *set.Policy.ExpireRefusedAfterSeconds != day || set.Policy.ExpireAfterSeconds != nil {
		t.Fatal(set, err)
	}
	// The policy and its event say the same, or there is no policy.
	liar, err := db.Begin(f.ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	defer liar.Tx.Rollback(f.ctx)
	event, err := liar.Append(f.ctx, "RetentionPolicyChanged", f.scope.Partner, map[string]any{"revision": 3, "minimum_seconds": 0, "expire_after_seconds": nil, "expire_refused_after_seconds": tenDays})
	if err != nil {
		t.Fatal(err)
	}
	var lie *pgconn.PgError
	if _, err = liar.Tx.Exec(f.ctx, `INSERT INTO retention_policies(tenant_id,partner_id,revision,minimum_seconds,expire_refused_after_seconds,actor_id,changed_event_id) VALUES($1,$2,3,0,$3,$4,$5)`, f.scope.Tenant, f.scope.Partner, day, liar.Actor, event); !errors.As(err, &lie) || lie.Message != "retention policy requires its exact event" {
		t.Fatal("a policy that its event does not tell", err)
	}
	liar.Tx.Rollback(f.ctx)
	if v, err := db.FileRetention(f.ctx, cleaner, old); err != nil || v.State != "expired" || !v.ExpiresAt.Equal(v.AcceptedAt.Add(24*3600e9)) {
		t.Fatalf("a refused file past its limit: %+v %v", v, err)
	}
	if v, err := db.FileRetention(f.ctx, cleaner, waiting.ID); err != nil || v.State != "deletable" || v.Refused || v.ExpiresAt != nil {
		t.Fatalf("a file that waits: %+v %v", v, err)
	}

	// Past the service, PostgreSQL refuses the others for the same reasons.
	for id, want := range map[string]string{waiting.ID: "retention period not expired", young: "retention period not expired", held: "legal hold active"} {
		if _, err = f.wf.Custody.DeleteFile(f.ctx, cleaner, "early-"+id, id, "retention_expired"); !errors.Is(err, store.ErrRetentionPeriod) && !errors.Is(err, store.ErrLegalHold) {
			t.Error("the service", want, err)
		}
		x, err := db.Begin(f.ctx, cleaner)
		if err != nil {
			t.Fatal(err)
		}
		_, err = x.Tx.Exec(f.ctx, `INSERT INTO file_deletions(tenant_id,partner_id,file_id,reason,policy_revision,objects,state,actor_id,requested_event_id) VALUES($1,$2,$3,'retention_expired',2,'[{}]','removing',$4,(SELECT accepted_event_id FROM files WHERE file_id=$3))`, f.scope.Tenant, f.scope.Partner, id, x.Actor)
		var refused *pgconn.PgError
		if !errors.As(err, &refused) || refused.Message != want {
			t.Error("PostgreSQL:", err, "want", want)
		}
		x.Tx.Rollback(f.ctx)
	}
	r, err := worker.Once(f.ctx)
	if err != nil || !slices.Equal(r.Deleted, []string{old}) || len(r.Skipped) != 0 {
		t.Fatal("the worker", r, err)
	}
	if view, err := s.Get(f.ctx, f.scope, old); err != nil || view.Check.State != "rejected" {
		t.Fatal("the report on a deleted file is evidence and stays", view, err)
	}

	// Both limits together: the good one now goes after ten days.
	if _, err = db.SetRetentionPolicy(f.ctx, owner, "both", store.RetentionPolicyCommand{ExpectedRevision: 2, ExpireAfterSeconds: &tenDays, ExpireRefusedAfterSeconds: &day}); err != nil {
		t.Fatal(err)
	}
	age(9, waiting.ID)
	age(1, young)
	r, err = worker.Once(f.ctx)
	want := []string{waiting.ID, young}
	if err != nil || !slices.Equal(r.Deleted, want) {
		t.Fatal("both limits, the oldest first", r, want, err)
	}

	// The question whether a file was refused is answered inside one's own
	// workspace only.
	x, err := db.Begin(f.ctx, cleaner)
	if err != nil {
		t.Fatal(err)
	}
	defer x.Tx.Rollback(f.ctx)
	var rows int
	if err = x.Tx.QueryRow(f.ctx, `SELECT count(*) FROM file_checks`).Scan(&rows); err != nil || rows != 0 {
		t.Fatal("the cleaner sees checks", rows, err)
	}
	var safe, yes bool
	if err = x.Tx.QueryRow(f.ctx, `SELECT freightctl_retention_reader_safe(),freightctl_file_refused($1,$2,$3)`, f.scope.Tenant, f.scope.Partner, held).Scan(&safe, &yes); err != nil || !safe || !yes {
		t.Fatal(safe, yes, err)
	}
	var refusal *pgconn.PgError
	if err = x.Tx.QueryRow(f.ctx, `SELECT freightctl_file_refused($1,$2,$3)`, secure.NewID(), f.scope.Partner, held).Scan(&yes); !errors.As(err, &refusal) || refusal.Code != "42501" {
		t.Fatal("asked about another tenant", err)
	}
}
