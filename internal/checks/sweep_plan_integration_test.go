//go:build integration

package checks

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/store"
)

// TestTheSweepDoesNotDependOnOneIndex: PostgreSQL chooses an index by what it
// believes about the number of rows, and right after many files arrived it
// believes wrong; then the index that knows the file looks no better to it
// than one that does not. On GitHub's hosts it chose the other, read all
// paths of the partner for each old file, and nothing expired. Here only
// the other index is left, so that choice is certain: the search must still
// find what is due, in a second part too, and say no to all the rest.
func TestTheSweepDoesNotDependOnOneIndex(t *testing.T) {
	f := setup(t)
	db := f.wf.Custody.DB
	day := int64(24 * 3600)
	if _, err := db.SetRetentionPolicy(f.ctx, f.scope, "all", store.RetentionPolicyCommand{ExpireAfterSeconds: &day}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.admin.Exec(f.ctx, `DROP INDEX namespace_live_file`); err != nil {
		t.Fatal(err)
	}
	tx, err := f.admin.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(f.ctx)
	for _, q := range []string{
		// Only the administrator can skip the rules that make such rows one by one.
		`SET LOCAL session_replication_role=replica`,
		`CREATE TABLE made AS SELECT i,gen_random_uuid() AS file,gen_random_uuid() AS event,c.* FROM generate_series(1,15000) i,(SELECT tenant_id AS t,partner_id AS p,actor_id AS a FROM credentials WHERE tenant_id=$1 AND partner_id=$2 LIMIT 1) c`,
		`INSERT INTO events(tenant_id,partner_id,event_id,actor_id,kind,resource_id,payload,happened_at) SELECT t,p,event,a,'FileAccepted',file,'{}',clock_timestamp()-interval '30 days'+i*interval '1 second' FROM made`,
		`INSERT INTO files(tenant_id,partner_id,file_id,size_bytes,sha256,policy,accepted_event_id) SELECT t,p,file,1,repeat('a',64),'integrity-only-v1',event FROM made`,
		// Due are the first, the last and the first of the second part. A file
		// under a legal hold, one that is being deleted and one whose check runs
		// are not.
		`INSERT INTO namespace_entries(tenant_id,partner_id,entry_id,path,parent_path,owner_actor_id,kind,mode,revision,changed_event_id,deleted,modified_at,file_id) SELECT t,p,gen_random_uuid(),'/'||i,'/',a,'file',416,1,event,false,now(),file FROM made WHERE i NOT IN (1,2,3,4,10001,15000)`,
		`INSERT INTO file_deletions(tenant_id,partner_id,file_id,reason,objects,state,actor_id,requested_event_id) SELECT t,p,file,'operator','[{}]','removing',a,event FROM made WHERE i=2`,
		`INSERT INTO legal_holds(tenant_id,partner_id,hold_id,file_id,case_reference,placed_by,placed_event_id) SELECT t,p,gen_random_uuid(),file,'CASE-1',a,event FROM made WHERE i=3`,
		`INSERT INTO file_checks(tenant_id,partner_id,actor_id,file_id,policy_id,policy_version,policy_hash,binding,state,revision,attempts,report,report_hash,code,changed_event_id,worker_id,lease_until) SELECT t,p,a,file,gen_random_uuid(),1,repeat('a',64),'{}','running',1,1,'{}','','running',event,gen_random_uuid(),now() FROM made WHERE i=4`,
	} {
		var args []any
		if strings.Contains(q, "$1") {
			args = []any{f.scope.Tenant, f.scope.Partner}
		}
		if _, err = tx.Exec(f.ctx, q, args...); err != nil {
			t.Fatal(q[:40], err)
		}
	}
	if err = tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	ids, err := db.ExpiredFiles(f.ctx, f.scope, 100)
	if err != nil {
		t.Fatal("after", time.Since(began), err)
	}
	t.Log("searched 15,000 files in", time.Since(began).Round(time.Millisecond))
	var order []int
	if err = f.admin.QueryRow(f.ctx, `SELECT array_agg(m.i ORDER BY u.o) FROM unnest($1::uuid[]) WITH ORDINALITY u(id,o) LEFT JOIN made m ON m.file=u.id`, ids).Scan(&order); err != nil || !slices.Equal(order, []int{1, 10001, 15000}) {
		t.Fatal(order, err)
	}
	if ids, err = db.ExpiredFiles(f.ctx, f.scope, 2); err != nil || len(ids) != 2 {
		t.Fatal("no more than asked for", len(ids), err)
	}
}
