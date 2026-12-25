//go:build integration && sshpeer && (linux || darwin)

package workflow

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/store"
)

var sendsAndApproves = []string{"read", "write", "list", "admin", "connections_manage", "deliver", "workflow_manage", "workflow_approve", "workflow_execute"}

// as is the same partner's server for another account, with a file of its own.
func (w *workerFixture) as(t *testing.T, scope store.Scope) *workerFixture {
	t.Helper()
	f, other := *w.fixture, *w
	f.scope = scope
	file, _, err := f.s.Custody.Accept(w.ctx, scope, "source-"+scope.TokenHash[:8], 3, secure.Digest([]byte("abc")), bytes.NewReader([]byte("abc")))
	if err != nil {
		t.Fatal(err)
	}
	f.file, other.fixture = file, &f
	return &other
}

// connect is a connection of this account to one folder of the partner.
func (w *workerFixture) connect(t *testing.T, name, address, directory string) ConnectionView {
	t.Helper()
	registered, err := w.fixture.s.RegisterConnection(w.ctx, w.scope, "connection-"+name, ConnectionRequest{Address: address, User: w.r.user, Directory: directory, HostPublicFile: w.host(), KeyFile: w.r.client, KeyPublicFile: w.r.client + ".pub"})
	var c ConnectionView
	if err != nil || json.Unmarshal(registered.Resource, &c) != nil {
		t.Fatal(name, err)
	}
	return c
}

// fetches is a workflow of this account that collects from a folder of the partner
// into a folder of its own, and sends every file on to the partner's inbox.
func (w *workerFixture) fetches(t *testing.T, name, contract, manifest string, source ConnectionView) *store.Configuration {
	t.Helper()
	s := collectionTestSource()
	s.Contract, s.Manifest, s.Directory = contract, manifest, "/from-"+name
	if _, err := w.fixture.s.Custody.PathCommand(w.ctx, w.scope, "folder-"+name, store.PathCommand{Operation: "mkdir", Path: s.Directory}); err != nil {
		t.Fatal(err)
	}
	s.Connection = Reference{ID: source.ID, Version: source.Version, Hash: source.Hash}
	return w.approved(t, Definition{Schema: 1, Name: name, Source: &s, Steps: []Step{{ID: "send", Kind: "sftp.deliver", Connection: Reference{ID: w.fixture.connection.ID, Version: w.fixture.connection.Version, Hash: w.fixture.connection.Hash}, Filename: name + ".csv"}}})
}

// outbox is a folder in which the partner puts files out.
func (w *workerFixture) outbox(t *testing.T) string {
	t.Helper()
	directory := filepath.Join(filepath.Dir(w.r.directory), "outbox")
	if err := os.Mkdir(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	return directory
}

// collected is a run for a file that this account fetched from the partner.
func (w *workerFixture) collected(t *testing.T, server string) store.CollectionInput {
	t.Helper()
	w.fixture.connection = w.connect(t, "inbox", server, w.r.directory)
	outbox := w.outbox(t)
	wf := w.fetches(t, "collected", CollectionContract, "now.ready.json", w.connect(t, "outbox", server, outbox))
	publishStockSFTPCollection(t, outbox, "now.ready.json", []byte("abc"))
	job, _ := startCollection(t, w.fixture, CollectionSelection{Workflow: Reference{ID: wf.ID, Version: wf.Version, Hash: wf.Hash}, Timeout: 600, Authority: 1}, "fetch")
	if _, err := w.fixture.s.WorkCollection(w.ctx, w.scope, job.ID, "fetch-work", CollectionWorkRequest{Hash: job.Hash}); err != nil {
		t.Fatal(err)
	}
	v, err := w.fixture.s.CollectionStatus(w.ctx, w.scope, job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if v.Inputs[0].RunID == nil {
		if _, err = w.fixture.s.RefreshCollection(w.ctx, w.scope, job.ID, "fetch-route", Decision{Hash: job.Hash, Revision: v.Job.Revision}); err != nil {
			t.Fatal(err)
		}
		if v, err = w.fixture.s.CollectionStatus(w.ctx, w.scope, job.ID); err != nil || v.Inputs[0].RunID == nil {
			t.Fatalf("%+v %v", v, err)
		}
	}
	return v.Inputs[0]
}

// halfPostman may operate, but only in one folder of the workspace.
func (w *workerFixture) halfPostman(t *testing.T) store.Scope {
	t.Helper()
	if _, err := w.fixture.s.Custody.PathCommand(w.ctx, w.scope, "inbox", store.PathCommand{Operation: "mkdir", Path: "/inbox"}); err != nil {
		t.Fatal(err)
	}
	c := store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: secure.Digest([]byte(secure.NewID())), Policy: &store.AccountPolicy{Label: "Half a postman", Root: "/inbox", Permissions: []string{"operate"}}}
	if _, err := w.fixture.s.Custody.DB.ChangeAccount(w.ctx, w.scope, "half", c); err != nil {
		t.Fatal(err)
	}
	return store.Scope{Tenant: w.scope.Tenant, Partner: w.scope.Partner, TokenHash: c.CredentialHash}
}

// dueForAll asks PostgreSQL what the postman would carry next.
func (w *workerFixture) dueForAll(t *testing.T, postman store.Scope) []store.DueDelivery {
	t.Helper()
	tx, err := w.fixture.s.Custody.DB.Begin(w.ctx, postman)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Tx.Rollback(w.ctx)
	owners, err := tx.OwnersWhoSend(w.ctx)
	if err != nil {
		t.Fatal(err)
	}
	due, err := tx.DueForAll(w.ctx, owners, store.DueQuestion{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	return due
}

// worked is one turn of the postman for everything that is due.
func (w *workerFixture) worked(t *testing.T, postman store.Scope) (said []DeliveryWork) {
	t.Helper()
	worker := &DeliveryWorker{Service: w.fixture.s, Scope: postman, AtOnce: 3, Once: true, All: true}
	if err := worker.Run(w.ctx, time.Second, func(r DeliveryWork) { said = append(said, r) }); err != nil {
		t.Fatal(err)
	}
	return said
}

func (w *workerFixture) actor(t *testing.T, scope store.Scope) string {
	t.Helper()
	tx, err := w.fixture.s.Custody.DB.Begin(w.ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Tx.Rollback(w.ctx)
	return tx.Actor
}

// One worker sends what two people approved, single files and a run in its
// order. The book names whose delivery it was and who carried it. The worker's
// own account may do nothing but that.
func TestOneWorkerCarriesWhatEverybodyApproved(t *testing.T) {
	w := newWorkerFixture(t)
	annas, account := approvalPeer(t, w.fixture, "Anna", sendsAndApproves)
	postman, _ := approvalPeer(t, w.fixture, "Postman", []string{"operate"})
	anna := w.as(t, annas)
	server := "127.0.0.1:" + w.r.port
	single, own := anna.queue(t, server, "annas"), w.queue(t, server, "own")
	run := anna.run(t, "nightly", server, server)
	// She administers the workspace, so she may send a file that is not hers.
	administers := *anna
	file := *anna.fixture
	file.file, administers.fixture = w.file, &file
	other := administers.queue(t, server, "of-another")
	// And one file comes from the partner. Whether it may still be fetched from there
	// is a question about her rights, not about the postman's.
	fetched := anna.runStatus(t, *anna.collected(t, server).RunID)
	ids := []string{own.ID, single.ID, run.Steps[0].DeliveryID, run.Steps[1].DeliveryID, other.ID, fetched.Steps[0].DeliveryID}

	// Before anything is sent: an ordinary account learns nothing this way, and
	// the postman learns no more than what to carry where.
	for who, scope := range map[string]store.Scope{"Anna": annas, "an account for a part of the workspace": w.halfPostman(t)} {
		worker := &DeliveryWorker{Service: w.fixture.s, Scope: scope, Once: true, All: true}
		if err := worker.Run(w.ctx, time.Second, func(DeliveryWork) {}); !errors.Is(err, store.ErrForbidden) {
			t.Fatal(who, "carries for everybody:", err)
		}
	}
	if _, err := w.s.Status(w.ctx, postman, single.ID); err == nil {
		t.Fatal("the postman reads a delivery")
	}
	if page, err := w.fixture.s.Runs(w.ctx, postman, "", 10); err == nil && len(page.Runs) != 0 {
		t.Fatal("the postman lists runs", page)
	}

	idle, err := w.admin.Begin(w.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer idle.Rollback(w.ctx)
	for _, sql := range []string{`SET LOCAL session_replication_role=replica`, `UPDATE account_activity SET last_used_at=clock_timestamp()-interval '3 days'`} {
		if _, err = idle.Exec(w.ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	if err = idle.Commit(w.ctx); err != nil {
		t.Fatal(err)
	}
	said := w.worked(t, postman)
	// What was carried out for Anna counts as use of her account. She herself has
	// not signed in since.
	var fresh bool
	if err := w.admin.QueryRow(w.ctx, `SELECT last_used_at>clock_timestamp()-interval '10 minutes' FROM account_activity WHERE actor_id=$1`, account.ID).Scan(&fresh); err != nil || !fresh {
		t.Error("the work for Anna is no use of her account", fresh, err)
	}
	if len(said) != 6 || slices.ContainsFunc(said, func(r DeliveryWork) bool { return r.State != "succeeded" || r.AccountID == "" }) {
		t.Fatalf("the worker said %+v", said)
	}
	if held := w.holds(t); len(held) != 6 {
		t.Fatal("the partner holds", held)
	}
	if v := anna.runStatus(t, run.Run.ID); v.Run.State != "succeeded" {
		t.Fatal("the run", v.Run.State)
	}
	carrier, owner := w.actor(t, postman), map[string]string{own.ID: w.actor(t, w.scope)}
	for _, id := range ids[1:] {
		owner[id] = w.actor(t, annas)
	}
	for _, id := range ids {
		var by, others, sent int
		if err := w.admin.QueryRow(w.ctx, `SELECT count(*) FILTER(WHERE payload->>'operated_by'=$2 AND payload->>'state' IN ('staging','publishing','succeeded')),
			count(*) FILTER(WHERE actor_id::text<>$3 OR payload ? 'operated_by' AND payload->>'state' IN ('draft','queued')),count(*) FILTER(WHERE payload->>'state'='succeeded') FROM events WHERE resource_id=$1`, id, carrier, owner[id]).Scan(&by, &others, &sent); err != nil || by < 3 || others != 0 || sent != 1 {
			t.Errorf("the book of %s: %d steps by the postman, %d in another name, %d arrivals, %v", id, by, others, sent, err)
		}
	}
	if again := w.worked(t, postman); len(again) != 0 {
		t.Fatalf("nothing is due, and the worker said %+v", again)
	}
}

// Somebody leaves while their file is on its way. That stops this file, and the
// worker goes on for everybody else. If the worker's own account ends, so does the
// worker.
func TestAnOwnerWhoLeavesStopsNobodyElse(t *testing.T) {
	w := newWorkerFixture(t)
	annas, account := approvalPeer(t, w.fixture, "Anna", sendsAndApproves)
	postman, carrier := approvalPeer(t, w.fixture, "Postman", []string{"operate"})
	slow := newDoor(t, "127.0.0.1:"+w.r.port)
	hers := w.as(t, annas).queue(t, slow.address, "hers")
	leave := func(c store.AccountCommand) {
		t.Helper()
		if _, err := w.fixture.s.Custody.DB.ChangeAccount(w.ctx, w.scope, "leave-"+c.ID, store.AccountCommand{Operation: "revoke", ID: c.ID, ExpectedRevision: 1}); err != nil {
			t.Fatal(err)
		}
	}
	worker := &DeliveryWorker{Service: w.fixture.s, Scope: postman, All: true}
	said := []DeliveryWork{}
	report := func(r DeliveryWork) { said = append(said, r) }
	due, _, err := worker.due(w.ctx, 5)
	if err != nil || len(due) != 1 || due[0].ID != hers.ID {
		t.Fatal(due, err)
	}
	leave(account)
	result, err := worker.work(w.ctx, due[0])
	if err == nil || result != nil || slow.knocks.Load() != 0 {
		t.Fatalf("it went on after she left: %+v %v", result, err)
	}
	worker.under, worker.aside, worker.away, worker.open = map[string]string{}, map[string]pause{}, map[string]time.Time{}, map[string]bool{}
	for _, lost := range []error{err, store.ErrUnauthorized} {
		if !worker.settle(outcome{d: due[0], err: lost}, report) {
			t.Error("the worker ends with", lost)
		}
	}
	worker.under = nil
	own := w.queue(t, "127.0.0.1:"+w.r.port, "own")
	if _, err = worker.Round(w.ctx, report); err != nil || w.status(t, own.ID).State != "succeeded" {
		t.Fatalf("after Anna left the worker said %+v, %v", said, err)
	}
	leave(carrier)
	if _, err = worker.Round(w.ctx, report); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatal("the worker goes on without an account:", err)
	}
}

// Whoever carries decides nothing: in the owner's place an operator has the three
// rights that sending needs, and none of the others that the owner has.
func TestAnOperatorDecidesNothing(t *testing.T) {
	w := newWorkerFixture(t)
	annas, account := approvalPeer(t, w.fixture, "Anna", sendsAndApproves)
	postman, carrier := approvalPeer(t, w.fixture, "Postman", []string{"operate"})
	anna := w.as(t, annas)
	queued := anna.queue(t, "127.0.0.1:"+w.r.port, "annas")
	place := postman
	place.WorkOwner = account.ID
	tx, err := w.fixture.s.Custody.DB.Begin(w.ctx, place)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Tx.Rollback(w.ctx)
	has := slices.Clone(tx.Permissions)
	if slices.Sort(has); !slices.Equal(has, []string{"deliver", "read", "workflow_execute"}) || tx.Actor != account.ID || tx.Operator != carrier.ID || !tx.CarriesOut() {
		t.Fatal("in Anna's place", tx.Actor, tx.Operator, has)
	}
	if _, err = w.s.Create(w.ctx, place, "forged", delivery.Request{FileID: anna.file.ID, Address: "127.0.0.1:9", User: "x", Directory: "/x", Filename: "x.csv", HostPublicFile: w.host(), KeyFile: w.r.client, KeyPublicFile: w.r.client + ".pub"}); !errors.Is(err, store.ErrForbidden) {
		t.Error("a delivery in Anna's name:", err)
	}
	for _, action := range []string{"approve", "cancel"} {
		if _, err = w.s.Command(w.ctx, place, queued.ID, "forged-"+action, action, queued.DefinitionHash, queued.Revision); !errors.Is(err, store.ErrForbidden) {
			t.Errorf("to %s in Anna's name: %v", action, err)
		}
	}
	if _, err = w.fixture.s.RegisterConnection(w.ctx, place, "forged-connection", w.request); !errors.Is(err, store.ErrForbidden) {
		t.Error("a connection in Anna's name:", err)
	}
	if _, err = w.fixture.s.Draft(w.ctx, place, "forged-workflow", DraftRequest{Definition: w.definition()}); !errors.Is(err, store.ErrForbidden) {
		t.Error("a workflow in Anna's name:", err)
	}
	if _, _, err = w.fixture.s.Custody.Accept(w.ctx, place, "forged-file", 3, secure.Digest([]byte("abc")), bytes.NewReader([]byte("abc"))); !errors.Is(err, store.ErrForbidden) {
		t.Error("a file in Anna's name:", err)
	}
	for what, bad := range map[string]store.Scope{"two places at once": {CheckOwner: account.ID, WorkOwner: account.ID}, "nobody's place": {WorkOwner: secure.NewID()}, "no place at all": {WorkOwner: "anna"}} {
		bad.Tenant, bad.Partner, bad.TokenHash = postman.Tenant, postman.Partner, postman.TokenHash
		if x, err := w.fixture.s.Custody.DB.Begin(w.ctx, bad); err == nil {
			x.Tx.Rollback(w.ctx)
			t.Error("taken:", what)
		}
	}
	back := annas
	back.WorkOwner = carrier.ID
	if x, err := w.fixture.s.Custody.DB.Begin(w.ctx, back); !errors.Is(err, store.ErrForbidden) {
		if err == nil {
			x.Tx.Rollback(w.ctx)
		}
		t.Error("Anna takes the postman's place:", err)
	}
	// It ends with either account, while a file is on its way as well.
	if err = tx.Reauthorize(w.ctx); err != nil {
		t.Fatal(err)
	}
	tx.Tx.Rollback(w.ctx)
	for who, c := range map[string]store.AccountCommand{"Anna": account, "the postman": carrier} {
		during, err := w.fixture.s.Custody.DB.Begin(w.ctx, place)
		if err != nil {
			t.Fatal(who, err)
		}
		if _, err = w.fixture.s.Custody.DB.ChangeAccount(w.ctx, w.scope, "less-"+c.ID, store.AccountCommand{Operation: "update", ID: c.ID, ExpectedRevision: 1, Policy: &store.AccountPolicy{Label: c.Policy.Label, Root: "/", Permissions: []string{"list"}}}); err != nil {
			t.Fatal(err)
		}
		if err = during.Reauthorize(w.ctx); err == nil {
			t.Error("it goes on after the rights were taken from", who)
		}
		during.Tx.Rollback(w.ctx)
		if _, err = w.fixture.s.Custody.DB.ChangeAccount(w.ctx, w.scope, "again-"+c.ID, store.AccountCommand{Operation: "update", ID: c.ID, ExpectedRevision: 2, Policy: c.Policy}); err != nil {
			t.Fatal(err)
		}
	}
	// Her rights came back, but not the authority under which she approved.
	if due := w.dueForAll(t, postman); len(due) != 0 {
		t.Fatalf("PostgreSQL still lists %+v", due)
	}
	if said := w.worked(t, postman); len(said) != 1 || said[0].Code != "owner_access_changed" || said[0].Deliveries != 1 {
		t.Fatalf("after a change of Anna's rights the worker said %+v", said)
	}
	if held := w.holds(t); len(held) != 0 {
		t.Fatal("the partner holds", held)
	}
}

// signedInAgo makes an account one that signed in through a provider so long ago,
// past every guard, as the database's owner.
func (w *workerFixture) signedInAgo(t *testing.T, id, ago string) {
	t.Helper()
	tx, err := w.admin.Begin(w.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(w.ctx)
	if _, err = tx.Exec(w.ctx, `SET LOCAL session_replication_role=replica`); err != nil {
		t.Fatal(err)
	}
	tag, err := tx.Exec(w.ctx, `UPDATE credentials SET renewable=true,signed_in_at=clock_timestamp()-$2::interval,expires_at=clock_timestamp()-$2::interval+interval '15 minutes' WHERE actor_id=$1`, id, ago)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal(tag, err)
	}
	if err = tx.Commit(w.ctx); err != nil {
		t.Fatal(err)
	}
}

// People sign in for minutes, and what they approved is sent at night. With the
// partner's rule for what people leave behind it goes on for days, and a second
// person's consent holds as long. Without the rule nobody carries it, and the
// worker says that something waits.
func TestWhatPeopleApprovedOutlastsTheirSignIn(t *testing.T) {
	f, s, reviewer, second := outboundFixture(t)
	r := newStockSFTPPeer(t, f, false)
	w := &workerFixture{fixture: f, r: r, s: s, ctx: f.ctx}
	annas, account := approvalPeer(t, f, "Anna", sendsAndApproves)
	postman, _ := approvalPeer(t, f, "Postman", []string{"operate"})
	anna := w.as(t, annas)
	server := "127.0.0.1:" + r.port
	single, run := anna.queue(t, server, "evening"), anna.run(t, "nightly", server)
	if said := w.worked(t, postman); len(said) != 1 || said[0].Code != "independent_dispatch_approval_required" || said[0].Deliveries != 2 || len(w.dueForAll(t, postman)) != 0 {
		t.Fatalf("before a second person agreed the worker said %+v", said)
	}
	for i, id := range []string{single.ID, run.Steps[0].DeliveryID} {
		n := string(rune('a' + i))
		_, review, _ := proposeDispatch(t, anna.fixture, s, anna.status(t, id), second.ID, "review-"+n)
		if _, _, err := decideDispatch(t, anna.fixture, s, reviewer, review, "approve", "consent-"+n); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{account.ID, second.ID} {
		w.signedInAgo(t, id, "20 hours")
	}
	if said := w.worked(t, postman); len(said) != 1 || said[0].Code != "owner_access_changed" || said[0].Deliveries != 2 {
		t.Fatalf("without the rule the worker said %+v", said)
	}
	days := 1
	_, err := f.s.Custody.DB.SetLinkGrace(w.ctx, w.scope, store.LinkGraceCommand{GraceDays: &days})
	if err != nil {
		t.Fatal(err)
	}
	// The second person's consent ends with the rule for them, too.
	w.signedInAgo(t, second.ID, "25 hours")
	if said := w.worked(t, postman); len(said) != 2 || slices.ContainsFunc(said, func(r DeliveryWork) bool { return r.Code != "independent_dispatch_approval_required" }) {
		t.Fatalf("after the second person's day the worker said %+v", said)
	}
	w.signedInAgo(t, second.ID, "23 hours")
	if said := w.worked(t, postman); len(said) != 2 || slices.ContainsFunc(said, func(r DeliveryWork) bool { return r.State != "succeeded" }) {
		t.Fatalf("with the rule the worker said %+v", said)
	}
	if held := w.holds(t); len(held) != 2 {
		t.Fatal("the partner holds", held)
	}
}

// An answer was lost, and the owner may not manage connections. The worker looks
// for them, finds the exact file and settles it.
func TestAnOperatorSettlesALostAnswerForItsOwner(t *testing.T) {
	w := newWorkerFixture(t)
	annas, account := approvalPeer(t, w.fixture, "Anna", sendsAndApproves)
	postman, _ := approvalPeer(t, w.fixture, "Postman", []string{"operate"})
	anna := w.as(t, annas)
	proxy := newReplyCutProxy(t, "127.0.0.1:"+w.r.port)
	lost := anna.queue(t, proxy.Addr().String(), "lost")
	proxy.after(func() bool {
		for name := range w.holds(t) {
			if strings.HasPrefix(name, lost.ID) {
				return true
			}
		}
		return false
	})
	tx, err := w.admin.Begin(w.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(w.ctx)
	for _, sql := range []string{`SET LOCAL session_replication_role=replica`, `UPDATE credentials SET permissions=ARRAY['read','deliver'] WHERE actor_id='` + account.ID + `'`} {
		if _, err = tx.Exec(w.ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	if err = tx.Commit(w.ctx); err != nil {
		t.Fatal(err)
	}
	said := []DeliveryWork{}
	worker := &DeliveryWorker{Service: w.fixture.s, Scope: postman, All: true}
	until(t, w.ctx, "the worker settles it", func() bool {
		if _, err := worker.Round(w.ctx, func(r DeliveryWork) { said = append(said, r) }); err != nil {
			t.Fatal(err)
		}
		return anna.status(t, lost.ID).State == "succeeded"
	})
	if d := anna.status(t, lost.ID); !proxy.fired.Load() || d.Attempts != 1 || len(said) != 2 || said[0].State != "ambiguous" || said[1].State != "succeeded" {
		t.Fatalf("the worker said %+v; the delivery is %+v", said, d)
	}
}

// The line for everybody costs no more than its head either, and only the
// isolated reader of the database may look at it.
func TestEverybodysLongLineCostsNoMoreThanItsHead(t *testing.T) {
	w := newWorkerFixture(t)
	postman, _ := approvalPeer(t, w.fixture, "Postman", []string{"operate"})
	annas, _ := approvalPeer(t, w.fixture, "Anna", sendsAndApproves)
	one := w.queue(t, "127.0.0.1:9", "one")
	w.copies(t, one.ID, 6000, `CASE WHEN n%3=0 THEN 'retry' ELSE 'queued' END`, `CASE WHEN n%3=0 THEN next_at+interval '1 day' ELSE next_at END`, `'127.0.0.'||(n%3+2)||':22'`)
	hers := w.as(t, annas).queue(t, "127.0.0.9:22", "hers")
	for _, statistics := range []string{"without", "with"} {
		if statistics == "with" {
			if _, err := w.admin.Exec(w.ctx, `ANALYZE delivery_intents`); err != nil {
				t.Fatal(err)
			}
		}
		asked, err := w.fixture.s.Custody.DB.Begin(w.ctx, postman)
		if err != nil {
			t.Fatal(err)
		}
		defer asked.Tx.Rollback(w.ctx)
		owners, err := asked.OwnersWhoSend(w.ctx)
		if err != nil {
			t.Fatal(err)
		}
		before := deliveriesRead(t, w.fixture, asked)
		due, err := asked.DueForAll(w.ctx, owners, store.DueQuestion{Limit: roundSize})
		if err != nil || len(due) != roundSize {
			t.Fatalf("%s statistics: %d deliveries, %v", statistics, len(due), err)
		}
		if at := slices.IndexFunc(due, func(d store.DueDelivery) bool { return d.ID == hers.ID }); at < 0 || at > 4 || due[at].Owner == due[0].Owner {
			t.Errorf("%s statistics: Anna's only file comes at %d", statistics, at)
		}
		if read := deliveriesRead(t, w.fixture, asked) - before; read < roundSize || read > 10*roundSize {
			t.Errorf("%s statistics PostgreSQL read %d of 6002 deliveries for the next %d", statistics, read, roundSize)
		}
	}
	// Whoever may not carry gets no list from PostgreSQL itself.
	for who, scope := range map[string]store.Scope{"Anna": annas, "an account for a part of the workspace": w.halfPostman(t)} {
		for _, question := range []string{`SELECT count(*) FROM freightctl_deliveries_due('{}','{}','{}','{}','{}','{}',5,60)`, `SELECT consent FROM freightctl_deliveries_waiting('{}','{}')`} {
			x, err := w.fixture.s.Custody.DB.Begin(w.ctx, scope)
			if err != nil {
				t.Fatal(err)
			}
			var n int
			if err = x.Tx.QueryRow(w.ctx, question).Scan(&n); err == nil || !strings.Contains(err.Error(), "for an account that carries them out") {
				t.Error(who, "asks PostgreSQL for everybody's deliveries:", n, err)
			}
			x.Tx.Rollback(w.ctx)
		}
	}
}
