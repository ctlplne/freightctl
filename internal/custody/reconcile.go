package custody

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/jackc/pgx/v5"
)

// ErrCheckTooLong says a storage check could not compare everything in the
// time it was given. It reports nothing then: half a check looks like a
// whole one.
var ErrCheckTooLong = errors.New("this partner's files are too many to compare in the time a web request has; run freightctl reconcile on the command line")

type ReconciliationEntry struct {
	Reference string `json:"reference"`
	State     string `json:"state"`
	Size      int64  `json:"size_bytes"`
}

// Reconciliation is one partner's storage check. Counts covers everything;
// Entries names at most 200, whatever is wrong first.
type Reconciliation struct {
	Consistent        bool                  `json:"consistent"`
	Counts            map[string]int        `json:"counts"`
	Entries           []ReconciliationEntry `json:"entries"`
	Truncated         bool                  `json:"truncated"`
	VerifiedBytes     int64                 `json:"verified_bytes"`
	HashedBytes       int64                 `json:"hashed_bytes"`
	VerificationLimit int64                 `json:"verification_limit_bytes"`
	Mutations         string                `json:"mutations"`
}

const (
	// reconcileTime bounds a whole check unless the caller says otherwise.
	// At most a fifth of it goes into reading objects: a million tiny ones
	// fit any budget in bytes, and still take their time to open.
	reconcileTime    = 75 * time.Second
	reconcilePage    = 5000
	reconcileEntries = 200
	secondLook       = 500
	// An object is stored before it is recorded, so one without a record is
	// nothing to worry about until it had this long to get one.
	recordPatience = 5 * time.Minute
	// Deletions go on while the suspects are looked at, so an object may
	// vanish under this check's eyes, but not for ever.
	lastRound = 3
	// How many files are looked up at once; storage answers side by side.
	lookers = 16
)

// accountedFor are the states nothing is wrong with.
var accountedFor = map[string]bool{
	"verified": true, "verified_checkpoint": true, "verified_signature": true, "verified_ciphertext": true, "verified_receipt": true,
	"deleted": true, "reclaim_pending": true, "receiving": true, "awaiting_restart": true, "not_recorded_yet": true,
}

// objectID is an object's UUID in bytes: a listing of a million takes 16 MB.
type objectID [16]byte

func parseObjectID(s string) (id objectID, ok bool) {
	if len(s) != 36 {
		return id, false
	}
	_, err := hex.Decode(id[:], []byte(s[:8]+s[9:13]+s[14:18]+s[19:23]+s[24:]))
	return id, err == nil
}

func (id objectID) String() string {
	s := hex.EncodeToString(id[:])
	return s[:8] + "-" + s[8:12] + "-" + s[12:16] + "-" + s[16:20] + "-" + s[20:]
}

func (id objectID) compare(other objectID) int { return bytes.Compare(id[:], other[:]) }

// inventory lists what one partner has in the store, in order, without
// stopping anybody. Whatever is no plain object is reported right away.
func (d *Disk) inventory(ctx context.Context, tenant, partner string, report func(reference, state string, size int64)) (_ []objectID, err error) {
	defer d.heal(&err)
	f, err := d.root().Open(".")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	prefix := tenant + "_" + partner + "_"
	var objects []objectID
	for {
		if err = ctx.Err(); err != nil {
			return nil, err
		}
		entries, readErr := f.ReadDir(256)
		for _, entry := range entries {
			name := entry.Name()
			rest, arriving := strings.CutPrefix(name, incomingPrefix+prefix)
			if !arriving && !strings.HasPrefix(name, prefix) || uncounted(name) {
				continue
			}
			if !arriving && validName(name) {
				id, _ := parseObjectID(name[len(prefix):])
				objects = append(objects, id)
				continue
			}
			info, err := entry.Info()
			if errors.Is(err, fs.ErrNotExist) {
				continue // it finished or stopped while this looked
			}
			if err != nil {
				return nil, err
			}
			base, waiting := strings.CutSuffix(name, oftpPartialSuffix)
			if !waiting {
				base, waiting = strings.CutSuffix(name, pesitPartialSuffix)
			}
			switch {
			case arriving && info.Mode().IsRegular():
				lost, err := d.lost(info)
				if err != nil {
					return nil, err
				}
				if lost {
					report(rest, "unreferenced_bytes", info.Size())
				} else {
					report(rest, "receiving", info.Size())
				}
			case waiting && validName(base) && info.Mode().IsRegular():
				report(base[len(prefix):], "awaiting_restart", info.Size())
			default:
				report(secure.Digest([]byte(name)), "unsafe_entry", info.Size())
			}
		}
		if readErr == io.EOF {
			slices.SortFunc(objects, objectID.compare)
			return objects, nil
		}
		if readErr != nil {
			return nil, readErr
		}
	}
}

// recordedObject is one object the database knows. deletion says how far a
// retention deletion has come that claimed it.
type recordedObject struct {
	id            objectID
	size          int64
	sha256, class string
	deletion      string
	// What a look at the disk found.
	present, regular bool
	found            int64
	written          time.Time
}

// recordedObjects reads them in order; condition is about "id" and bounds
// each table's part, so that every index is used and none is read twice.
// Pieces recorded as removed are left out: finished uploads leave thousands.
func recordedObjects(ctx context.Context, t *store.Transaction, condition string, limit int, args ...any) ([]recordedObject, error) {
	var query strings.Builder
	query.WriteString(`SELECT x.id,x.size,x.sha,x.class,coalesce(d.state,'') FROM (`)
	for i, part := range []string{
		`SELECT file_id id,size_bytes size,sha256 sha,'file' class,file_id owner FROM files`,
		`SELECT c.object_id id,c.size_bytes size,c.sha256 sha,CASE WHEN r.state='removing' THEN 'spare_checkpoint' ELSE 'checkpoint' END class,NULL::uuid owner
			FROM upload_chunks c LEFT JOIN upload_piece_reclaims r ON (r.tenant_id,r.partner_id,r.upload_id)=(c.tenant_id,c.partner_id,c.upload_id) WHERE r.state IS DISTINCT FROM 'removed'`,
		`SELECT object_id id,size_bytes size,sha256 sha,'signature' class,NULL::uuid owner FROM file_signatures`,
		`SELECT object_id id,size_bytes size,sha256 sha,'ciphertext' class,source_file_id owner FROM delivery_ciphertexts`,
		`SELECT prepared_id id,size_bytes size,sha256 sha,'ciphertext' class,file_id owner FROM as2_prepared_messages`,
		`SELECT object_id id,size_bytes size,sha256 sha,'ciphertext' class,source_file_id owner FROM oftp2_prepared_files`,
		`SELECT object_id id,size_bytes size,sha256 sha,'receipt' class,NULL::uuid owner FROM as2_receipt_captures`,
		`SELECT object_id id,size_bytes size,sha256 sha,'receipt' class,NULL::uuid owner FROM as2_inbound_messages WHERE object_id IS NOT NULL`,
		`SELECT (receipt->>'object_id')::uuid id,(receipt->>'size_bytes')::bigint size,receipt->>'sha256' sha,'receipt' class,NULL::uuid owner FROM as2_inbound_callbacks WHERE receipt IS NOT NULL`,
	} {
		if i > 0 {
			query.WriteString(" UNION ALL ")
		}
		query.WriteString("(SELECT * FROM (" + part + ") p WHERE " + condition + " ORDER BY id LIMIT $1)")
	}
	query.WriteString(`) x LEFT JOIN file_deletions d ON d.file_id=x.owner AND EXISTS(SELECT 1 FROM jsonb_array_elements(d.objects) o WHERE o->>'object_id'=x.id::text) ORDER BY x.id LIMIT $1`)
	rows, err := t.Tx.Query(ctx, query.String(), append([]any{limit}, args...)...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (o recordedObject, err error) {
		return o, row.Scan((*[16]byte)(&o.id), &o.size, &o.sha256, &o.class, &o.deletion)
	})
}

// deletedPieces are upload pieces that a file deletion claimed, from before
// finished uploads gave their pieces back by themselves.
func deletedPieces(ctx context.Context, t *store.Transaction) (map[objectID]string, error) {
	const most = 1_000_000
	rows, err := t.Tx.Query(ctx, `SELECT (o->>'object_id')::uuid,d.state FROM file_deletions d CROSS JOIN LATERAL jsonb_array_elements(d.objects) o WHERE o->>'class'='checkpoint' LIMIT $1`, most+1)
	if err != nil {
		return nil, err
	}
	pieces, id, state := map[objectID]string{}, objectID{}, ""
	if _, err = pgx.ForEachRow(rows, []any{(*[16]byte)(&id), &state}, func() error { pieces[id] = state; return nil }); err != nil {
		return nil, err
	}
	if len(pieces) > most {
		return nil, ErrCapacity
	}
	return pieces, nil
}

// storageCheck is one check in progress.
type storageCheck struct {
	s        *Service
	scope    store.Scope
	limit    int64
	reading  time.Duration // spent on reading objects so far, and
	patience time.Duration // how much of that there may be
	report   *Reconciliation
	fine     []ReconciliationEntry
	pieces   map[objectID]string
	suspects []objectID
	round    int // 0 for the first look at everything, then 1 and on for the suspects
}

func (c *storageCheck) add(reference, state string, size int64) {
	c.report.Counts[state]++
	entry := ReconciliationEntry{Reference: reference, State: state, Size: size}
	if accountedFor[state] {
		if len(c.fine) < reconcileEntries {
			c.fine = append(c.fine, entry)
		}
		return
	}
	c.report.Consistent = false
	if len(c.report.Entries) < reconcileEntries {
		c.report.Entries = append(c.report.Entries, entry)
	}
}

// inspect opens a transaction as the caller, who must still be allowed to.
func (c *storageCheck) inspect(ctx context.Context) (*store.Transaction, error) {
	t, err := c.s.DB.Begin(ctx, c.scope)
	if err != nil {
		return nil, err
	}
	if err = t.Require("inspect"); err == nil && t.Root != "/" {
		err = store.ErrForbidden
	}
	if err != nil {
		t.Tx.Rollback(ctx)
		return nil, err
	}
	return t, nil
}

func (c *storageCheck) name(id objectID) string {
	return Name(c.scope.Tenant, c.scope.Partner, id.String())
}

// look finds out what the disk has for one object.
func (c *storageCheck) look(o *recordedObject) (err error) {
	defer c.s.Disk.heal(&err)
	info, err := c.s.Disk.root().Lstat(c.name(o.id))
	if errors.Is(err, fs.ErrNotExist) {
		o.present = false
		return nil
	}
	if err != nil {
		return err
	}
	o.present, o.regular, o.found, o.written = true, info.Mode().IsRegular(), info.Size(), info.ModTime()
	return nil
}

// lookAt does that for many at once.
func (c *storageCheck) lookAt(ctx context.Context, objects []*recordedObject) error {
	next, failed := make(chan *recordedObject), make(chan error, lookers)
	var looking sync.WaitGroup
	for range min(lookers, len(objects)) {
		looking.Go(func() {
			for o := range next {
				if err := c.look(o); err != nil {
					failed <- err
					return
				}
			}
		})
	}
	var err error
	for _, o := range objects {
		select {
		case next <- o:
			continue
		case err = <-failed:
		case <-ctx.Done():
			err = ctx.Err()
		}
		break
	}
	close(next)
	looking.Wait()
	select {
	case first := <-failed:
		err = first
	default:
	}
	return err
}

// judge reports one recorded object after a look at the disk. Whatever
// looks wrong on the first look is a suspect only, because uploads and
// deletions go on meanwhile.
func (c *storageCheck) judge(ctx context.Context, o recordedObject) error {
	reference, class := o.id.String(), o.class
	if class == "checkpoint" || class == "spare_checkpoint" {
		o.deletion = c.pieces[o.id]
	}
	verified, missing, corrupt := "verified", "missing_bytes", "integrity_mismatch"
	if class != "file" && class != "spare_checkpoint" {
		verified, missing, corrupt = "verified_"+class, "missing_"+class+"_bytes", class+"_integrity_mismatch"
	}
	switch {
	case o.deletion == "removing":
		c.add(reference, "deletion_pending", o.size)
	case o.deletion != "" && o.present:
		c.add(reference, "deleted_bytes_present", o.found)
	case o.deletion != "":
		c.add(reference, "deleted", o.size)
	case class == "spare_checkpoint" && (!o.present || o.regular):
		// A finished upload's pieces, waiting to be removed or half gone.
		c.add(reference, "reclaim_pending", o.size)
	case !o.present && c.round == 0:
		c.suspects = append(c.suspects, o.id)
	case !o.present:
		c.add(reference, missing, o.size)
	case !o.regular:
		c.add(reference, "unsafe_entry", o.found)
	case o.found != o.size:
		c.add(reference, corrupt, o.found)
	case o.size > c.limit-c.report.HashedBytes || c.reading > c.patience:
		c.add(reference, "not_checked_budget", o.size)
	default:
		c.report.HashedBytes += o.size
		began := time.Now()
		stream, err := c.s.Disk.VerifiedContext(ctx, c.name(o.id), o.size, o.sha256)
		c.reading += time.Since(began)
		switch {
		case err == nil:
			stream.Close()
			c.report.VerifiedBytes += o.size
			c.add(reference, verified, o.size)
		case errors.Is(err, ErrIntegrity):
			c.add(reference, corrupt, o.size)
		case errors.Is(err, fs.ErrNotExist):
			// It went between the look and the reading, as deletions do.
			c.report.HashedBytes -= o.size
			if c.round == lastRound {
				c.add(reference, missing, o.size)
			} else {
				c.suspects = append(c.suspects, o.id)
			}
		default:
			return err
		}
	}
	return nil
}

// compare walks the listing and the records side by side, for the objects
// after from up to and including to.
func (c *storageCheck) compare(ctx context.Context, objects []objectID, from, to objectID) error {
	first, _ := slices.BinarySearchFunc(objects, from, objectID.compare)
	for first < len(objects) && objects[first] == from {
		first++
	}
	objects = objects[first:]
	end, found := slices.BinarySearchFunc(objects, to, objectID.compare)
	if found {
		end++
	}
	objects = objects[:end]
	for last := from; ; {
		t, err := c.inspect(ctx)
		if err != nil {
			return err
		}
		page, err := recordedObjects(ctx, t, "id>$2 AND id<=$3", reconcilePage, last.String(), to.String())
		t.Tx.Rollback(ctx)
		if err != nil {
			return err
		}
		var listed []*recordedObject
		for i := range page {
			o := &page[i]
			if o.id == last {
				return store.ErrState // two records claim one object
			}
			last = o.id
			for len(objects) > 0 && objects[0].compare(o.id) < 0 {
				c.suspects, objects = append(c.suspects, objects[0]), objects[1:]
			}
			if len(objects) > 0 && objects[0] == o.id {
				listed, objects = append(listed, o), objects[1:]
			}
		}
		if err = c.lookAt(ctx, listed); err != nil {
			return err
		}
		for _, o := range page {
			if err = c.judge(ctx, o); err != nil {
				return err
			}
		}
		if len(page) < reconcilePage {
			c.suspects = append(c.suspects, objects...)
			return nil
		}
	}
}

// lookAgain settles the suspects. Uploads store an object before they record
// it, and deletions record what they do before they remove anything. So the
// disk is looked at first and the records second: what then still does not
// fit together is wrong, unless it is so fresh that its record may follow.
func (c *storageCheck) lookAgain(ctx context.Context) error {
	for c.round = 1; len(c.suspects) > 0; c.round++ {
		suspects := c.suspects
		c.suspects = nil
		for some := range slices.Chunk(suspects, secondLook) {
			if err := c.settle(ctx, some); err != nil {
				return err
			}
		}
	}
	return nil
}

func (c *storageCheck) settle(ctx context.Context, suspects []objectID) error {
	seen := make([]recordedObject, len(suspects))
	looks, ids, at := make([]*recordedObject, len(suspects)), make([]string, len(suspects)), map[objectID]int{}
	for i, id := range suspects {
		seen[i].id = id
		looks[i], ids[i], at[id] = &seen[i], id.String(), i
	}
	if err := c.lookAt(ctx, looks); err != nil {
		return err
	}
	t, err := c.inspect(ctx)
	if err != nil {
		return err
	}
	recorded, err := recordedObjects(ctx, t, "id=ANY($2::uuid[])", len(ids)+1, ids)
	// A piece recorded as removed but on the disk was put back, for example
	// by restoring storage from an older backup.
	returned := map[objectID]bool{}
	if err == nil {
		var rows pgx.Rows
		if rows, err = t.Tx.Query(ctx, `SELECT c.object_id FROM upload_chunks c JOIN upload_piece_reclaims r ON (r.tenant_id,r.partner_id,r.upload_id)=(c.tenant_id,c.partner_id,c.upload_id)
			WHERE r.state='removed' AND c.object_id=ANY($1::uuid[])`, ids); err == nil {
			var id objectID
			_, err = pgx.ForEachRow(rows, []any{(*[16]byte)(&id)}, func() error { returned[id] = true; return nil })
		}
	}
	t.Tx.Rollback(ctx)
	if err != nil {
		return err
	}
	known := map[objectID]bool{}
	for _, o := range recorded {
		known[o.id] = true
		found := seen[at[o.id]]
		o.present, o.regular, o.found = found.present, found.regular, found.found
		if err = c.judge(ctx, o); err != nil {
			return err
		}
	}
	for _, o := range seen {
		switch {
		case known[o.id] || !o.present:
		case !o.regular:
			c.add(o.id.String(), "unsafe_entry", o.found)
		case returned[o.id]:
			c.add(o.id.String(), "reclaimed_bytes_present", o.found)
		case time.Since(o.written) < recordPatience:
			c.add(o.id.String(), "not_recorded_yet", o.found)
		default:
			c.add(o.id.String(), "unreferenced_bytes", o.found)
		}
	}
	return nil
}

// Reconcile compares one partner's records with what the store holds. It
// never deletes, adopts or publishes bytes, including those without records.
//
// It holds nobody up, and since uploads and deletions go on meanwhile, only
// what seems wrong twice is reported. Up to the configured budget it reads
// objects and checks their SHA-256, beginning at a random one, so that
// checks repeated over time reach all of them.
func (s *Service) Reconcile(ctx context.Context, scope store.Scope) (*Reconciliation, error) {
	allowed := s.ReconcileTimeout
	if allowed == 0 {
		allowed = reconcileTime
	}
	within, cancel := context.WithTimeout(ctx, allowed)
	defer cancel()
	report, err := s.reconcile(within, scope, allowed/5)
	if err != nil && within.Err() != nil && ctx.Err() == nil {
		return nil, ErrCheckTooLong
	}
	return report, err
}

func (s *Service) reconcile(ctx context.Context, scope store.Scope, patience time.Duration) (*Reconciliation, error) {
	limit := s.ReconcileMaxBytes
	if limit == 0 {
		limit = 64 << 20
	}
	if limit = min(limit, s.MaxStored); limit < 1 {
		return nil, ErrInput
	}
	c := &storageCheck{s: s, scope: scope, limit: limit, patience: patience,
		report: &Reconciliation{Consistent: true, Counts: map[string]int{}, Entries: []ReconciliationEntry{}, VerificationLimit: limit, Mutations: "none; observation only"}}
	t, err := c.inspect(ctx)
	if err != nil {
		return nil, err
	}
	c.pieces, err = deletedPieces(ctx, t)
	t.Tx.Rollback(ctx)
	if err != nil {
		return nil, err
	}
	if err = s.Disk.CheckIdentity(); err != nil {
		return nil, err
	}
	objects, err := s.Disk.inventory(ctx, scope.Tenant, scope.Partner, c.add)
	if err != nil {
		return nil, err
	}
	// It begins after a random object, not at a random name: with names, one
	// that closely follows another would hardly ever be the first.
	var begin objectID
	if len(objects) > 0 {
		begin = objects[rand.N(len(objects))]
	}
	last := objectID(bytes.Repeat([]byte{0xff}, 16))
	if err = c.compare(ctx, objects, begin, last); err != nil {
		return nil, err
	}
	if err = c.compare(ctx, objects, objectID{}, begin); err != nil {
		return nil, err
	}
	if err = c.lookAgain(ctx); err != nil {
		return nil, err
	}
	// Whoever asked must still be allowed to see the answer.
	if t, err = c.inspect(ctx); err != nil {
		return nil, err
	}
	t.Tx.Rollback(ctx)
	total := 0
	for _, n := range c.report.Counts {
		total += n
	}
	c.report.Entries = append(c.report.Entries, c.fine[:min(len(c.fine), reconcileEntries-len(c.report.Entries))]...)
	c.report.Truncated = total > len(c.report.Entries)
	return c.report, nil
}
