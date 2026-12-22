package custody

import (
	"context"
	"errors"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

type ReconciliationEntry struct {
	Reference string `json:"reference"`
	State     string `json:"state"`
	Size      int64  `json:"size_bytes"`
}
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
type diskEntry struct {
	name, reference string
	size            int64
	safe            bool
	// receiving: its bytes are still arriving from a live sender.
	receiving bool
}

func (d *Disk) inventory(tenant, partner string) (_ []diskEntry, err error) {
	defer d.heal(&err)
	if !store.ValidID(tenant) || !store.ValidID(partner) {
		return nil, store.ErrUnauthorized
	}
	f, err := d.root().Open(".")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	prefix := tenant + "_" + partner + "_"
	result := make([]diskEntry, 0)
	total := 0
	for {
		entries, err := f.ReadDir(128)
		if err != nil && err != io.EOF {
			return nil, err
		}
		for _, entry := range entries {
			total++
			if total > 10000 {
				return nil, ErrCapacity
			}
			if rest, arriving := strings.CutPrefix(entry.Name(), incomingPrefix+prefix); arriving {
				info, err := entry.Info()
				if errors.Is(err, os.ErrNotExist) {
					continue // it finished or stopped while this looked
				}
				if err != nil {
					return nil, err
				}
				result = append(result, diskEntry{name: entry.Name(), reference: rest, size: info.Size(), safe: info.Mode().IsRegular(), receiving: d.receivingNow(info)})
				continue
			}
			if !strings.HasPrefix(entry.Name(), prefix) {
				continue
			}
			ref := secure.Digest([]byte(entry.Name()))
			if !validName(entry.Name()) {
				result = append(result, diskEntry{reference: ref})
				continue
			}
			info, err := entry.Info()
			if err != nil {
				return nil, err
			}
			result = append(result, diskEntry{name: entry.Name(), reference: strings.TrimPrefix(entry.Name(), prefix), size: info.Size(), safe: info.Mode().IsRegular()})
		}
		if err == io.EOF {
			return result, nil
		}
	}
}

// Reconcile observes one scope while the same database lock excludes staging.
// It never deletes, adopts or publishes bytes, including objects without metadata.
func (s *Service) Reconcile(ctx context.Context, scope store.Scope) (*Reconciliation, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.DB.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.Require("inspect"); err != nil {
		return nil, err
	}
	if t.Root != "/" {
		return nil, store.ErrForbidden
	}
	if _, err = t.Tx.Exec(ctx, `SELECT pg_advisory_xact_lock(721815034)`); err != nil {
		return nil, err
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	if err = s.Disk.CheckIdentity(); err != nil {
		return nil, err
	}
	rows, err := t.Tx.Query(ctx, `SELECT file_id::text,size_bytes,sha256,'file' FROM files
		UNION ALL SELECT c.object_id::text,c.size_bytes,c.sha256,CASE WHEN r.state='removing' THEN 'spare_checkpoint' ELSE 'checkpoint' END FROM upload_chunks c
			LEFT JOIN upload_piece_reclaims r ON (r.tenant_id,r.partner_id,r.upload_id)=(c.tenant_id,c.partner_id,c.upload_id) WHERE r.state IS DISTINCT FROM 'removed'
		UNION ALL SELECT object_id::text,size_bytes,sha256,'signature' FROM file_signatures
		UNION ALL SELECT object_id::text,size_bytes,sha256,'ciphertext' FROM delivery_ciphertexts
		UNION ALL SELECT prepared_id::text,size_bytes,sha256,'ciphertext' FROM as2_prepared_messages
		UNION ALL SELECT object_id::text,size_bytes,sha256,'ciphertext' FROM oftp2_prepared_files
		UNION ALL SELECT object_id::text,size_bytes,sha256,'receipt' FROM as2_receipt_captures
		UNION ALL SELECT object_id::text,size_bytes,sha256,'receipt' FROM as2_inbound_messages WHERE object_id IS NOT NULL
		UNION ALL SELECT receipt->>'object_id',(receipt->>'size_bytes')::bigint,receipt->>'sha256','receipt'
			FROM as2_inbound_callbacks WHERE receipt IS NOT NULL
		ORDER BY 1 LIMIT 10001`)
	if err != nil {
		return nil, err
	}
	files := make(map[string]store.File)
	classes := make(map[string]string)
	for rows.Next() {
		var f store.File
		var class string
		if err = rows.Scan(&f.ID, &f.Size, &f.SHA256, &class); err != nil {
			rows.Close()
			return nil, err
		}
		if _, duplicate := files[f.ID]; duplicate {
			rows.Close()
			return nil, store.ErrState
		}
		files[f.ID] = f
		classes[f.ID] = class
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if len(files) > 10000 {
		return nil, ErrCapacity
	}
	// Objects a retention deletion has claimed are expected to be absent once
	// it completes; while it is still removing, either way is pending.
	removed := map[string]string{}
	deletionRows, err := t.Tx.Query(ctx, `SELECT o->>'object_id',d.state FROM file_deletions d CROSS JOIN LATERAL jsonb_array_elements(d.objects) o LIMIT 100001`)
	if err != nil {
		return nil, err
	}
	for deletionRows.Next() {
		var id, state string
		if err = deletionRows.Scan(&id, &state); err != nil {
			deletionRows.Close()
			return nil, err
		}
		removed[id] = state
	}
	deletionRows.Close()
	if err = deletionRows.Err(); err != nil {
		return nil, err
	}
	if len(removed) > 100000 {
		return nil, ErrCapacity
	}
	objects, err := s.Disk.inventory(scope.Tenant, scope.Partner)
	if err != nil {
		return nil, err
	}
	// Pieces recorded as removed are left out of the listing above, so that
	// finished uploads never count toward its bound. One still on the disk
	// was put back, for example by restoring storage from an older backup.
	unlisted := []string{}
	for _, o := range objects {
		if _, known := files[o.reference]; !known && store.ValidID(o.reference) {
			unlisted = append(unlisted, o.reference)
		}
	}
	reclaimed := map[string]bool{}
	reclaimedRows, err := t.Tx.Query(ctx, `SELECT c.object_id::text FROM upload_chunks c JOIN upload_piece_reclaims r ON (r.tenant_id,r.partner_id,r.upload_id)=(c.tenant_id,c.partner_id,c.upload_id)
		WHERE r.state='removed' AND c.object_id=ANY($1::uuid[])`, unlisted)
	if err != nil {
		return nil, err
	}
	for reclaimedRows.Next() {
		var id string
		if err = reclaimedRows.Scan(&id); err != nil {
			reclaimedRows.Close()
			return nil, err
		}
		reclaimed[id] = true
	}
	reclaimedRows.Close()
	if err = reclaimedRows.Err(); err != nil {
		return nil, err
	}
	limit := s.ReconcileMaxBytes
	if limit == 0 {
		limit = 64 << 20
	}
	if limit > s.MaxStored {
		limit = s.MaxStored
	}
	if limit < 1 {
		return nil, ErrInput
	}
	report := &Reconciliation{Consistent: true, Counts: make(map[string]int), Entries: make([]ReconciliationEntry, 0), VerificationLimit: limit, Mutations: "none; observation only"}
	add := func(reference, state string, size int64) {
		report.Counts[state]++
		if state != "verified" && state != "verified_checkpoint" && state != "verified_signature" && state != "verified_ciphertext" && state != "verified_receipt" && state != "deleted" && state != "reclaim_pending" && state != "receiving" {
			report.Consistent = false
		}
		if len(report.Entries) < 200 {
			report.Entries = append(report.Entries, ReconciliationEntry{Reference: reference, State: state, Size: size})
		} else {
			report.Truncated = true
		}
	}
	sort.Slice(objects, func(i, j int) bool { return objects[i].reference < objects[j].reference })
	for _, object := range objects {
		if err = ctx.Err(); err != nil {
			return nil, err
		}
		f, known := files[object.reference]
		verified, corrupt, missingState := "verified", "integrity_mismatch", "missing_bytes"
		if classes[object.reference] == "checkpoint" {
			verified, corrupt, missingState = "verified_checkpoint", "checkpoint_integrity_mismatch", "missing_checkpoint_bytes"
		}
		if classes[object.reference] == "signature" {
			verified, corrupt, missingState = "verified_signature", "signature_integrity_mismatch", "missing_signature_bytes"
		}
		if classes[object.reference] == "ciphertext" {
			verified, corrupt, missingState = "verified_ciphertext", "ciphertext_integrity_mismatch", "missing_ciphertext_bytes"
		}
		if classes[object.reference] == "receipt" {
			verified, corrupt, missingState = "verified_receipt", "receipt_integrity_mismatch", "missing_receipt_bytes"
		}
		delete(files, object.reference)
		if state, claimed := removed[object.reference]; claimed {
			if state == "deleted" {
				add(object.reference, "deleted_bytes_present", object.size)
			} else {
				add(object.reference, "deletion_pending", object.size)
			}
			continue
		}
		if !object.safe {
			add(object.reference, "unsafe_entry", object.size)
			continue
		}
		// An upload on its way in; at its full reserved size.
		if object.receiving {
			add(object.reference, "receiving", object.size)
			continue
		}
		// A finished upload's pieces, waiting to be removed.
		if classes[object.reference] == "spare_checkpoint" {
			add(object.reference, "reclaim_pending", object.size)
			continue
		}
		if reclaimed[object.reference] {
			add(object.reference, "reclaimed_bytes_present", object.size)
			continue
		}
		if !known {
			add(object.reference, "unreferenced_bytes", object.size)
			continue
		}
		if object.size != f.Size {
			add(object.reference, corrupt, object.size)
			continue
		}
		if f.Size > limit-report.HashedBytes {
			add(f.ID, "not_checked_budget", f.Size)
			continue
		}
		report.HashedBytes += f.Size
		stream, verifyErr := s.Disk.VerifiedContext(ctx, object.name, f.Size, f.SHA256)
		if verifyErr == nil {
			stream.Close()
			report.VerifiedBytes += f.Size
			add(f.ID, verified, f.Size)
		} else if errors.Is(verifyErr, ErrIntegrity) {
			add(f.ID, corrupt, f.Size)
		} else if os.IsNotExist(verifyErr) {
			add(f.ID, missingState, f.Size)
		} else {
			return nil, verifyErr
		}
	}
	missing := make([]string, 0, len(files))
	for id := range files {
		missing = append(missing, id)
	}
	sort.Strings(missing)
	for _, id := range missing {
		if claimed, ok := removed[id]; ok {
			if claimed == "deleted" {
				add(id, "deleted", files[id].Size)
			} else {
				add(id, "deletion_pending", files[id].Size)
			}
			continue
		}
		state := "missing_bytes"
		// Some of a finished upload's pieces may already be gone.
		if classes[id] == "spare_checkpoint" {
			state = "reclaim_pending"
		}
		if classes[id] == "checkpoint" {
			state = "missing_checkpoint_bytes"
		}
		if classes[id] == "signature" {
			state = "missing_signature_bytes"
		}
		if classes[id] == "ciphertext" {
			state = "missing_ciphertext_bytes"
		}
		if classes[id] == "receipt" {
			state = "missing_receipt_bytes"
		}
		add(id, state, files[id].Size)
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	if err = t.Tx.Commit(ctx); err != nil {
		return nil, err
	}
	return report, nil
}
