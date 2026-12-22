package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type UploadSession struct {
	StorageID       string
	ID, Actor, Root string
	Authority       int64
	Target          json.RawMessage
	ExpectedSize    int64
	ExpectedSHA     string
	Offset          int64
	Chunks          int
	// SegmentSize is zero for an ordinary contiguous session. Otherwise
	// bytes arrive as aligned segments of this size in any order, and
	// Offset counts received bytes rather than a contiguous prefix.
	SegmentSize   int64
	State, FileID string
	Revision      int64
	EventID       string
	Modified      time.Time
	// ExpiresAt is when an unfinished ticket ends by itself; nil for one
	// that finished before tickets expired. Expired says an open ticket's
	// time is up, by the database's clock. EndedByExpiry says it already
	// ended that way.
	ExpiresAt *time.Time
	// Submission is the form submission whose file this ticket brings.
	Submission             string
	Expired, EndedByExpiry bool
	// DamagedPiece, set only on a rejection, is the offset of a stored
	// piece that no longer matched its recorded SHA-256. The rejection's
	// event names it, and the pieces are kept rather than marked as spare.
	DamagedPiece *int64
}
type UploadChunk struct {
	Offset, Size              int64
	ObjectID, SHA256, EventID string
}

func (t *Transaction) OwnedUploadIDs(ctx context.Context, after string, limit int) ([]string, bool, error) {
	if (after != "" && !ValidID(after)) || limit < 1 || limit > 101 {
		return nil, false, ErrNotFound
	}
	if err := t.Require("write"); err != nil {
		return nil, false, err
	}
	rows, err := t.Tx.Query(ctx, `SELECT upload_id::text FROM upload_sessions WHERE actor_id=$1 AND authority_revision=$2 AND namespace_root=$3 AND submission_id IS NULL AND ($4::uuid IS NULL OR upload_id>$4::uuid) ORDER BY upload_id LIMIT $5`, t.Actor, t.AuthorityRevision, t.Root, nullableID(after), limit)
	if err != nil {
		return nil, false, err
	}
	ids := make([]string, 0, limit)
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return nil, false, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return nil, false, err
	}
	var blocked bool
	err = t.Tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM upload_sessions WHERE actor_id=$1 AND state='open' AND submission_id IS NULL AND (authority_revision<>$2 OR namespace_root<>$3))`, t.Actor, t.AuthorityRevision, t.Root).Scan(&blocked)
	return ids, blocked, err
}

func nullableID(id string) any {
	if id == "" {
		return nil
	}
	return id
}

func (t *Transaction) UploadLock(ctx context.Context, id string) error {
	if !ValidID(id) {
		return ErrNotFound
	}
	_, err := t.Tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, t.Scope.Tenant+":"+t.Scope.Partner+":upload:"+id)
	return err
}
func (t *Transaction) Upload(ctx context.Context, id string) (*UploadSession, error) {
	u, err := t.uploadRow(ctx, id)
	if err != nil {
		return nil, err
	}
	if u.Root != t.Root || u.Authority != t.AuthorityRevision {
		return nil, ErrUnauthorized
	}
	if err = t.Require("write"); err != nil {
		return nil, err
	}
	return u, nil
}

// uploadRow reads this account's ticket whatever its access is now.
func (t *Transaction) uploadRow(ctx context.Context, id string) (*UploadSession, error) {
	if !ValidID(id) {
		return nil, ErrNotFound
	}
	u := &UploadSession{}
	err := t.Tx.QueryRow(ctx, `SELECT u.upload_id::text,u.actor_id::text,u.namespace_root,u.storage_id,u.authority_revision,u.target,u.expected_size,u.expected_sha256,u.committed_offset,u.chunk_count,coalesce(u.segment_size,0),u.state,coalesce(u.file_id::text,''),u.revision,u.changed_event_id::text,e.happened_at,
		u.expires_at,coalesce(u.state='open' AND u.expires_at<=clock_timestamp(),false),e.kind='UploadExpired',coalesce(u.submission_id::text,'')
		FROM upload_sessions u JOIN events e ON (e.tenant_id,e.partner_id,e.event_id)=(u.tenant_id,u.partner_id,u.changed_event_id) WHERE u.upload_id=$1 AND u.actor_id=$2`, id, t.Actor).
		Scan(&u.ID, &u.Actor, &u.Root, &u.StorageID, &u.Authority, &u.Target, &u.ExpectedSize, &u.ExpectedSHA, &u.Offset, &u.Chunks, &u.SegmentSize, &u.State, &u.FileID, &u.Revision, &u.EventID, &u.Modified, &u.ExpiresAt, &u.Expired, &u.EndedByExpiry, &u.Submission)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return u, nil
}

// ExpiredUploads lists this account's open tickets whose time is up, the
// longest expired first.
func (t *Transaction) ExpiredUploads(ctx context.Context, limit int) ([]string, error) {
	rows, err := t.Tx.Query(ctx, `SELECT upload_id::text FROM upload_sessions WHERE actor_id=$1 AND state='open' AND expires_at<=clock_timestamp() ORDER BY expires_at,upload_id LIMIT $2`, t.Actor, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// ExpireUpload ends a ticket whose time is up and says whether it did. It
// moves no bytes and publishes nothing, so it does not matter that the
// account's access may have changed since the ticket was opened.
func (t *Transaction) ExpireUpload(ctx context.Context, id string) (bool, error) {
	if err := t.UploadLock(ctx, id); err != nil {
		return false, err
	}
	u, err := t.uploadRow(ctx, id)
	if err != nil || !u.Expired {
		return false, err
	}
	next := *u
	next.State = "aborted"
	next.Revision++
	return true, t.SaveUpload(ctx, u, &next, "UploadExpired", nil)
}

// SubmissionUploads finds the open ticket of a form submission, if it has
// one, and says how many it has had in all.
func (t *Transaction) SubmissionUploads(ctx context.Context, submission string) (open string, all int, err error) {
	err = t.Tx.QueryRow(ctx, `SELECT coalesce(max(upload_id::text) FILTER (WHERE state='open'),''),count(*) FROM upload_sessions WHERE submission_id=$1 AND actor_id=$2`, submission, t.Actor).Scan(&open, &all)
	return open, all, err
}

func (t *Transaction) SaveUpload(ctx context.Context, old, u *UploadSession, kind string, chunk *UploadChunk) error {
	p := map[string]any{"namespace_root": u.Root, "storage_id": u.StorageID, "authority_revision": u.Authority, "target": u.Target, "expected_size": u.ExpectedSize, "expected_sha256": u.ExpectedSHA, "committed_offset": u.Offset, "chunk_count": u.Chunks, "state": u.State, "file_id": u.FileID, "revision": u.Revision, "protocol_session_id": t.Scope.SessionID}
	if u.SegmentSize > 0 {
		p["segment_size"] = u.SegmentSize
	}
	if u.DamagedPiece != nil {
		p["damaged_piece_offset"] = *u.DamagedPiece
	}
	if u.ExpiresAt != nil {
		p["expires_at_us"] = u.ExpiresAt.UnixMicro()
	}
	if u.Submission != "" {
		p["submission_id"] = u.Submission
	}
	if chunk != nil {
		p["chunk_object_id"] = chunk.ObjectID
		p["chunk_offset"] = chunk.Offset
		p["chunk_size"] = chunk.Size
		p["chunk_sha256"] = chunk.SHA256
	}
	event, err := t.Append(ctx, kind, u.ID, p)
	if err != nil {
		return err
	}
	u.EventID = event
	if old == nil {
		_, err = t.Tx.Exec(ctx, `INSERT INTO upload_sessions(tenant_id,partner_id,upload_id,actor_id,namespace_root,authority_revision,target,expected_size,expected_sha256,committed_offset,chunk_count,state,file_id,revision,changed_event_id,storage_id,segment_size,expires_at,submission_id) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,nullif($13,'')::uuid,$14,$15,$16,nullif($17::bigint,0),$18,nullif($19,'')::uuid)`, t.Scope.Tenant, t.Scope.Partner, u.ID, u.Actor, u.Root, u.Authority, u.Target, u.ExpectedSize, u.ExpectedSHA, u.Offset, u.Chunks, u.State, u.FileID, u.Revision, event, u.StorageID, u.SegmentSize, u.ExpiresAt, u.Submission)
	} else {
		var tag pgconn.CommandTag
		tag, err = t.Tx.Exec(ctx, `UPDATE upload_sessions SET committed_offset=$1,chunk_count=$2,state=$3,file_id=nullif($4,'')::uuid,revision=$5,changed_event_id=$6 WHERE upload_id=$7 AND actor_id=$8 AND revision=$9`, u.Offset, u.Chunks, u.State, u.FileID, u.Revision, event, u.ID, t.Actor, old.Revision)
		if err == nil && tag.RowsAffected() != 1 {
			err = ErrRevision
		}
	}
	if err != nil {
		return err
	}
	if chunk != nil {
		chunk.EventID = event
		_, err = t.Tx.Exec(ctx, `INSERT INTO upload_chunks VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`, t.Scope.Tenant, t.Scope.Partner, u.ID, t.Actor, chunk.Offset, chunk.ObjectID, chunk.Size, chunk.SHA256, event)
	}
	if err != nil {
		return err
	}
	// The transition that ends an upload also marks its pieces as spare, so
	// a crash right after it cannot leave them unaccounted for. A ticket
	// from before storage binding names no store to remove them from.
	if old != nil && u.State != "open" && u.Chunks > 0 && u.StorageID != "" && u.DamagedPiece == nil {
		if _, err = t.Tx.Exec(ctx, `INSERT INTO upload_piece_reclaims(tenant_id,partner_id,upload_id,actor_id,storage_id,piece_count,piece_bytes,state,started_event_id,started_at)
			SELECT u.tenant_id,u.partner_id,u.upload_id,u.actor_id,u.storage_id,u.chunk_count,(SELECT sum(c.size_bytes) FROM upload_chunks c WHERE c.upload_id=u.upload_id),'removing',e.event_id,e.happened_at
			FROM upload_sessions u JOIN events e ON (e.tenant_id,e.partner_id,e.event_id)=(u.tenant_id,u.partner_id,u.changed_event_id) WHERE u.upload_id=$1 AND u.actor_id=$2`, u.ID, t.Actor); err != nil {
			return err
		}
	}
	return t.Tx.QueryRow(ctx, `SELECT happened_at FROM events WHERE event_id=$1`, event).Scan(&u.Modified)
}
func (t *Transaction) UploadChunks(ctx context.Context, id string) ([]UploadChunk, error) {
	rows, err := t.Tx.Query(ctx, `SELECT start_offset,object_id::text,size_bytes,sha256,checkpoint_event_id::text FROM upload_chunks WHERE upload_id=$1 AND actor_id=$2 ORDER BY start_offset LIMIT 4097`, id, t.Actor)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	chunks := make([]UploadChunk, 0)
	for rows.Next() {
		var c UploadChunk
		if err = rows.Scan(&c.Offset, &c.ObjectID, &c.Size, &c.SHA256, &c.EventID); err != nil {
			return nil, err
		}
		chunks = append(chunks, c)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if len(chunks) > 4096 {
		return nil, ErrLimit
	}
	return chunks, nil
}

// UploadChunkAt returns the segment already stored at offset, or nil.
func (t *Transaction) UploadChunkAt(ctx context.Context, id string, offset int64) (*UploadChunk, error) {
	c := UploadChunk{Offset: offset}
	err := t.Tx.QueryRow(ctx, `SELECT object_id::text,size_bytes,sha256,checkpoint_event_id::text FROM upload_chunks WHERE upload_id=$1 AND actor_id=$2 AND start_offset=$3`, id, t.Actor, offset).Scan(&c.ObjectID, &c.Size, &c.SHA256, &c.EventID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

func (t *Transaction) ReplayUpload(ctx context.Context, key, meaning string) (json.RawMessage, error) {
	if !operationKey.MatchString(key) {
		return nil, ErrState
	}
	_, err := t.Tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, t.Scope.Tenant+":"+t.Scope.Partner+":"+t.Actor+":upload-key:"+key)
	if err != nil {
		return nil, err
	}
	var hash string
	var result json.RawMessage
	err = t.Tx.QueryRow(ctx, `SELECT request_hash,result FROM upload_receipts WHERE actor_id=$1 AND request_key=$2`, t.Actor, key).Scan(&hash, &result)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if hash != meaning {
		return nil, ErrConflict
	}
	return result, nil
}
func (t *Transaction) SaveUploadReceipt(ctx context.Context, key, meaning, id string, result any) error {
	data, err := json.Marshal(result)
	if err != nil {
		return err
	}
	if len(data) > 16<<10 {
		return ErrLimit
	}
	event, err := t.Append(ctx, "UploadCommandCompleted", id, map[string]any{"request_key": key, "request_hash": meaning, "result": result, "protocol_session_id": t.Scope.SessionID})
	if err != nil {
		return err
	}
	_, err = t.Tx.Exec(ctx, `INSERT INTO upload_receipts VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, t.Scope.Tenant, t.Scope.Partner, t.Actor, key, meaning, id, data, event)
	return err
}
func UploadMeaning(value any) string { data, _ := json.Marshal(value); return secure.Digest(data) }

// PendingUploadReclaims lists finished uploads of this account whose pieces
// are still to be removed from this storage, oldest first.
func (t *Transaction) PendingUploadReclaims(ctx context.Context, storageID string, limit int) ([]string, error) {
	rows, err := t.Tx.Query(ctx, `SELECT upload_id::text FROM upload_piece_reclaims WHERE actor_id=$1 AND storage_id=$2 AND state='removing' ORDER BY started_at,upload_id LIMIT $3`, t.Actor, storageID, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// UploadReclaimPieces names the stored pieces of one finished upload that
// are still to be removed from this storage. It returns nil when there is
// nothing to remove: the upload is open, held no pieces, belongs to other
// storage, or its pieces are already recorded as removed.
func (t *Transaction) UploadReclaimPieces(ctx context.Context, id, storageID string) ([]string, error) {
	if !ValidID(id) {
		return nil, ErrNotFound
	}
	rows, err := t.Tx.Query(ctx, `SELECT c.object_id::text FROM upload_piece_reclaims r JOIN upload_chunks c ON (c.tenant_id,c.partner_id,c.upload_id)=(r.tenant_id,r.partner_id,r.upload_id)
		WHERE r.upload_id=$1 AND r.actor_id=$2 AND r.storage_id=$3 AND r.state='removing' ORDER BY c.start_offset LIMIT 4097`, id, t.Actor, storageID)
	if err != nil {
		return nil, err
	}
	objects, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(objects) == 0 {
		return nil, err
	}
	if len(objects) > 4096 {
		return nil, ErrLimit
	}
	return objects, nil
}

// FinishUploadReclaim records that every piece of one finished upload is
// gone. Two processes may both remove the same pieces; only the first
// records it, and the second changes nothing.
func (t *Transaction) FinishUploadReclaim(ctx context.Context, id string) error {
	var storage string
	var count int
	var size int64
	err := t.Tx.QueryRow(ctx, `SELECT storage_id,piece_count,piece_bytes FROM upload_piece_reclaims WHERE upload_id=$1 AND actor_id=$2 AND state='removing' FOR UPDATE`, id, t.Actor).Scan(&storage, &count, &size)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	event, err := t.Append(ctx, "UploadPiecesReclaimed", id, map[string]any{"storage_id": storage, "piece_count": count, "piece_bytes": size})
	if err != nil {
		return err
	}
	tag, err := t.Tx.Exec(ctx, `UPDATE upload_piece_reclaims r SET state='removed',finished_event_id=e.event_id,finished_at=e.happened_at FROM events e
		WHERE r.upload_id=$1 AND r.actor_id=$2 AND r.state='removing' AND (e.tenant_id,e.partner_id,e.event_id)=(r.tenant_id,r.partner_id,$3::uuid)`, id, t.Actor, event)
	if err == nil && tag.RowsAffected() != 1 {
		err = ErrRevision
	}
	return err
}
