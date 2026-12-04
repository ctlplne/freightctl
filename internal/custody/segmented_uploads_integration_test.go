//go:build integration

package custody_test

import (
	"bytes"
	"errors"
	"io"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
)

func TestSegmentedUploadTakesAlignedSegmentsInAnyOrderAndAcceptsOnce(t *testing.T) {
	f := setup(t)
	const seg = 128 << 10
	data := make([]byte, 2*seg+74<<10)
	secure.FillRandom(data)
	digest := secure.Digest(data)
	segment := int64(seg)
	created, err := f.service.CreateUpload(f.ctx, f.a, "segmented-create", custody.CreateUpload{Path: "/segmented.bin", Size: int64(len(data)), SHA256: digest, SegmentSize: &segment})
	if err != nil {
		t.Fatal(err)
	}
	id := created.Upload.ID
	if created.Upload.SegmentSize != seg || created.Upload.SFTPPath != "" || created.Upload.FTPSPath != "" {
		t.Fatal("segmented session must say so and offer no contiguous protocol path", created.Upload)
	}
	part := func(off int64) []byte { return data[off:min(off+seg, int64(len(data)))] }
	put := func(key string, off int64, body []byte) (*custody.UploadResult, error) {
		return f.service.AppendUpload(f.ctx, f.a, id, key, off, int64(len(body)), secure.Digest(body), bytes.NewReader(body))
	}
	// The last, short segment arrives first.
	last, err := put("seg-last", 2*seg, part(2*seg))
	if err != nil || last.Upload.Offset != 74<<10 || last.Upload.Chunks != 1 {
		t.Fatal("out-of-order segment", err)
	}
	if _, err = put("seg-first", 0, part(0)); err != nil {
		t.Fatal(err)
	}
	status, err := f.service.UploadStatus(f.ctx, f.a, id)
	if err != nil || status.Offset != seg+74<<10 || len(status.Received) != 2 ||
		status.Received[0] != (custody.ByteRange{Start: 0, End: seg}) || status.Received[1] != (custody.ByteRange{Start: 2 * seg, End: int64(len(data))}) {
		t.Fatal("received ranges must name exactly the held spans", status, err)
	}
	if _, err = f.service.CompleteUpload(f.ctx, f.a, id, "early-complete"); !errors.Is(err, store.ErrRevision) {
		t.Fatal("a session with a gap must not complete", err)
	}
	// The same bytes again under a new key change nothing.
	again, err := put("seg-first-again", 0, part(0))
	if err != nil || again.Upload.Revision != status.Revision || again.Upload.Offset != status.Offset {
		t.Fatal("a duplicate segment must not move the session", err)
	}
	other := bytes.Clone(part(0))
	other[7] ^= 1
	if _, err = put("seg-first-other", 0, other); !errors.Is(err, store.ErrConflict) {
		t.Fatal("different bytes for a held segment must be a conflict, never a replacement", err)
	}
	for name, try := range map[string]func() error{
		"misaligned": func() error { _, err := put("bad-1", 64<<10, data[64<<10:64<<10+seg]); return err },
		"short":      func() error { _, err := put("bad-2", seg, data[seg:seg+64<<10]); return err },
		"long-tail":  func() error { _, err := put("bad-3", 2*seg, data[seg:]); return err },
		"past-end":   func() error { _, err := put("bad-4", 3*seg, data[:64<<10]); return err },
	} {
		if err := try(); !errors.Is(err, custody.ErrInput) {
			t.Fatalf("%s segment accepted: %v", name, err)
		}
	}
	if _, err = f.service.OpenUploadWriter(f.ctx, f.a, id, custody.WriteOptions{}); !errors.Is(err, store.ErrState) {
		t.Fatal("SFTP/FTPS must not append a contiguous stream to a segmented session", err)
	}
	if _, err = f.service.AppendUploadAtCurrentOffset(f.ctx, f.a, id, "tus-like", 0, seg, secure.Digest(part(0)), bytes.NewReader(part(0))); !errors.Is(err, store.ErrRevision) {
		t.Fatal("a strict-offset (tus) append must not touch a segmented session", err)
	}
	if _, err = f.service.StatPath(f.ctx, f.a, "/segmented.bin"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("segments must not publish anything", err)
	}
	if _, err = put("seg-middle", seg, part(seg)); err != nil {
		t.Fatal(err)
	}
	done, err := f.service.CompleteUpload(f.ctx, f.a, id, "complete")
	if err != nil || done.File == nil || done.File.SHA256 != digest || done.File.Size != int64(len(data)) {
		t.Fatal("complete", err)
	}
	_, stream, err := f.service.Download(f.ctx, f.a, done.File.ID)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(stream)
	stream.Close()
	if err != nil || !bytes.Equal(got, data) {
		t.Fatal("accepted bytes differ from the segments' file")
	}
	if _, err = put("seg-after", 0, part(0)); !errors.Is(err, store.ErrState) {
		t.Fatal("a completed session takes no more segments", err)
	}
	for _, bad := range []int64{0, 1000, 65536 + 1, 9 << 20} {
		size := bad
		if _, err = f.service.CreateUpload(f.ctx, f.a, "bad-seg-"+secure.NewID()[:8], custody.CreateUpload{Path: "/bad.bin", Size: 1, SHA256: digest, SegmentSize: &size}); !errors.Is(err, custody.ErrInput) {
			t.Fatalf("segment size %d accepted: %v", bad, err)
		}
	}
}

func TestSegmentedUploadDatabaseRefusesForgedSegmentsAndCounters(t *testing.T) {
	f := setup(t)
	const seg = 64 << 10
	segment := int64(seg)
	data := bytes.Repeat([]byte("s"), 3*seg)
	created, err := f.service.CreateUpload(f.ctx, f.a, "forge-create", custody.CreateUpload{Path: "/forge.bin", Size: int64(len(data)), SHA256: secure.Digest(data), SegmentSize: &segment})
	if err != nil {
		t.Fatal(err)
	}
	id := created.Upload.ID
	forge := func(name string, change func(next *store.UploadSession, chunk *store.UploadChunk) *store.UploadChunk) {
		t.Helper()
		tx, err := f.db.Begin(f.ctx, f.a)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(f.ctx)
		u, err := tx.Upload(f.ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		next := *u
		next.Revision++
		next.Chunks++
		chunk := change(&next, &store.UploadChunk{Offset: 0, Size: seg, SHA256: secure.Digest(data[:seg]), ObjectID: secure.NewID()})
		err = tx.SaveUpload(f.ctx, u, &next, "UploadCheckpointed", chunk)
		if err == nil {
			err = tx.Tx.Commit(f.ctx)
		}
		if err == nil {
			t.Fatalf("%s: database accepted a forged segment", name)
		}
		sqlState(t, err, "23514")
	}
	forge("misaligned offset", func(n *store.UploadSession, c *store.UploadChunk) *store.UploadChunk {
		c.Offset = seg / 2
		n.Offset += c.Size
		return c
	})
	forge("short segment", func(n *store.UploadSession, c *store.UploadChunk) *store.UploadChunk {
		c.Size = seg / 2
		n.Offset += c.Size
		return c
	})
	forge("counter claims more than the segment", func(n *store.UploadSession, c *store.UploadChunk) *store.UploadChunk {
		n.Offset += c.Size + seg
		return c
	})
	forge("checkpoint without a segment", func(n *store.UploadSession, c *store.UploadChunk) *store.UploadChunk {
		n.Offset += c.Size
		return nil
	})
	forge("segment past the end", func(n *store.UploadSession, c *store.UploadChunk) *store.UploadChunk {
		c.Offset = 3 * seg
		n.Offset += c.Size
		return c
	})
	tx, err := f.db.Begin(f.ctx, f.a)
	if err != nil {
		t.Fatal(err)
	}
	_, err = tx.Tx.Exec(f.ctx, `UPDATE upload_sessions SET segment_size=131072 WHERE upload_id=$1`, id)
	tx.Tx.Rollback(f.ctx)
	sqlState(t, err, "23514")
	status, err := f.service.UploadStatus(f.ctx, f.a, id)
	if err != nil || status.Offset != 0 || status.Chunks != 0 || status.Revision != created.Upload.Revision {
		t.Fatal("refused forgeries must leave the session untouched", status, err)
	}
}
