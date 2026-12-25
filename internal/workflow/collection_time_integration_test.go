//go:build integration && sshpeer && (linux || darwin)

package workflow

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"
)

// A partner's file arrives over a slow line. The time to begin is short; the
// time for the files depends on their size. Inside an HTTPS request it cannot
// be extended, and then the collection says why it did not work.
func TestACollectionHasTheTimeThatItsFilesNeed(t *testing.T) {
	previous := collectionBegin
	collectionBegin = 8 * time.Second
	t.Cleanup(func() { collectionBegin = previous })
	w := newWorkerFixture(t)
	f := w.fixture
	f.ctx = w.ctx
	producer := newStockSFTPPeer(t, f, true)
	line := newFarLine(t, "127.0.0.1:"+producer.port, 0, 96<<10)
	registered, err := f.s.RegisterConnection(w.ctx, w.scope, "slow-source", ConnectionRequest{Address: line.address, User: producer.user, Directory: producer.directory,
		HostPublicFile: filepath.Join(filepath.Dir(producer.client), "host.pub"), KeyFile: producer.client, KeyPublicFile: producer.client + ".pub"})
	var connection ConnectionView
	if err != nil || json.Unmarshal(registered.Resource, &connection) != nil {
		t.Fatal(err)
	}
	f.s.Custody.MaxFile, f.s.Custody.MaxStored = 4<<20, 64<<20
	source := collectionTestSource()
	source.Directory, source.MaxFile, source.MaxTotal = "/", 4<<20, 4<<20
	source.Connection = Reference{ID: connection.ID, Version: connection.Version, Hash: connection.Hash}
	d := f.approved(t, Definition{Schema: 1, Name: "Slow settlement", Steps: []Step{}, Source: &source})
	body := bytes.Repeat([]byte("0123456789abcdef"), 3<<15) // a megabyte and a half: sixteen seconds
	publishStockSFTPCollection(t, producer.directory, source.Manifest, body)
	job, _ := startCollection(t, f, CollectionSelection{Workflow: Reference{ID: d.ID, Version: d.Version, Hash: d.Hash}, Timeout: 600, Authority: 1}, "slow-start")
	work := func(key string) (*CollectionView, time.Duration) {
		t.Helper()
		began := time.Now()
		if _, err := f.s.WorkCollection(w.ctx, w.scope, job.ID, key, CollectionWorkRequest{Hash: job.Hash}); err != nil {
			t.Fatal(key, err)
		}
		v, err := f.s.CollectionStatus(w.ctx, w.scope, job.ID)
		if err != nil {
			t.Fatal(err)
		}
		return v, time.Since(began)
	}
	f.s.Limit = func(int64) time.Duration { return 6 * time.Second }
	if v, took := work("inside-a-request"); v.Job.State != "retry" || v.Job.Reason != "source_too_slow" || took > 15*time.Second {
		t.Fatalf("after %s: %s %s", took, v.Job.State, v.Job.Reason)
	}
	f.s.Limit = nil
	time.Sleep(3 * time.Second) // its pause after the first attempt
	v, took := work("by-a-worker")
	if v.Job.State != "captured" || len(v.Inputs) != 1 || took < 10*time.Second {
		t.Fatalf("after %s: %s %s", took, v.Job.State, v.Job.Reason)
	}
	t.Logf("%d KiB in %s on a line of 96 KiB a second", len(body)>>10, took.Round(time.Second))
}
