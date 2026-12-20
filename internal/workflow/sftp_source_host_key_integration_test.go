//go:build integration

package workflow

import (
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/store"
)

// A partner's SFTP server that shows a host key other than the one pinned
// for it gets no credential and no read, and the collection says why:
// source_host_key_changed, not source_connection_unavailable, which reads
// like a network fault to wait out. A scheduled arrival's probe says the
// same, and Attention ends each entry with that reason, as it does for
// deliveries. The server is stock OpenSSH; its log proves nobody signed in.
func TestStockSFTPSourceNamesAChangedHostKey(t *testing.T) {
	f := setup(t)
	producer := newStockSFTPPeer(t, f, true)
	// The connection pins another key, as if the partner's server had been
	// rebuilt (or something else answered at its address).
	other := filepath.Join(t.TempDir(), "other-host")
	mixedReceiverCommand(t, f, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", other)
	registered, err := f.s.RegisterConnection(f.ctx, f.scope, "stock-sftp-source-other-key", ConnectionRequest{Address: "127.0.0.1:" + producer.port, User: producer.user,
		Directory: producer.directory, HostPublicFile: other + ".pub", KeyFile: producer.client, KeyPublicFile: producer.client + ".pub"})
	var pinned ConnectionView
	if err != nil || json.Unmarshal(registered.Resource, &pinned) != nil {
		t.Fatal("register the source pinned to another key", err)
	}
	section := func(kind string) store.AttentionSection {
		t.Helper()
		a, err := f.s.Custody.DB.Attention(f.ctx, f.scope, 2*time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range a.Sections {
			if s.Kind == kind {
				return s
			}
		}
		t.Fatalf("no %s section: %+v", kind, a.Sections)
		return store.AttentionSection{}
	}

	t.Run("collection", func(t *testing.T) {
		source, selection := prepareCollectionTest(t, f, pinned, false, false)
		publishStockSFTPCollection(t, producer.directory, source.Manifest, []byte("abc"))
		job, _ := startCollection(t, f, selection, "other-key-start")
		if _, err := f.s.WorkCollection(f.ctx, f.scope, job.ID, "other-key-worker", CollectionWorkRequest{Hash: job.Hash}); err != nil {
			t.Fatal(err)
		}
		v, err := f.s.CollectionStatus(f.ctx, f.scope, job.ID)
		if err != nil || v.Job.State != "retry" || v.Job.Reason != "source_host_key_changed" || v.Job.Attempts != 1 || len(v.Inputs) != 0 {
			t.Fatalf("a collection from a server with another key: %+v %v", v, err)
		}
		if producer.sessions(t) != 0 {
			t.Fatal("the collector signed in to a server with another host key")
		}
		s := section("collection_missing")
		if len(s.Items) != 1 || s.Items[0].ResourceID != job.ID || s.Items[0].Detail != "deadline_soon after 1 attempt(s): source_host_key_changed" {
			t.Fatalf("Attention for the collection: %+v", s)
		}
	})

	t.Run("arrival", func(t *testing.T) {
		x, due := scheduledCollectionFor(t, f, pinned)
		schedule := saveSchedule(t, f, x, "", 0, "other-key-arrival")
		waitSchedule(t, f, due)
		_, tick := tickSchedule(t, f, schedule, "other-key-due")
		if len(tick.Occurrences) != 1 {
			t.Fatalf("tick: %+v", tick)
		}
		id := tick.Occurrences[0].ID
		status, err := f.s.ScheduleArrivalStatus(f.ctx, f.scope, id)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = f.s.ProbeScheduleArrival(f.ctx, f.scope, id, "other-key-probe", CollectionWorkRequest{Hash: status.Arrival.Hash}); err != nil {
			t.Fatal(err)
		}
		v, err := f.s.ScheduleArrivalStatus(f.ctx, f.scope, id)
		if err != nil || v.Arrival.State != "attention" || v.Arrival.Reason != "source_host_key_changed" || v.Arrival.Probes != 1 {
			t.Fatalf("an arrival probe of a server with another key: %+v %v", v, err)
		}
		if producer.sessions(t) != 0 {
			t.Fatal("the probe signed in to a server with another host key")
		}
		s := section("arrival_missing")
		if len(s.Items) != 1 || s.Items[0].ResourceID != id || s.Items[0].Detail != "attention after 1 probe(s): source_host_key_changed" {
			t.Fatalf("Attention for the arrival: %+v", s)
		}
	})
}
