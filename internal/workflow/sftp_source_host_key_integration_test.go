//go:build integration

package workflow

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/egress"
	"github.com/ctlplne/freightctl/internal/store"
)

// A partner's SFTP server that shows a host key other than the one pinned
// for it gets no credential and no read, and the collection says why:
// source_host_key_changed, not source_connection_unavailable, which reads
// like a network fault to wait out. A scheduled arrival's probe says the
// same and looks again at the next poll, and Attention ends each entry with that
// reason at once, as it does for deliveries. The server is stock OpenSSH; its log proves nobody signed in.
func TestStockSFTPSourceNamesAChangedHostKey(t *testing.T) {
	f := setup(t)
	producer := newStockSFTPPeer(t, f, true)
	// The connection pins another key, as if the partner's server had been
	// rebuilt (or something else answered at its address).
	other := filepath.Join(t.TempDir(), "other-host")
	mixedReceiverCommand(t, f, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", other)
	sourceRefusedFor(t, f, producer, "source_host_key_changed", ConnectionRequest{Address: "127.0.0.1:" + producer.port, User: producer.user,
		Directory: producer.directory, HostPublicFile: other + ".pub", KeyFile: producer.client, KeyPublicFile: producer.client + ".pub"})
}

// A source outside the operator's network rules, or whose name has no
// address, is not contacted, and the collection and the arrival say which of
// the two it was. This installation has the standard rules, which know no
// private network.
func TestSourceOutsideTheNetworkRulesIsNamed(t *testing.T) {
	for address, reason := range map[string]string{"10.255.255.1:22": "network_not_allowed", "nobody.invalid:22": "source_name_unknown"} {
		t.Run(reason, func(t *testing.T) {
			f := setup(t)
			producer := newStockSFTPPeer(t, f, true)
			sourceRefusedFor(t, f, producer, reason, ConnectionRequest{Address: address, User: producer.user,
				Directory: producer.directory, HostPublicFile: filepath.Join(filepath.Dir(producer.client), "host.pub"), KeyFile: producer.client, KeyPublicFile: producer.client + ".pub"})
		})
	}
}

// sourceRefusedFor registers the source and shows that a collection from it
// and a scheduled arrival's probe of it both end with this reason, without
// signing in to the stock server.
func sourceRefusedFor(t *testing.T, f *fixture, producer *mixedStockReceiver, reason string, request ConnectionRequest) {
	t.Helper()
	registered, err := f.s.RegisterConnection(f.ctx, f.scope, "stock-sftp-source-refused", request)
	var pinned ConnectionView
	if err != nil || json.Unmarshal(registered.Resource, &pinned) != nil {
		t.Fatal("register the source", err)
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
		job, _ := startCollection(t, f, selection, "refused-start")
		if _, err := f.s.WorkCollection(f.ctx, f.scope, job.ID, "refused-worker", CollectionWorkRequest{Hash: job.Hash}); err != nil {
			t.Fatal(err)
		}
		v, err := f.s.CollectionStatus(f.ctx, f.scope, job.ID)
		if err != nil || v.Job.State != "retry" || v.Job.Reason != reason || v.Job.Attempts != 1 || len(v.Inputs) != 0 {
			t.Fatalf("a collection from this source, want %s: %+v %v", reason, v, err)
		}
		if producer.sessions(t) != 0 {
			t.Fatal("the collector signed in, yet it said ", reason)
		}
		s := section("collection_missing")
		if len(s.Items) != 1 || s.Items[0].ResourceID != job.ID || s.Items[0].Detail != "deadline_soon after 1 attempt(s): "+reason {
			t.Fatalf("Attention for the collection: %+v", s)
		}
	})

	t.Run("arrival", func(t *testing.T) {
		x, due := scheduledCollectionFor(t, f, pinned)
		x.Deadline, x.Arrival = 200, &ScheduleArrivalSelection{LateAfter: 100, Deadline: 150, Poll: 1} // not late yet
		schedule := saveSchedule(t, f, x, "", 0, "refused-arrival")
		waitSchedule(t, f, due)
		_, tick := tickSchedule(t, f, schedule, "refused-due")
		if len(tick.Occurrences) != 1 {
			t.Fatalf("tick: %+v", tick)
		}
		id := tick.Occurrences[0].ID
		status, err := f.s.ScheduleArrivalStatus(f.ctx, f.scope, id)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = f.s.ProbeScheduleArrival(f.ctx, f.scope, id, "refused-probe", CollectionWorkRequest{Hash: status.Arrival.Hash}); err != nil {
			t.Fatal(err)
		}
		v, err := f.s.ScheduleArrivalStatus(f.ctx, f.scope, id)
		if err != nil || v.Arrival.State != "waiting" || v.Arrival.Reason != reason || v.Arrival.Probes != 1 {
			t.Fatalf("an arrival probe of this source, want %s: %+v %v", reason, v, err)
		}
		if producer.sessions(t) != 0 {
			t.Fatal("the probe signed in, yet it said ", reason)
		}
		s := section("arrival_missing")
		if len(s.Items) != 1 || s.Items[0].ResourceID != id || s.Items[0].Detail != "trying after 1 probe(s): "+reason {
			t.Fatalf("Attention for the arrival: %+v", s)
		}
	})
}

// A WebDAV or Graph source connects when it is read. It is refused before
// that, when the collection opens it, so the reason is the network's and not
// that the manifest could not be read.
func TestSourcesThatConnectLateAreRefusedWhenOpened(t *testing.T) {
	f := setup(t)
	graph := &delivery.GraphCollectionSource{Schema: 1, Destination: secure.GraphDriveDestination{TokenAddress: "127.0.0.1:443", Address: "127.0.0.1:443", ContentAddress: "10.255.255.1:443"}}
	for kind, source := range map[string]*ConnectionDefinition{
		"webdav.collect":  {Schema: 4, Directory: "/inbox", DAV: &delivery.DAVCollectionSource{Schema: 1, Destination: secure.HTTPSReadDestination{Address: "10.255.255.1:443"}}},
		"msgraph.collect": {Schema: 5, Directory: "/inbox", GraphDrive: graph},
	} {
		peer, err := f.s.openSource(f.ctx, f.scope.Tenant, source, kind, func() error { t.Error(kind, "got as far as its authority"); return nil })
		if !errors.Is(err, egress.ErrNotAllowed) || peer != nil {
			t.Errorf("%s: %v", kind, err)
		}
	}
}
