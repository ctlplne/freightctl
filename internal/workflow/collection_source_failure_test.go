package workflow

import (
	"context"
	"errors"
	"io"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/egress"
	"github.com/ctlplne/freightctl/internal/egress/egresstest"
)

// lazyPeer connects for each read, as WebDAV and Graph sources do.
type lazyPeer struct{ reads int }

func (p *lazyPeer) Close() error { return nil }
func (p *lazyPeer) ReadManifest(ctx context.Context, _ string, _ func() error) ([]byte, error) {
	p.reads++
	return nil, egress.Check(ctx, "127.0.0.1:443")
}
func (p *lazyPeer) CopyVerified(ctx context.Context, _ string, _ int64, _ string, _ io.Writer, _ func() error) error {
	p.reads++
	return egress.Check(ctx, "127.0.0.1:443")
}

// The rules come with every read, not only with the opening, and as they are
// at that moment.
func TestEachReadOfASourceAsksForTheRules(t *testing.T) {
	closed, _ := egress.New(nil)
	unreadable := errors.New("the rules cannot be read")
	peer := &lazyPeer{}
	var now func(context.Context) (context.Context, error)
	source := &peerUnderRules{peer, func(ctx context.Context) (context.Context, error) { return now(ctx) }}
	both := func() [2]error {
		_, manifest := source.ReadManifest(t.Context(), "batch.ready.json", nil)
		return [2]error{manifest, source.CopyVerified(t.Context(), "orders.csv", 1, "", io.Discard, nil)}
	}
	for _, step := range []struct {
		rules func(context.Context) (context.Context, error)
		want  error
		reads int
	}{
		{func(ctx context.Context) (context.Context, error) { return egresstest.Here(ctx), nil }, nil, 2},
		{func(ctx context.Context) (context.Context, error) {
			return egress.For(ctx, closed, "11111111-1111-4111-8111-111111111111"), nil
		}, egress.ErrNotAllowed, 4},
		{func(context.Context) (context.Context, error) { return nil, unreadable }, unreadable, 4},
	} {
		now = step.rules
		for _, err := range both() {
			if !errors.Is(err, step.want) {
				t.Errorf("a read: %v, want %v", err, step.want)
			}
		}
		if peer.reads != step.reads {
			t.Errorf("%d reads, want %d", peer.reads, step.reads)
		}
	}
}

// Whatever the protocol of a source, each server it needs is asked about
// first, and the collection says in the same words why it was not read.
func TestEveryKindOfSourceAsksWhereItMayGo(t *testing.T) {
	ctx := egresstest.Here(t.Context())
	const here, private, nobody = "127.0.0.1:443", "10.20.1.1:443", "nobody.invalid:443"
	graph := func(token, api, content string) ConnectionDefinition {
		return ConnectionDefinition{Schema: 5, GraphDrive: &delivery.GraphCollectionSource{Schema: 1, Destination: secure.GraphDriveDestination{TokenAddress: token, Address: api, ContentAddress: content}}}
	}
	kinds := map[string]func(address string) ConnectionDefinition{
		"sftp.collect": func(a string) ConnectionDefinition {
			return ConnectionDefinition{Schema: 1, Destination: secure.SSHDestination{Address: a}}
		},
		"ftps.collect": func(a string) ConnectionDefinition {
			d := ftpsConnectionContract()
			d.FTPS.Destination.Address = a
			return d
		},
		"webdav.collect": func(a string) ConnectionDefinition {
			return ConnectionDefinition{Schema: 4, DAV: &delivery.DAVCollectionSource{Schema: 1, Destination: secure.HTTPSReadDestination{Address: a}}}
		},
		"msgraph.collect, sign-in": func(a string) ConnectionDefinition { return graph(a, here, here) },
		"msgraph.collect, drive":   func(a string) ConnectionDefinition { return graph(here, a, here) },
		"msgraph.collect, files":   func(a string) ConnectionDefinition { return graph(here, here, a) },
	}
	for kind, at := range kinds {
		for address, want := range map[string]error{here: nil, private: egress.ErrNotAllowed, nobody: egress.ErrName} {
			d := at(address)
			err := sourceReachable(ctx, &d)
			if !errors.Is(err, want) {
				t.Errorf("%s at %s: %v, want %v", kind, address, err, want)
			}
			reason := map[error]string{nil: "source_connection_unavailable", egress.ErrNotAllowed: "network_not_allowed", egress.ErrName: "source_name_unknown"}[want]
			if got := sourceOpenReason(err, "source_connection_unavailable"); got != reason {
				t.Errorf("%s at %s says %s, want %s", kind, address, got, reason)
			}
		}
	}
	local, _ := localConnectionContract(t)
	if err := sourceReachable(ctx, &local); err != nil {
		t.Error("a folder on this machine:", err)
	}
}

func TestRefusedCollectionSourceDoesNotReturnACleanupHandleOrPanic(t *testing.T) {
	local, _ := localConnectionContract(t)
	ftps := ftpsConnectionContract()
	for _, c := range []struct {
		kind       string
		definition ConnectionDefinition
	}{
		{"sftp.collect", ConnectionDefinition{Schema: 1, Directory: "/"}},
		{"ftps.collect", ftps},
		{"local.collect", local},
	} {
		t.Run(c.kind, func(t *testing.T) {
			denied := errors.New("synthetic current collection authority refused")
			calls := 0
			peer, err := openCollectionSourcePeer(t.Context(), &c.definition, c.kind, func() error { calls++; return denied })
			if err == nil || calls != 1 {
				t.Fatal("refused source acquired a reader or bypassed current authority", err, calls)
			}
			// Exercise the worker's actual deferred interface cleanup. A typed nil
			// pointer inside this interface is not a usable or closable reader.
			var panicValue any
			func() {
				defer func() { panicValue = recover() }()
				if peer != nil {
					_ = peer.Close()
				}
			}()
			if peer != nil || panicValue != nil {
				t.Fatal("refused source exposed a cleanup handle;cleanup panic", panicValue != nil)
			}
		})
	}
}
