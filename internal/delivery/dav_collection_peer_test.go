package delivery

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/tracecontext"
)

type davReadStandIn struct {
	response *secure.HTTPSReadResponse
	paths    []string
	traces   []string
}

func (s *davReadStandIn) Get(ctx context.Context, target string) (*secure.HTTPSReadResponse, error) {
	s.paths = append(s.paths, target)
	s.traces = append(s.traces, secure.TraceparentFrom(ctx))
	return s.response, nil
}
func (*davReadStandIn) Close() error { return nil }

func davReadFixture(data []byte, length int64) (*DAVCollectionPeer, *davReadStandIn) {
	r := &davReadStandIn{response: &secure.HTTPSReadResponse{StatusCode: 200, ContentLength: length, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(data))}}
	return &DAVCollectionPeer{client: r, directory: "/reviewed/inbox"}, r
}

func TestDAVCollectionReadsOnlyExactReviewedPrivateStagingInputs(t *testing.T) {
	check := func() error { return nil }
	manifest := []byte(`{"schema_version":1,"files":[]}`)
	p, peer := davReadFixture(manifest, int64(len(manifest)))
	actual, err := p.ReadManifest(t.Context(), "batch.ready.json", check)
	if err != nil || !bytes.Equal(actual, manifest) || len(peer.paths) != 1 || peer.paths[0] != "/reviewed/inbox/batch.ready.json" {
		t.Fatal("reviewed DAV manifest path or exact bytes changed", err)
	}
	data := bytes.Repeat([]byte("source stays untouched\n"), 4000)
	p, peer = davReadFixture(data, int64(len(data)))
	var staging bytes.Buffer
	if err = p.CopyVerified(t.Context(), "input.dat", int64(len(data)), secure.Digest(data), &staging, check); err != nil || !bytes.Equal(staging.Bytes(), data) || len(peer.paths) != 1 || peer.paths[0] != "/reviewed/inbox/input.dat" {
		t.Fatal("exact DAV read failed or selected another source", err)
	}
	for _, name := range []string{"../input.dat", "input/name", "https://outside.invalid/data", "input?other", "input#fragment"} {
		p, peer = davReadFixture(data, int64(len(data)))
		if err = p.CopyVerified(t.Context(), name, int64(len(data)), secure.Digest(data), &staging, check); err == nil || len(peer.paths) != 0 {
			t.Fatal("producer name redirected a source read")
		}
	}
}

func TestDAVCollectionRefusesRedirectPartialEncodedAndChangedSources(t *testing.T) {
	data := []byte("exact source")
	check := func() error { return nil }
	for _, change := range []func(*secure.HTTPSReadResponse){
		func(r *secure.HTTPSReadResponse) {
			r.StatusCode = 302
			r.Header.Set("Location", "https://outside.invalid/")
		},
		func(r *secure.HTTPSReadResponse) { r.StatusCode = 206 },
		func(r *secure.HTTPSReadResponse) { r.Header.Set("Content-Range", "bytes 0-11/12") },
		func(r *secure.HTTPSReadResponse) { r.Header.Set("Content-Encoding", "gzip") },
		func(r *secure.HTTPSReadResponse) { r.ContentLength++ },
	} {
		p, peer := davReadFixture(data, int64(len(data)))
		change(peer.response)
		var staging bytes.Buffer
		if err := p.CopyVerified(t.Context(), "input.dat", int64(len(data)), secure.Digest(data), &staging, check); err == nil || staging.Len() != 0 {
			t.Fatal("non-exact response entered staging")
		}
	}
	for _, body := range [][]byte{data[:len(data)-1], append(append([]byte{}, data...), 'x'), bytes.Repeat([]byte("x"), len(data))} {
		p, _ := davReadFixture(body, -1)
		var staging bytes.Buffer
		if err := p.CopyVerified(t.Context(), "input.dat", int64(len(data)), secure.Digest(data), &staging, check); err == nil {
			t.Fatal("truncated,extended or digest-mismatched stream was accepted")
		}
	}
	p, _ := davReadFixture(bytes.Repeat([]byte("x"), (32<<10)+1), -1)
	if data, err := p.ReadManifest(t.Context(), "batch.ready.json", check); err == nil || data != nil {
		t.Fatal("oversized manifest escaped its original metadata bound")
	}
}

type davWithdrawOnRead struct {
	reader io.Reader
	deny   *bool
}

func (r davWithdrawOnRead) Read(data []byte) (int, error) {
	n, err := r.reader.Read(data)
	*r.deny = true
	return n, err
}
func (davWithdrawOnRead) Close() error { return nil }

func TestDAVCollectionRechecksAuthorityBeforeEachStagingWrite(t *testing.T) {
	data := []byte("not authorized for local staging after withdrawal")
	p, peer := davReadFixture(data, int64(len(data)))
	deny := false
	peer.response.Body = davWithdrawOnRead{reader: strings.NewReader(string(data)), deny: &deny}
	withdrawn := errors.New("stand-in authority withdrawn")
	var staging bytes.Buffer
	err := p.CopyVerified(t.Context(), "input.dat", int64(len(data)), secure.Digest(data), &staging, func() error {
		if deny {
			return withdrawn
		}
		return nil
	})
	if !errors.Is(err, withdrawn) || staging.Len() != 0 {
		t.Fatal("a read completed after withdrawal and still entered local staging")
	}
}

// Every read of one opened collection carries the same traceparent: a child
// of the work request's span when there is one, else a fresh trace.
func TestDAVCollectionReadsShareOneOutboundTrace(t *testing.T) {
	check := func() error { return nil }
	manifest := []byte(`{"schema_version":1,"files":[]}`)
	for _, parent := range []*tracecontext.Span{nil, {TraceID: "4bf92f3577b34da6a3ce929d0e0e4736", SpanID: "00f067aa0ba902b7", Sampled: true}} {
		ctx := t.Context()
		var recorded []tracecontext.Finished
		if parent != nil {
			ctx = tracecontext.WithRecorder(tracecontext.With(ctx, *parent), func(f tracecontext.Finished) { recorded = append(recorded, f) })
		}
		stand := &davReadStandIn{}
		p := newDAVCollectionPeer(ctx, stand, "/reviewed/inbox")
		for i := 0; i < 2; i++ {
			stand.response = &secure.HTTPSReadResponse{StatusCode: 200, ContentLength: int64(len(manifest)), Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(manifest))}
			if _, err := p.ReadManifest(t.Context(), "batch.ready.json", check); err != nil {
				t.Fatal(err)
			}
		}
		trace, span, _, ok := tracecontext.Parse(stand.traces[0])
		if len(stand.traces) != 2 || !ok || stand.traces[1] != stand.traces[0] {
			t.Fatalf("reads did not share one valid traceparent: %q", stand.traces)
		}
		if parent != nil && (trace != parent.TraceID || span == parent.SpanID || !strings.HasSuffix(stand.traces[0], "-01")) {
			t.Fatalf("collection read is not a child of the work request: %q", stand.traces[0])
		}
		if parent == nil && trace == "4bf92f3577b34da6a3ce929d0e0e4736" {
			t.Fatal("fresh collection reused a trace")
		}
		// A failed read marks the collection's span failed when it closes.
		// (A 404 ready manifest is "not published yet", not a failure.)
		stand.response = &secure.HTTPSReadResponse{StatusCode: 500, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(nil))}
		if _, err := p.ReadManifest(t.Context(), "batch.ready.json", check); err == nil {
			t.Fatal("500 accepted")
		}
		p.Close()
		if parent != nil && (len(recorded) != 1 || recorded[0].Name != tracecontext.CollectionRead || !recorded[0].Failed || recorded[0].Header() != stand.traces[0]) {
			t.Fatalf("collection span: %+v", recorded)
		}
	}
}

type davErrorStandIn struct{ err error }

func (s davErrorStandIn) Get(context.Context, string) (*secure.HTTPSReadResponse, error) {
	return nil, s.err
}
func (davErrorStandIn) Close() error { return nil }

// A scheduled arrival polls for a ready manifest that may not be published
// yet. Only that manifest read may say "not there yet" (os.ErrNotExist);
// a file the manifest already promised must exist.
func TestDAVCollectionReportsOnlyAnUnpublishedManifestAsNotYet(t *testing.T) {
	check := func() error { return nil }
	p, peer := davReadFixture([]byte(`{"error":"not found"}`), 21)
	peer.response.StatusCode = http.StatusNotFound
	if data, err := p.ReadManifest(t.Context(), "batch.ready.json", check); !errors.Is(err, os.ErrNotExist) || data != nil || p.failed {
		t.Fatal("an unpublished DAV ready manifest was not reported as not-yet", err, p.failed)
	}
	p, peer = davReadFixture([]byte("missing"), 7)
	peer.response.StatusCode = http.StatusNotFound
	var staging bytes.Buffer
	if err := p.CopyVerified(t.Context(), "input.dat", 7, secure.Digest([]byte("missing")), &staging, check); err == nil || errors.Is(err, os.ErrNotExist) || staging.Len() != 0 || !p.failed {
		t.Fatal("a promised DAV file that vanished was treated as not-yet", err)
	}
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusGone, http.StatusInternalServerError} {
		p, peer = davReadFixture([]byte("x"), 1)
		peer.response.StatusCode = status
		if _, err := p.ReadManifest(t.Context(), "batch.ready.json", check); err == nil || errors.Is(err, os.ErrNotExist) {
			t.Fatal("a refused or failed manifest read was treated as not-yet", status, err)
		}
	}
	// The Graph reader already decided "visible folder, no such file".
	p = &DAVCollectionPeer{client: davErrorStandIn{secure.ErrGraphFileAbsent}, directory: "/reviewed/inbox"}
	if _, err := p.ReadManifest(t.Context(), "batch.ready.json", check); !errors.Is(err, os.ErrNotExist) || p.failed {
		t.Fatal("Graph absent manifest was not reported as not-yet", err)
	}
	p = &DAVCollectionPeer{client: davErrorStandIn{secure.ErrGraphNotFound}, directory: "/reviewed/inbox"}
	if _, err := p.ReadManifest(t.Context(), "batch.ready.json", check); errors.Is(err, os.ErrNotExist) || !p.failed {
		t.Fatal("an invisible Graph folder was treated as not-yet", err)
	}
	p = &DAVCollectionPeer{client: davErrorStandIn{secure.ErrGraphFileAbsent}, directory: "/reviewed/inbox"}
	if err := p.CopyVerified(t.Context(), "input.dat", 7, secure.Digest([]byte("missing")), &staging, check); err == nil || !p.failed {
		t.Fatal("a promised Graph file that vanished was accepted", err)
	}
}
