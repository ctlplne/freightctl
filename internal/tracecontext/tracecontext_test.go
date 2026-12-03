package tracecontext

import (
	"context"
	"strings"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

const valid = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"

func TestParseFollowsW3CExamplesAndRefusesMalformedHeaders(t *testing.T) {
	traceID, parent, sampled, ok := Parse(valid)
	if !ok || traceID != "4bf92f3577b34da6a3ce929d0e0e4736" || parent != "00f067aa0ba902b7" || !sampled {
		t.Fatal(traceID, parent, sampled, ok)
	}
	if _, _, sampled, ok = Parse(strings.TrimSuffix(valid, "01") + "00"); !ok || sampled {
		t.Fatal("unsampled header")
	}
	// A future version may append fields after its known prefix.
	if _, _, _, ok = Parse("cc" + valid[2:] + "-extra"); !ok {
		t.Fatal("future version prefix refused")
	}
	for _, bad := range []string{
		"", valid + "-extra", valid[:54],
		"ff" + valid[2:],
		"00-00000000000000000000000000000000-00f067aa0ba902b7-01",
		"00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
		"00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",
		"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-0g",
		"00_4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
		"00-4bf92f3577b34da6a3ce929d0e0e47\n6-00f067aa0ba902b7-01",
		"cc" + valid[2:] + "x",
	} {
		if _, _, _, ok := Parse(bad); ok {
			t.Fatalf("accepted %q", bad)
		}
	}
}

func TestStartContinuesValidTracesAndReplacesInvalidOnes(t *testing.T) {
	s := Start(valid)
	if s.TraceID != "4bf92f3577b34da6a3ce929d0e0e4736" || s.ParentID != "00f067aa0ba902b7" || !validHex(s.SpanID, 16) || s.SpanID == s.ParentID || !s.Sampled {
		t.Fatalf("%+v", s)
	}
	if _, _, _, ok := Parse(s.Header()); !ok || !strings.HasPrefix(s.Header(), "00-4bf92f3577b34da6a3ce929d0e0e4736-"+s.SpanID) {
		t.Fatal(s.Header())
	}
	fresh := Start("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\r\nX-Injected: 1")
	if fresh.TraceID == s.TraceID || fresh.ParentID != "" || !validHex(fresh.TraceID, 32) {
		t.Fatalf("invalid header continued a trace: %+v", fresh)
	}
	ctx := With(context.Background(), s)
	if got, ok := From(ctx); !ok || got != s {
		t.Fatal("context round trip")
	}
}

// Outbound work continues the request's trace as a child span, or starts a
// fresh trace without one, and hands exactly that header to the
// cryptographic boundary's outbound HTTP builders. Finishing reports once to
// the request's recorder, and is silent without one.
func TestOutboundIsAChildOfTheRequestOrAFreshTrace(t *testing.T) {
	request := Start(valid)
	var recorded []Finished
	parent := WithRecorder(With(context.Background(), request), func(f Finished) { recorded = append(recorded, f) })
	ctx, child, finish := Outbound(parent, DeliveryAttempt)
	if child.TraceID != request.TraceID || child.ParentID != request.SpanID || child.SpanID == request.SpanID || !child.Sampled {
		t.Fatalf("child %+v of %+v", child, request)
	}
	if got, ok := From(ctx); !ok || got != child || secure.TraceparentFrom(ctx) != child.Header() {
		t.Fatal("outbound context does not carry the child span")
	}
	finish(true)
	finish(false)
	if len(recorded) != 1 || recorded[0].Span != child || recorded[0].Name != DeliveryAttempt || !recorded[0].Failed || recorded[0].End.Before(recorded[0].Start) {
		t.Fatalf("recorded %+v", recorded)
	}
	ctx, fresh, finish := Outbound(context.Background(), CollectionRead)
	finish(false) // no recorder: nothing to report, nothing panics
	if fresh.TraceID == request.TraceID || fresh.ParentID != "" || fresh.Sampled || secure.TraceparentFrom(ctx) != fresh.Header() {
		t.Fatalf("fresh outbound span %+v", fresh)
	}
	if _, again, _ := Outbound(context.Background(), CollectionRead); again.TraceID == fresh.TraceID {
		t.Fatal("two attempts without a request shared a trace")
	}
	if len(recorded) != 1 {
		t.Fatal("a span without a recorder reached another request's recorder")
	}
}
