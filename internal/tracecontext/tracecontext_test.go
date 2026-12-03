package tracecontext

import (
	"context"
	"strings"
	"testing"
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
