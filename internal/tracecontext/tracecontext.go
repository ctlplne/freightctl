// Package tracecontext implements the W3C Trace Context traceparent header
// (https://www.w3.org/TR/trace-context/) for correlation only.
//
// ELI5: a traceparent is a parcel's tracking number plus the stop it came
// from. freightctl reads the caller's number if it is well formed, stamps its
// own stop number on the work, and writes both into its logs, so one search
// finds the whole journey across services. The header is untrusted input: it
// is parsed strictly, never echoed raw, and never grants authority.
package tracecontext

import (
	"context"
	"encoding/hex"
	"strings"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

type Span struct {
	TraceID  string // 32 lowercase hex, not all zero
	SpanID   string // 16 lowercase hex, this hop
	ParentID string // 16 lowercase hex from the caller, or empty
	Sampled  bool
}

type key struct{}

func validHex(s string, n int) bool {
	if len(s) != n || strings.Trim(s, "0") == "" {
		return false
	}
	for i := 0; i < n; i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func random(n int) string {
	b := make([]byte, n)
	secure.FillRandom(b)
	return hex.EncodeToString(b)
}

// Parse accepts a version-00 traceparent exactly, and a future version only
// in its leading 55 characters as the specification requires. It returns
// ok=false for anything else, including the all-zero and ff forms.
func Parse(header string) (traceID, parentID string, sampled, ok bool) {
	if len(header) < 55 || header[2] != '-' || header[35] != '-' || header[52] != '-' {
		return "", "", false, false
	}
	version := header[:2]
	if !validHex(version, 2) && version != "00" || version == "ff" {
		return "", "", false, false
	}
	if version == "00" && len(header) != 55 || version != "00" && len(header) > 55 && header[55] != '-' {
		return "", "", false, false
	}
	traceID, parentID, flags := header[3:35], header[36:52], header[53:55]
	if !validHex(traceID, 32) || !validHex(parentID, 16) || len(strings.Trim(flags, "0123456789abcdef")) != 0 {
		return "", "", false, false
	}
	b, err := hex.DecodeString(flags)
	if err != nil {
		return "", "", false, false
	}
	return traceID, parentID, b[0]&1 == 1, true
}

// Start continues a valid inbound trace or begins a new one, always with a
// fresh span ID for this hop.
func Start(header string) Span {
	if traceID, parent, sampled, ok := Parse(header); ok {
		return Span{TraceID: traceID, SpanID: random(8), ParentID: parent, Sampled: sampled}
	}
	return Span{TraceID: random(16), SpanID: random(8)}
}

// Header is the traceparent to send on an outbound call made by this hop.
func (s Span) Header() string {
	flags := "00"
	if s.Sampled {
		flags = "01"
	}
	return "00-" + s.TraceID + "-" + s.SpanID + "-" + flags
}

func With(ctx context.Context, s Span) context.Context { return context.WithValue(ctx, key{}, s) }

func From(ctx context.Context) (Span, bool) {
	s, ok := ctx.Value(key{}).(Span)
	return s, ok
}
