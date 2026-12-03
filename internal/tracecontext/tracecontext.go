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
	"time"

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

// Outbound operation names. They are a fixed vocabulary so a span name can
// never carry a host, path, partner or file.
const (
	DeliveryAttempt    = "freightctl delivery attempt"
	CollectionRead     = "freightctl collection read"
	AS2ReceiptCallback = "freightctl AS2 receipt callback"
	TransferCanary     = "freightctl transfer canary"
)

// Finished is one outbound operation, handed to the recorder when it ends.
type Finished struct {
	Span
	Name       string
	Start, End time.Time
	Failed     bool
}

type recorderKey struct{}

// WithRecorder lets outbound work started under ctx report its finished span
// (the HTTPS server sets this when span export is on). Without one, finishing
// does nothing.
func WithRecorder(ctx context.Context, record func(Finished)) context.Context {
	return context.WithValue(ctx, recorderKey{}, record)
}

// Outbound starts this hop's span for work that calls other services: a
// child of the request span already in ctx (an HTTPS work route), or a fresh
// trace when there is none (a command-line or scheduled worker). Every
// outbound HTTP call made with the returned context sends that span as its
// traceparent, so the receiver's logs carry the same trace ID. Call finish
// once when the operation ends; later calls do nothing.
func Outbound(ctx context.Context, name string) (context.Context, Span, func(failed bool)) {
	s := Span{TraceID: random(16), SpanID: random(8)}
	if parent, ok := From(ctx); ok {
		s = Span{TraceID: parent.TraceID, SpanID: random(8), ParentID: parent.SpanID, Sampled: parent.Sampled}
	}
	record, _ := ctx.Value(recorderKey{}).(func(Finished))
	started, done := time.Now(), false
	finish := func(failed bool) {
		if done || record == nil {
			return
		}
		done = true
		record(Finished{Span: s, Name: name, Start: started, End: time.Now(), Failed: failed})
	}
	return secure.WithTraceparent(With(ctx, s), s.Header()), s, finish
}
