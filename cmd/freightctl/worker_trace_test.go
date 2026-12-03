package main

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/tracecontext"
)

// A worker's outbound span becomes exactly one stderr line naming its trace,
// a child of the request span when there is one, and nothing when the
// operator asked for neither logs nor export.
func TestWorkerTracingLogsOneLinePerOutboundSpan(t *testing.T) {
	var stderr bytes.Buffer
	record, closeTracing, err := workerTracing("", "", "json", &stderr)
	if err != nil || record == nil {
		t.Fatal(err)
	}
	defer closeTracing()
	ctx := tracecontext.WithRecorder(context.Background(), record)
	traced, span, finish := tracecontext.Outbound(ctx, tracecontext.DeliveryAttempt)
	if secure.TraceparentFrom(traced) != span.Header() {
		t.Fatal("outbound context does not carry the span's traceparent")
	}
	finish(true)
	finish(false)
	var line map[string]any
	if strings.Count(stderr.String(), "\n") != 1 || json.Unmarshal(stderr.Bytes(), &line) != nil || line["msg"] != "outbound" || line["level"] != "WARN" ||
		line["trace_id"] != span.TraceID || line["span_id"] != span.SpanID || line["operation"] != tracecontext.DeliveryAttempt || line["failed"] != true {
		t.Fatalf("worker line: %s", stderr.String())
	}

	stderr.Reset()
	parent := tracecontext.Start("00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01")
	_, child, finish := tracecontext.Outbound(tracecontext.With(ctx, parent), tracecontext.CollectionRead)
	finish(false)
	if json.Unmarshal(stderr.Bytes(), &line) != nil || line["trace_id"] != parent.TraceID || line["parent_span_id"] != parent.SpanID || line["span_id"] != child.SpanID || line["level"] != "INFO" {
		t.Fatalf("child line: %s", stderr.String())
	}

	for _, format := range []string{"", "off"} {
		stderr.Reset()
		record, closeTracing, err := workerTracing("", "", format, &stderr)
		if err != nil || record != nil {
			t.Fatalf("format %q must record nothing", format)
		}
		closeTracing()
	}
	if _, _, err = workerTracing("", "", "xml", &stderr); err == nil {
		t.Fatal("unknown log format accepted")
	}
	if _, _, err = workerTracing("http://example.com/v1/traces", "", "", &stderr); err == nil {
		t.Fatal("non-loopback plaintext OTLP endpoint accepted")
	}
}

// Every non-serve command takes the same switches: an unknown format or an
// unsafe collector is refused before the command touches anything.
func TestWorkerCommandsRefuseUnsafeTracingSwitches(t *testing.T) {
	for args, want := range map[string]string{
		"delivery-work -log-format xml":                                               "log format must be json, text or off",
		"workflow-collection-work -otlp-traces-endpoint http://example.com/v1/traces": "plain-http OTLP endpoints must be a numeric loopback address",
	} {
		if err := run(strings.Fields(args)); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%s: %v", args, err)
		}
	}
}
