package main

import (
	"context"
	"errors"
	"io"
	"log/slog"

	"github.com/ctlplne/freightctl/internal/otlp"
	"github.com/ctlplne/freightctl/internal/tracecontext"
)

// workerTracing records the outbound spans a command-line or scheduled worker
// starts (a delivery attempt, a collection read, an AS2 receipt callback, a
// transfer canary). Each one already sends its traceparent, so the receiver's
// request log carries the same trace ID; this makes the sending side visible
// too. With an OTLP endpoint each span is exported as a CLIENT span; with a
// log format each finished span is one stderr line naming the trace to search
// for. Neither carries tenant, partner, file, path or credential values.
// Without either, nothing is recorded and the returned recorder is nil.
func workerTracing(endpoint, caFile, logFormat string, stderr io.Writer) (func(tracecontext.Finished), func(), error) {
	var logs slog.Handler
	switch logFormat {
	case "", "off":
	case "json":
		logs = slog.NewJSONHandler(stderr, nil)
	case "text":
		logs = slog.NewTextHandler(stderr, nil)
	default:
		return nil, nil, errors.New("log format must be json, text or off")
	}
	var exporter *otlp.Exporter
	if endpoint != "" {
		var err error
		if exporter, err = newSpanExporter(endpoint, caFile); err != nil {
			return nil, nil, err
		}
	}
	if logs == nil && exporter == nil {
		return nil, func() {}, nil
	}
	record := func(f tracecontext.Finished) {
		exporter.Offer(otlp.Span{TraceID: f.TraceID, SpanID: f.SpanID, ParentID: f.ParentID, Kind: otlp.KindClient, Name: f.Name, Failed: f.Failed, Start: f.Start, End: f.End})
		if logs == nil {
			return
		}
		level := slog.LevelInfo
		if f.Failed {
			level = slog.LevelWarn
		}
		attrs := []slog.Attr{slog.String("trace_id", f.TraceID), slog.String("span_id", f.SpanID)}
		if f.ParentID != "" {
			attrs = append(attrs, slog.String("parent_span_id", f.ParentID))
		}
		slog.New(logs).LogAttrs(context.Background(), level, "outbound", append(attrs,
			slog.String("operation", f.Name), slog.Bool("failed", f.Failed),
			slog.Float64("duration_ms", float64(f.End.Sub(f.Start).Microseconds())/1000))...)
	}
	return record, exporter.Close, nil
}
