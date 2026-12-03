// Package otlp exports finished request spans to an OpenTelemetry collector
// with OTLP/HTTP JSON (POST {endpoint}, normally .../v1/traces).
//
// ELI5: every request leaves a short trip note (which door, how long, how it
// ended, and its tracking number). Notes go into a small box; a courier takes
// a batch to the collector every couple of seconds. If the box is full, new
// notes are thrown away and counted, so tracing can never slow down or block
// a file transfer. Notes carry the route pattern, never tenant, partner,
// account or file IDs, paths, queries, headers or bodies.
package otlp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

const (
	QueueSize = 2048
	BatchSize = 256
	Interval  = 2 * time.Second
	Timeout   = 5 * time.Second
)

// Span is one finished server request, or (Kind KindClient) one outbound
// operation such as a delivery attempt. A client span's Name comes from a
// fixed vocabulary and it carries no attributes, so no host, path, partner or
// file can leave in it.
type Span struct {
	TraceID, SpanID, ParentID string
	Route, Method             string
	Status                    int
	Start, End                time.Time
	Kind                      int
	Name                      string
	Failed                    bool
}

const (
	KindServer = 2
	KindClient = 3
)

type Exporter struct {
	endpoint string
	service  string
	client   *http.Client
	queue    chan Span
	stop     chan struct{}
	done     chan struct{}
	once     sync.Once

	Exported, Dropped, Failed atomic.Uint64
}

// ValidateEndpoint allows https anywhere and plain http only to a loopback
// IP, so spans never cross a network in clear text.
func ValidateEndpoint(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("OTLP endpoint must be an absolute http(s) URL without credentials, query or fragment")
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if ip := net.ParseIP(u.Hostname()); ip != nil && ip.IsLoopback() {
			return nil
		}
		return errors.New("plain-http OTLP endpoints must be a numeric loopback address; use https otherwise")
	}
	return errors.New("OTLP endpoint scheme must be http or https")
}

// New returns a started exporter. The client should carry the TLS trust for
// the collector; it must not follow redirects off the configured endpoint.
func New(endpoint, service string, client *http.Client) (*Exporter, error) {
	if err := ValidateEndpoint(endpoint); err != nil {
		return nil, err
	}
	if client == nil {
		client = &http.Client{}
	}
	c := *client
	c.Timeout = Timeout
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	e := &Exporter{endpoint: endpoint, service: service, client: &c, queue: make(chan Span, QueueSize), stop: make(chan struct{}), done: make(chan struct{})}
	go e.run()
	return e, nil
}

// Offer never blocks: a full queue drops the span and counts it.
func (e *Exporter) Offer(s Span) {
	if e == nil {
		return
	}
	select {
	case e.queue <- s:
	default:
		e.Dropped.Add(1)
	}
}

// Close flushes what is queued, within one export timeout.
func (e *Exporter) Close() {
	if e == nil {
		return
	}
	e.once.Do(func() { close(e.stop) })
	<-e.done
}

func (e *Exporter) run() {
	defer close(e.done)
	ticker := time.NewTicker(Interval)
	defer ticker.Stop()
	batch := make([]Span, 0, BatchSize)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		if err := e.send(batch); err != nil {
			e.Failed.Add(uint64(len(batch)))
		} else {
			e.Exported.Add(uint64(len(batch)))
		}
		batch = batch[:0]
	}
	for {
		select {
		case s := <-e.queue:
			batch = append(batch, s)
			if len(batch) == BatchSize {
				flush()
			}
		case <-ticker.C:
			flush()
		case <-e.stop:
			for {
				select {
				case s := <-e.queue:
					batch = append(batch, s)
					if len(batch) == BatchSize {
						flush()
					}
				default:
					flush()
					return
				}
			}
		}
	}
}

type kv struct {
	Key   string         `json:"key"`
	Value map[string]any `json:"value"`
}

func str(k, v string) kv { return kv{k, map[string]any{"stringValue": v}} }
func integer(k string, v int64) kv {
	// OTLP JSON encodes 64-bit integers as decimal strings.
	return kv{k, map[string]any{"intValue": strconv.FormatInt(v, 10)}}
}

// Encode renders one OTLP ExportTraceServiceRequest in the protobuf JSON
// mapping: hex trace and span IDs, nanosecond times as strings, SERVER or
// CLIENT kind.
func Encode(service string, spans []Span) ([]byte, error) {
	out := make([]map[string]any, 0, len(spans))
	for _, s := range spans {
		status := map[string]any{}
		if s.Status >= 500 || s.Failed {
			status["code"] = 2 // STATUS_CODE_ERROR; 4xx stays unset for servers.
		}
		name, kind, attributes := s.Method+" "+s.Route, KindServer, []kv{str("http.request.method", s.Method), str("http.route", s.Route), integer("http.response.status_code", int64(s.Status))}
		if s.Kind == KindClient {
			name, kind, attributes = s.Name, KindClient, []kv{}
		}
		span := map[string]any{
			"traceId": s.TraceID, "spanId": s.SpanID, "name": name, "kind": kind,
			"startTimeUnixNano": strconv.FormatInt(s.Start.UnixNano(), 10),
			"endTimeUnixNano":   strconv.FormatInt(s.End.UnixNano(), 10),
			"attributes":        attributes,
			"status":            status,
		}
		if s.ParentID != "" {
			span["parentSpanId"] = s.ParentID
		}
		out = append(out, span)
	}
	return json.Marshal(map[string]any{"resourceSpans": []any{map[string]any{
		"resource":   map[string]any{"attributes": []kv{str("service.name", service)}},
		"scopeSpans": []any{map[string]any{"scope": map[string]any{"name": "freightctl/api"}, "spans": out}},
	}}})
}

func (e *Exporter) send(spans []Span) error {
	body, err := Encode(e.service, spans)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := e.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return errors.New("OTLP collector refused the batch")
	}
	return nil
}
