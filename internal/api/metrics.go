package api

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"runtime/metrics"
	"strings"
	"time"

	"github.com/ctlplne/freightctl/internal/admission"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	telemetry "github.com/ctlplne/freightctl/internal/metrics"
	"github.com/ctlplne/freightctl/internal/tracecontext"
)

func validDigest(v string) bool {
	if len(v) != 64 {
		return false
	}
	for _, c := range v {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// statusRecorder remembers the status code for metrics. Unwrap keeps
// http.ResponseController (flush, deadlines) working for streaming handlers.
type statusRecorder struct {
	http.ResponseWriter
	status int
	turn   *admission.Turn // ends when the answer starts to go out
}

func (r *statusRecorder) WriteHeader(code int) {
	if code >= 200 {
		r.turn.Answer()
	}
	if r.status == 0 {
		r.status = code
	}
	r.ResponseWriter.WriteHeader(code)
}
func (r *statusRecorder) Write(b []byte) (int, error) {
	r.turn.Answer()
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.ResponseWriter.Write(b)
}
func (r *statusRecorder) ReadFrom(src io.Reader) (int64, error) {
	r.turn.Answer()
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return io.Copy(r.ResponseWriter, src)
}
func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }
func (r *statusRecorder) Status() int {
	if r.status == 0 {
		return http.StatusOK
	}
	return r.status
}

var runtimeSamples = []struct{ source, name, help string }{
	{"/sched/goroutines:goroutines", "go_goroutines", "Live goroutines."},
	{"/memory/classes/heap/objects:bytes", "go_heap_objects_bytes", "Bytes in live and not-yet-swept heap objects."},
	{"/memory/classes/total:bytes", "go_memory_total_bytes", "All memory mapped by the Go runtime."},
	{"/gc/cycles/total:gc-cycles", "go_gc_cycles_total", "Completed garbage collection cycles."},
}

// serveMetrics answers a Prometheus scrape. It is disabled unless the serve
// command was given a protected scrape token, and it never shows tenant data:
// only process-wide counts by registered route pattern, capacity and pool use.
func (s *Server) serveMetrics(w http.ResponseWriter, r *http.Request) {
	if s.metricsDigest == "" {
		fail(w, http.StatusNotFound, "not_found")
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		fail(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	header := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if len(header) > 600 || !strings.HasPrefix(header, prefix) ||
		!secure.EqualToken([]byte(secure.Digest([]byte(header[len(prefix):]))), []byte(s.metricsDigest)) {
		s.reject(r, "metrics_unauthorized")
		w.Header().Set("WWW-Authenticate", `Bearer realm="freightctl-metrics"`)
		fail(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	select {
	case s.metricsSlot <- struct{}{}:
		defer func() { <-s.metricsSlot }()
	default:
		fail(w, http.StatusServiceUnavailable, "metrics_scrape_busy")
		return
	}
	gauges := []telemetry.Gauge{
		{Name: "freightctl_http_in_flight", Help: "HTTPS requests the server is working on now, not counting those that wait for their client's line.", Value: float64(len(s.turns))},
		{Name: "freightctl_http_capacity", Help: "HTTPS requests worked on at once; a request that waits too long for its turn gets 503 capacity_busy.", Value: float64(cap(s.turns))},
		{Name: "freightctl_http_places_in_use", Help: "HTTPS requests inside, including those whose body is still arriving or whose answer is still being sent.", Value: float64(s.door.Inside())},
		{Name: "freightctl_http_places", Help: "HTTPS requests inside at once (--max-requests); one address may hold a quarter and one tenant half.", Value: float64(s.door.Places())},
		{Name: "freightctl_audit_in_flight", Help: "Audit export or report requests now running.", Value: float64(len(s.auditSlots))},
		{Name: "freightctl_readiness_last_probe", Help: "Last /readyz result: 1 ready, 0 not ready, -1 never probed. Ready is not proof that a partner transfer completes.", Value: float64(s.lastReady.Load())},
	}
	// When the certificate partners see expires; alert on the time left.
	if s.certificateNotAfter != nil {
		if notAfter := s.certificateNotAfter(); !notAfter.IsZero() {
			gauges = append(gauges, telemetry.Gauge{Name: "freightctl_tls_certificate_expiry_timestamp_seconds", Help: "Unix time when the HTTPS certificate this server presents stops being valid; alert when little time is left.", Value: float64(notAfter.Unix())})
		}
	}
	if s.Service != nil && s.Service.DB != nil && s.Service.DB.Pool != nil {
		st := s.Service.DB.Pool.Stat()
		gauges = append(gauges,
			telemetry.Gauge{Name: "freightctl_db_pool_connections", Help: "PostgreSQL pool connections by state.", Labels: [][2]string{{"state", "acquired"}}, Value: float64(st.AcquiredConns())},
			telemetry.Gauge{Name: "freightctl_db_pool_connections", Labels: [][2]string{{"state", "idle"}}, Value: float64(st.IdleConns())},
			telemetry.Gauge{Name: "freightctl_db_pool_connections", Labels: [][2]string{{"state", "constructing"}}, Value: float64(st.ConstructingConns())},
			telemetry.Gauge{Name: "freightctl_db_pool_max_connections", Help: "PostgreSQL pool connection ceiling.", Value: float64(st.MaxConns())},
			telemetry.Gauge{Name: "freightctl_db_pool_acquires_total", Help: "Successful pool acquisitions.", Value: float64(st.AcquireCount()), Counter: true},
			telemetry.Gauge{Name: "freightctl_db_pool_waited_acquires_total", Help: "Acquisitions that had to wait for a free connection; rising values mean the pool is a bottleneck.", Value: float64(st.EmptyAcquireCount()), Counter: true},
			telemetry.Gauge{Name: "freightctl_db_pool_canceled_acquires_total", Help: "Acquisitions abandoned because the request context ended.", Value: float64(st.CanceledAcquireCount()), Counter: true},
			telemetry.Gauge{Name: "freightctl_db_pool_acquire_seconds_total", Help: "Total time spent acquiring connections.", Value: st.AcquireDuration().Seconds(), Counter: true},
		)
	}
	// Dependencies and shared capacity. These are process-wide operator
	// figures (every tenant shares the custody root), so they live here
	// behind the scrape token, not in any tenant's attention list.
	up := func(name string, ok bool) telemetry.Gauge {
		v := 0.0
		if ok {
			v = 1
		}
		return telemetry.Gauge{Name: "freightctl_dependency_up", Help: "1 when a dependency answered this scrape: postgresql (ping within one second) or custody_storage (identity and directory readable). 0 means transfers needing it will fail.", Labels: [][2]string{{"dependency", name}}, Value: v}
	}
	dbUp := false
	if s.Service != nil && s.Service.DB != nil && s.Service.DB.Pool != nil {
		ping, cancel := context.WithTimeout(r.Context(), time.Second)
		dbUp = s.Service.DB.Pool.Ping(ping) == nil
		cancel()
	}
	gauges = append(gauges, up("postgresql", dbUp))
	// This server's clock against PostgreSQL's. Leases, fences, deadlines,
	// schedules and expiries follow PostgreSQL's clock, so a skewed server
	// cannot stretch them; but TLS certificate and token checks follow this
	// server's own clock (docs/clocks.md). The offset is this server's time
	// at the middle of one round trip minus the database's, and the
	// uncertainty is half that round trip.
	if dbUp {
		read, cancel := context.WithTimeout(r.Context(), time.Second)
		var database time.Time
		sent := time.Now()
		err := s.Service.DB.Pool.QueryRow(read, `SELECT clock_timestamp()`).Scan(&database)
		received := time.Now()
		cancel()
		if err == nil {
			half := received.Sub(sent) / 2
			gauges = append(gauges,
				telemetry.Gauge{Name: "freightctl_database_clock_offset_seconds", Help: "This server's clock minus PostgreSQL's, at this scrape. Leases and deadlines follow PostgreSQL's clock; TLS certificate and token checks follow this server's, so keep both on NTP.", Value: sent.Add(half).Sub(database).Seconds()},
				telemetry.Gauge{Name: "freightctl_database_clock_offset_uncertainty_seconds", Help: "Half the round trip of the clock reading; the true offset is within this of freightctl_database_clock_offset_seconds.", Value: half.Seconds()},
			)
		}
		// A database restored or copied into a new one carries the old
		// database's identity until restore-hold records its own (migration
		// 179); until then PostgreSQL refuses every new delivery attempt, so
		// say so before anyone's delivery is refused.
		read, cancel = context.WithTimeout(r.Context(), time.Second)
		var acknowledged bool
		err = s.Service.DB.Pool.QueryRow(read, `SELECT freightctl_restore_acknowledged()`).Scan(&acknowledged)
		cancel()
		if err == nil {
			v := 0.0
			if acknowledged {
				v = 1
			}
			gauges = append(gauges, telemetry.Gauge{Name: "freightctl_restore_acknowledged", Help: "1 when this database is the one its installation identity names; 0 after a restore or copy into a new database until freightctl restore-hold runs, while every new delivery attempt is refused.", Value: v})
		}
	}
	if s.Service != nil && s.Service.Disk != nil {
		stored, objects, err := s.Service.Disk.Usage()
		gauges = append(gauges, up("custody_storage", err == nil))
		if err == nil {
			gauges = append(gauges,
				telemetry.Gauge{Name: "freightctl_custody_stored_bytes", Help: "Bytes held in the shared custody root, staged and published.", Value: float64(stored)},
				telemetry.Gauge{Name: "freightctl_custody_quota_bytes", Help: "Custody byte quota (--max-stored-bytes); new bytes are refused at it.", Value: float64(s.Service.MaxStored)},
				telemetry.Gauge{Name: "freightctl_custody_objects", Help: "Objects in the custody root.", Value: float64(objects)},
				telemetry.Gauge{Name: "freightctl_custody_object_limit", Help: "Custody object ceiling (--max-stored-objects); new bytes are refused at it.", Value: float64(s.Service.Disk.ObjectLimit())},
			)
		}
		// How much the largest tenant holds, and how near any tenant is to
		// what it may hold. Which tenant that is stays with whoever may read the storage (freightctl
		// storage-tenants). Omitted until the tenants have been counted.
		if tenants, err := s.Service.Disk.Tenants(); err == nil {
			var most custody.TenantUse
			fullest := 0.0
			for _, u := range tenants {
				most.Bytes, most.Objects = max(most.Bytes, u.Bytes), max(most.Objects, u.Objects)
				fullest = max(fullest, s.Service.Disk.Fullness(u, s.Service.MaxStored))
			}
			bytes, objects := s.Service.Disk.TenantLimit(s.Service.MaxStored)
			gauges = append(gauges,
				telemetry.Gauge{Name: "freightctl_custody_largest_tenant_bytes", Help: "The most bytes any one tenant holds in the custody root.", Value: float64(most.Bytes)},
				telemetry.Gauge{Name: "freightctl_custody_tenant_limit_bytes", Help: "How many bytes a tenant without a limit of its own may hold (--tenant-storage-percent of the byte quota).", Value: float64(bytes)},
				telemetry.Gauge{Name: "freightctl_custody_largest_tenant_objects", Help: "The most objects any one tenant holds in the custody root.", Value: float64(most.Objects)},
				telemetry.Gauge{Name: "freightctl_custody_tenant_limit_objects", Help: "How many objects a tenant without a limit of its own may hold (--tenant-storage-percent of the object ceiling).", Value: float64(objects)},
				telemetry.Gauge{Name: "freightctl_custody_fullest_tenant_ratio", Help: "How much of its limit the tenant nearest to it holds, in bytes or objects, its own limit (storage-limit) included: 1 is all of it, 0 means that no tenant is limited or holds anything.", Value: fullest},
			)
		}
		// The filesystem under the custody root, as the operating system
		// reports it: an alarm on falling free bytes warns before uploads are
		// refused with storage_full. Omitted where the platform cannot say.
		if free, size, err := s.Service.Disk.FilesystemSpace(); err == nil {
			gauges = append(gauges,
				telemetry.Gauge{Name: "freightctl_custody_filesystem_free_bytes", Help: "Bytes the custody filesystem still gives this service (after reserved blocks and quotas); uploads are refused with storage_full when it runs out.", Value: float64(free)},
				telemetry.Gauge{Name: "freightctl_custody_filesystem_size_bytes", Help: "Total size of the filesystem holding the custody root.", Value: float64(size)},
			)
		}
	} else {
		gauges = append(gauges, up("custody_storage", false))
	}
	if s.spans != nil {
		for _, c := range []struct {
			outcome string
			value   uint64
		}{{"exported", s.spans.Exported.Load()}, {"dropped", s.spans.Dropped.Load()}, {"failed", s.spans.Failed.Load()}} {
			gauges = append(gauges, telemetry.Gauge{Name: "freightctl_otlp_spans_total", Help: "Request spans by export outcome; dropped means the bounded queue was full, failed means the collector refused or was unreachable.", Labels: [][2]string{{"outcome", c.outcome}}, Value: float64(c.value), Counter: true})
		}
	}
	samples := make([]metrics.Sample, len(runtimeSamples))
	for i, m := range runtimeSamples {
		samples[i].Name = m.source
	}
	metrics.Read(samples)
	for i, m := range runtimeSamples {
		if samples[i].Value.Kind() == metrics.KindUint64 {
			gauges = append(gauges, telemetry.Gauge{Name: m.name, Help: m.help, Value: float64(samples[i].Value.Uint64()), Counter: strings.HasSuffix(m.name, "_total")})
		}
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_ = s.metrics.Write(w, gauges)
}

// logRequest writes one structured line. Like metrics it carries the route
// pattern, never real tenant, partner, file or account IDs, query strings,
// headers or bodies; the request ID lets a user quote a failure without
// revealing anything else.
func (s *Server) logRequest(ctx context.Context, id, pattern, method string, status int, elapsed time.Duration) {
	level := slog.LevelInfo
	if status >= 500 {
		level = slog.LevelError
	}
	attrs := []slog.Attr{slog.String("request_id", id)}
	if span, ok := tracecontext.From(ctx); ok {
		attrs = append(attrs, slog.String("trace_id", span.TraceID), slog.String("span_id", span.SpanID))
		if span.ParentID != "" {
			attrs = append(attrs, slog.String("parent_span_id", span.ParentID))
		}
	}
	s.log.LogAttrs(ctx, level, "request", append(attrs,
		slog.String("route", telemetry.Route(pattern)),
		slog.String("method", telemetry.Method(method)),
		slog.Int("status", status),
		slog.Float64("duration_ms", float64(elapsed.Microseconds())/1000),
	)...)
}

// reject counts and logs a refusal that happened before routing.
func (s *Server) reject(r *http.Request, reason string) {
	s.metrics.Reject(reason)
	s.log.LogAttrs(r.Context(), slog.LevelWarn, "request_rejected",
		slog.String("reason", reason), slog.String("method", telemetry.Method(r.Method)))
}
