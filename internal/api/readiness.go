package api

import (
	"net/http"
)

// readinessAnswer is the readiness probe's answer: whether audit signing
// is configured, each local check's state (ready, not_ready or not_checked),
// what the answer means, the overall status, and that transfer readiness is
// not claimed. Fields keep the earlier map's key order.
type readinessAnswer struct {
	AuditSigning      string            `json:"audit_signing"`
	Checks            map[string]string `json:"checks"`
	Meaning           string            `json:"meaning"`
	Status            string            `json:"status"`
	TransferReadiness string            `json:"transfer_readiness"`
}

// readiness answers "can this process reach what a transfer needs right now?"
// Liveness (/healthz) only says the process runs. Ready still does not prove
// a partner transfer completes: that needs a real peer and its receipt.
func (s *Server) readiness(w http.ResponseWriter, r *http.Request) {
	select {
	case s.readySlot <- struct{}{}:
		defer func() { <-s.readySlot }()
	default:
		fail(w, 503, "readiness_probe_busy")
		return
	}
	checks := map[string]string{"database": "ready", "runtime_role": "ready", "row_security": "ready", "schema": "ready", "writer_isolation": "ready", "storage": "ready"}
	ready := true
	if s.Service == nil || s.Service.DB == nil {
		checks["database"], ready = "not_ready", false
	} else if failed, err := s.Service.DB.Readiness(r.Context()); err != nil {
		// Later checks were not reached; say so instead of implying they passed.
		reached := true
		for _, name := range []string{"database", "runtime_role", "row_security", "schema", "writer_isolation"} {
			switch {
			case name == failed:
				checks[name], reached = "not_ready", false
			case !reached:
				checks[name] = "not_checked"
			}
		}
		if reached {
			checks["database"] = "not_ready"
		}
		ready = false
	}
	if s.Service == nil || s.Service.Disk == nil || s.Service.Disk.CheckIdentity() != nil {
		checks["storage"], ready = "not_ready", false
	}
	audit := "unconfigured"
	if s.Audit != nil && s.Audit.KeyFile != "" {
		audit = "configured"
	}
	status, code := "ready", 200
	if !ready {
		status, code = "not_ready", 503
	}
	if ready {
		s.lastReady.Store(1)
	} else {
		s.lastReady.Store(0)
	}
	respond(w, code, readinessAnswer{AuditSigning: audit, Checks: checks, Status: status, TransferReadiness: "not-qualified",
		Meaning: "Local dependencies answered this probe. A completed partner transfer still needs a real peer and its receipt."})
}
