package api

import (
	"net/http"

	"github.com/ctlplne/freightctl/internal/store"
)

func (s *Server) activityReport(w http.ResponseWriter, r *http.Request) {
	identity, err := scope(r)
	if err != nil {
		failure(w, err)
		return
	}
	wire, err := exchangeBody(w, r, 8<<10)
	if err != nil {
		fail(w, 400, "invalid_activity_report")
		return
	}
	input, err := store.DecodeActivityReport(wire)
	if err != nil {
		fail(w, 400, "invalid_activity_report")
		return
	}
	select {
	case s.auditSlots <- struct{}{}:
		defer func() { <-s.auditSlots }()
	default:
		fail(w, 503, "audit_capacity_busy")
		return
	}
	result, err := s.Service.DB.ActivityReport(r.Context(), identity, *input)
	if err != nil {
		failure(w, err)
		return
	}
	respond(w, 200, result)
}

func (s *Server) activityReportExport(w http.ResponseWriter, r *http.Request) {
	identity, err := scope(r)
	if err != nil {
		failure(w, err)
		return
	}
	wire, err := exchangeBody(w, r, 8<<10)
	if err != nil {
		fail(w, 400, "invalid_activity_report")
		return
	}
	input, err := store.DecodeActivityReport(wire)
	if err != nil {
		fail(w, 400, "invalid_activity_report")
		return
	}
	select {
	case s.auditSlots <- struct{}{}:
		defer func() { <-s.auditSlots }()
	default:
		fail(w, 503, "audit_capacity_busy")
		return
	}
	if s.Audit == nil {
		fail(w, 503, "audit_unconfigured")
		return
	}
	envelope, err := s.Audit.ExportActivityReport(r.Context(), identity, *input)
	if err != nil {
		failure(w, err)
		return
	}
	w.Header().Set("Content-Disposition", `attachment; filename="activity-report-snapshot.json"`)
	respond(w, 200, envelope)
}
