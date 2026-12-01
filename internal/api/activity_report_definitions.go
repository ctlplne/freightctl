package api

import (
	"net/http"
	"strconv"

	"github.com/ctlplne/freightctl/internal/store"
)

func (s *Server) createActivityReportDefinition(w http.ResponseWriter, r *http.Request) {
	identity, err := scope(r)
	if err != nil {
		failure(w, err)
		return
	}
	wire, err := exchangeBody(w, r, 8<<10)
	if err != nil {
		fail(w, 400, "invalid_activity_report_definition")
		return
	}
	input, err := store.DecodeActivityReportDefinition(wire)
	if err != nil {
		fail(w, 400, "invalid_activity_report_definition")
		return
	}
	select {
	case s.auditSlots <- struct{}{}:
		defer func() { <-s.auditSlots }()
	default:
		fail(w, 503, "audit_capacity_busy")
		return
	}
	d, err := s.Service.DB.CreateActivityReportDefinition(r.Context(), identity, *input)
	if err != nil {
		failure(w, err)
		return
	}
	respond(w, 200, d)
}

func (s *Server) listActivityReportDefinitions(w http.ResponseWriter, r *http.Request) {
	identity, err := scope(r)
	if err != nil {
		failure(w, err)
		return
	}
	limit := 20
	if raw := r.URL.Query().Get("limit"); raw != "" {
		limit, err = strconv.Atoi(raw)
		if err != nil {
			fail(w, 400, "invalid_activity_report_page")
			return
		}
	}
	if limit < 1 || limit > 100 || r.URL.Query().Get("after") != "" && !store.ValidID(r.URL.Query().Get("after")) {
		fail(w, 400, "invalid_activity_report_page")
		return
	}
	select {
	case s.auditSlots <- struct{}{}:
		defer func() { <-s.auditSlots }()
	default:
		fail(w, 503, "audit_capacity_busy")
		return
	}
	page, err := s.Service.DB.ActivityReportDefinitions(r.Context(), identity, r.URL.Query().Get("after"), limit)
	if err != nil {
		failure(w, err)
		return
	}
	respond(w, 200, page)
}

func (s *Server) getActivityReportDefinition(w http.ResponseWriter, r *http.Request) {
	identity, err := scope(r)
	if err != nil {
		failure(w, err)
		return
	}
	id := r.PathValue("definition")
	if !store.ValidID(id) {
		fail(w, 400, "invalid_activity_report_definition")
		return
	}
	d, err := s.Service.DB.ActivityReportDefinition(r.Context(), identity, id)
	if err != nil {
		failure(w, err)
		return
	}
	respond(w, 200, d)
}

func (s *Server) exportActivityReportDefinition(w http.ResponseWriter, r *http.Request) {
	identity, err := scope(r)
	if err != nil {
		failure(w, err)
		return
	}
	id := r.PathValue("definition")
	if !store.ValidID(id) {
		fail(w, 400, "invalid_activity_report_definition")
		return
	}
	body, err := exchangeBody(w, r, 1)
	if err != nil || len(body) != 0 {
		fail(w, 400, "invalid_activity_report_definition_export")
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
	request, err := s.Service.DB.ResolveActivityReportDefinition(r.Context(), identity, id)
	if err != nil {
		failure(w, err)
		return
	}
	envelope, err := s.Audit.ExportActivityReport(r.Context(), identity, request)
	if err != nil {
		failure(w, err)
		return
	}
	respond(w, 200, map[string]any{"selectors": request, "envelope": envelope})
}
