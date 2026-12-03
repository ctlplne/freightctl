package api

import (
	"net/http"
	"strconv"
	"time"

	"github.com/ctlplne/freightctl/internal/audit"
	"github.com/ctlplne/freightctl/internal/store"
)

// Schedule routes use the same actor-owned store transitions as the CLI.
// Signing happens only in the unattended worker, never on a browser request.
func (s *Server) reportAuditSlot(w http.ResponseWriter) (func(), bool) {
	select {
	case s.auditSlots <- struct{}{}:
		return func() { <-s.auditSlots }, true
	default:
		fail(w, 503, "audit_capacity_busy")
		return nil, false
	}
}

func (s *Server) createActivityReportSchedule(w http.ResponseWriter, r *http.Request) {
	identity, err := scope(r)
	if err != nil {
		failure(w, err)
		return
	}
	wire, err := exchangeBody(w, r, 8<<10)
	if err != nil {
		fail(w, 400, "invalid_activity_report_schedule")
		return
	}
	input, err := store.DecodeActivityReportSchedule(wire)
	if err != nil {
		fail(w, 400, "invalid_activity_report_schedule")
		return
	}
	release, ok := s.reportAuditSlot(w)
	if !ok {
		return
	}
	defer release()
	item, err := s.Service.DB.CreateActivityReportSchedule(r.Context(), identity, *input)
	if err != nil {
		failure(w, err)
		return
	}
	respond(w, 200, item)
}

func (s *Server) listActivityReportSchedules(w http.ResponseWriter, r *http.Request) {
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
	after := r.URL.Query().Get("after")
	if limit < 1 || limit > 100 || after != "" && !store.ValidID(after) {
		fail(w, 400, "invalid_activity_report_page")
		return
	}
	release, ok := s.reportAuditSlot(w)
	if !ok {
		return
	}
	defer release()
	page, err := s.Service.DB.ActivityReportSchedules(r.Context(), identity, after, limit)
	if err != nil {
		failure(w, err)
		return
	}
	respond(w, 200, page)
}

func (s *Server) getActivityReportSchedule(w http.ResponseWriter, r *http.Request) {
	identity, err := scope(r)
	if err != nil {
		failure(w, err)
		return
	}
	id := r.PathValue("schedule")
	if !store.ValidID(id) {
		fail(w, 400, "invalid_activity_report_schedule")
		return
	}
	item, err := s.Service.DB.ActivityReportSchedule(r.Context(), identity, id)
	if err != nil {
		failure(w, err)
		return
	}
	respond(w, 200, item)
}

func (s *Server) setActivityReportScheduleState(w http.ResponseWriter, r *http.Request) {
	identity, err := scope(r)
	if err != nil {
		failure(w, err)
		return
	}
	id, action := r.PathValue("schedule"), r.PathValue("action")
	if !store.ValidID(id) || action != "pause" && action != "resume" {
		fail(w, 400, "invalid_activity_report_schedule")
		return
	}
	wire, err := exchangeBody(w, r, 256)
	if err != nil {
		fail(w, 400, "invalid_activity_report_schedule_revision")
		return
	}
	revision, err := store.DecodeActivityReportScheduleRevision(wire)
	if err != nil {
		fail(w, 400, "invalid_activity_report_schedule_revision")
		return
	}
	release, ok := s.reportAuditSlot(w)
	if !ok {
		return
	}
	defer release()
	item, err := s.Service.DB.SetActivityReportScheduleState(r.Context(), identity, id, revision, action == "resume")
	if err != nil {
		failure(w, err)
		return
	}
	respond(w, 200, item)
}

func (s *Server) getActivityReportScheduleResult(w http.ResponseWriter, r *http.Request) {
	identity, err := scope(r)
	if err != nil {
		failure(w, err)
		return
	}
	id, raw := r.PathValue("schedule"), r.URL.Query().Get("due")
	due, err := time.Parse(time.RFC3339, raw)
	if !store.ValidID(id) || err != nil || due.Format(time.RFC3339) != raw || due.Location() != time.UTC {
		fail(w, 400, "invalid_activity_report_schedule_result")
		return
	}
	release, ok := s.reportAuditSlot(w)
	if !ok {
		return
	}
	defer release()
	request, result, err := (&audit.Service{DB: s.Service.DB}).ScheduledActivityReportResult(r.Context(), identity, id, due)
	if err != nil {
		failure(w, err)
		return
	}
	respond(w, 200, map[string]any{"selectors": request, "envelope": result.Envelope, "result_id": result.ID, "schedule_id": result.ScheduleID, "due": result.Due})
}
