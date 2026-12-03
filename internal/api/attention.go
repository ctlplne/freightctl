package api

import (
	"net/http"
	"strconv"
	"time"
)

// attention returns the caller's permission-filtered operational attention
// list. A section the caller cannot read says visible=false, not "empty".
func (s *Server) attention(w http.ResponseWriter, r *http.Request) {
	identity, err := scope(r)
	if err != nil {
		failure(w, err)
		return
	}
	seconds := int64(86400)
	if raw := r.URL.Query().Get("horizon_seconds"); raw != "" {
		seconds, err = strconv.ParseInt(raw, 10, 64)
		if err != nil || seconds < 3600 || seconds > 90*86400 || strconv.FormatInt(seconds, 10) != raw {
			fail(w, 400, "invalid_attention_horizon")
			return
		}
	}
	release, ok := s.reportAuditSlot(w)
	if !ok {
		return
	}
	defer release()
	out, err := s.Service.DB.Attention(r.Context(), identity, time.Duration(seconds)*time.Second)
	if err != nil {
		failure(w, err)
		return
	}
	respond(w, 200, out)
}
