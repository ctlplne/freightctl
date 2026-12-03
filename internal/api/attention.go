package api

import (
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/freightctl/internal/metrics"
	"github.com/ctlplne/freightctl/internal/store"
)

// attention returns the caller's permission-filtered operational attention
// list. A section the caller cannot read says visible=false, not "empty".
func (s *Server) attention(w http.ResponseWriter, r *http.Request) {
	out, ok := s.readAttention(w, r)
	if ok {
		respond(w, 200, out)
	}
}

// attentionMetrics is the same list as counts in the Prometheus text format,
// so a stock Prometheus holding a tenant credential can alert on missing
// files, deadlines, expiring credentials, held files and stuck deliveries.
//
// ELI5: the attention page is a to-do list you have to open; this is a
// counter on the wall that an alarm can watch. It says "two expected files
// missed their deadline", never which ones: labels are the fixed section
// kind and the state word, never resource IDs or labels. The scrape uses the
// caller's own permissions, so it can never count what the caller could not
// read, and a hidden section reads visible 0 instead of a reassuring zero.
func (s *Server) attentionMetrics(w http.ResponseWriter, r *http.Request) {
	out, ok := s.readAttention(w, r)
	if !ok {
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(200)
	_ = metrics.WriteGauges(w, attentionGauges(out))
}

func (s *Server) readAttention(w http.ResponseWriter, r *http.Request) (*store.Attention, bool) {
	identity, err := scope(r)
	if err != nil {
		failure(w, err)
		return nil, false
	}
	seconds := int64(86400)
	if raw := r.URL.Query().Get("horizon_seconds"); raw != "" {
		seconds, err = strconv.ParseInt(raw, 10, 64)
		if err != nil || seconds < 3600 || seconds > 90*86400 || strconv.FormatInt(seconds, 10) != raw {
			fail(w, 400, "invalid_attention_horizon")
			return nil, false
		}
	}
	release, ok := s.reportAuditSlot(w)
	if !ok {
		return nil, false
	}
	defer release()
	out, err := s.Service.DB.Attention(r.Context(), identity, time.Duration(seconds)*time.Second)
	if err != nil {
		failure(w, err)
		return nil, false
	}
	return out, true
}

var attentionState = regexp.MustCompile(`^[a-z_]{1,32}$`)

// AttentionState is the leading state word of an item's detail, such as
// expired, missed_deadline, ambiguous or held. Details are database-built
// from fixed words, so the label vocabulary is bounded by the code.
func AttentionState(detail string) string {
	word, _, _ := strings.Cut(detail, " ")
	word, _, _ = strings.Cut(word, ":")
	if !attentionState.MatchString(word) {
		return "other"
	}
	return word
}

func attentionGauges(a *store.Attention) []metrics.Gauge {
	gauges := []metrics.Gauge{{Name: "freightctl_attention_horizon_seconds", Help: "Look-ahead window, in seconds, used for deadline and expiry sections in this scrape.", Value: float64(a.Horizon)}}
	flag := func(b bool) float64 {
		if b {
			return 1
		}
		return 0
	}
	for i, section := range a.Sections {
		g := metrics.Gauge{Name: "freightctl_attention_visible", Labels: [][2]string{{"kind", section.Kind}}, Value: flag(section.Visible)}
		if i == 0 {
			g.Help = "1 when the scrape credential may read this attention section. 0 means it cannot, so its counts are absent rather than zero."
		}
		gauges = append(gauges, g)
	}
	for i, section := range a.Sections {
		g := metrics.Gauge{Name: "freightctl_attention_truncated", Labels: [][2]string{{"kind", section.Kind}}, Value: flag(section.Truncated)}
		if i == 0 {
			g.Help = "1 when the section holds more items than the 20 listed, so its counts are a lower bound."
		}
		gauges = append(gauges, g)
	}
	first := true
	for _, section := range a.Sections {
		if !section.Visible {
			continue
		}
		g := metrics.Gauge{Name: "freightctl_attention_section_items", Labels: [][2]string{{"kind", section.Kind}}, Value: float64(len(section.Items))}
		if first {
			g.Help, first = "Items listed in a readable attention section (at most 20; see freightctl_attention_truncated).", false
		}
		gauges = append(gauges, g)
	}
	first = true
	for _, section := range a.Sections {
		counts := map[string]int{}
		for _, item := range section.Items {
			counts[AttentionState(item.Detail)]++
		}
		states := make([]string, 0, len(counts))
		for state := range counts {
			states = append(states, state)
		}
		sort.Strings(states)
		for _, state := range states {
			g := metrics.Gauge{Name: "freightctl_attention_items", Labels: [][2]string{{"kind", section.Kind}, {"state", state}}, Value: float64(counts[state])}
			if first {
				g.Help, first = "Listed attention items by section kind and leading state word, such as collection_missing/missed_deadline or credential_expiry/expired.", false
			}
			gauges = append(gauges, g)
		}
	}
	return gauges
}
