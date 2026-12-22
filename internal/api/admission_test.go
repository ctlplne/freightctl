package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/admission"
	"github.com/ctlplne/freightctl/internal/custody"
)

const shareTenant = "11111111-1111-4111-8111-111111111111"

func TestSharesAreCountedByTheNamedTenant(t *testing.T) {
	for path, want := range map[string]string{
		"/v1/tenants/" + shareTenant + "/partners/x/files": shareTenant,
		"/v1/tenants/" + shareTenant:                       shareTenant,
		"/v1/shared/" + shareTenant + "/p/forms/f":         shareTenant,
		"/v1/tenants/not-an-id/partners/x/files":           "",
		"/v1/browser/session":                              "",
		"/assets/app.js":                                   "",
		"/":                                                "",
	} {
		if got := pathTenant(path); got != want {
			t.Errorf("%s: %q, want %q", path, got, want)
		}
	}
}

// A limit nobody can work with is refused at the start.
func TestRequestLimitIsChecked(t *testing.T) {
	for limit, valid := range map[int]bool{0: true, MinMaxRequests: true, MaxMaxRequests: true, MinMaxRequests - 1: false, MaxMaxRequests + 1: false, -1: false} {
		s, _ := newServer(&custody.Service{}, nil, Options{BrowserSessionLifetime: time.Minute, MaxRequests: limit})
		if (s != nil) != valid {
			t.Errorf("limit %d: accepted %v", limit, s != nil)
		}
	}
}

// The turn ends with the first byte of the real answer, however a handler
// sends it, and not with an interim one.
func TestAnAnswerEndsTheTurn(t *testing.T) {
	for name, answer := range map[string]func(*statusRecorder){
		"a status":    func(w *statusRecorder) { w.WriteHeader(http.StatusNoContent) },
		"bytes":       func(w *statusRecorder) { _, _ = w.Write([]byte("x")) },
		"copied from": func(w *statusRecorder) { _, _ = w.ReadFrom(http.NoBody) },
	} {
		turns := admission.NewPool(1)
		work := admission.NewTurn(turns)
		if !work.Take(t.Context(), time.Second) {
			t.Fatal("no turn")
		}
		w := &statusRecorder{ResponseWriter: httptest.NewRecorder(), turn: work}
		w.WriteHeader(http.StatusEarlyHints)
		if len(turns) != 1 {
			t.Fatal(name, "- an interim answer ended the turn")
		}
		answer(w)
		if len(turns) != 0 {
			t.Fatal(name, "- the turn outlived the start of the answer")
		}
	}
}
