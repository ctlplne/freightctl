package gateway

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// The edge's health view, on loopback only: not ready while no link waits
// (and a partner connecting then is refused, counted as no_link), ready
// once a link waits; the metrics count sessions by route and outcome and
// refusals by reason and name no client address; only GET /readyz and
// /metrics answer; and a health address that is not loopback is refused.
func TestGatewayHealthSaysWhetherAPartnerWouldBeCarried(t *testing.T) {
	target, _ := echoTarget(t)
	routes := []LinkRoute{{Name: "echo", Target: target}}
	p := start(t, []EdgeRoute{{Name: "echo"}}, routes, func(ec *EdgeConfig, lc *LinkConfig) {
		ec.HealthListen = "127.0.0.1:0"
		lc.Identity = Identity{}
	})
	addresses := p.edge.Addresses()
	health := "http://" + addresses[len(addresses)-1]
	client := &http.Client{Timeout: 5 * time.Second}
	get := func(method, path string) (int, string) {
		t.Helper()
		req, err := http.NewRequest(method, health+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}
	if code, body := get("GET", "/readyz"); code != http.StatusServiceUnavailable || !strings.Contains(body, `"reason":"no_link"`) || !strings.Contains(body, `"ready":false`) {
		t.Fatalf("readiness with no link: %d %s", code, body)
	}
	if got, err := roundTrip(t, p.routes["echo"], []byte("nobody carries this")); err == nil && len(got) != 0 {
		t.Fatalf("a session crossed with no link: %q", got)
	}
	_, metrics := get("GET", "/metrics")
	if !strings.Contains(metrics, `freightctl_gateway_refusals_total{route="echo",reason="no_link"} 1`) || !strings.Contains(metrics, "freightctl_gateway_idle_links 0") {
		t.Fatalf("metrics with no link: %s", metrics)
	}

	lc := &LinkConfig{Gateway: addresses[0], GatewayFingerprint: p.gateway.pin, Identity: Identity{p.link.cert, p.link.key}, Routes: routes, IdleLinks: 2, IdleTimeoutSeconds: 30}
	p.startLink(t, lc)
	p.waitIdle(t, 2)
	if code, body := get("GET", "/readyz"); code != http.StatusOK || !strings.Contains(body, `"ready":true`) {
		t.Fatalf("readiness with a link: %d %s", code, body)
	}
	// The log is held shut while the session ends, so the edge stops at the
	// line it writes about it. The counts must already agree by then: a
	// session counted as ended is never also counted as crossing.
	p.edgeLog.mu.Lock()
	held := true
	defer func() {
		if held {
			p.edgeLog.mu.Unlock()
		}
	}()
	data := []byte("carried and counted")
	if got, err := roundTrip(t, p.routes["echo"], data); err != nil || !bytes.Equal(got, data) {
		t.Fatalf("a session with a link: %q %v", got, err)
	}
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		_, metrics = get("GET", "/metrics")
		if strings.Contains(metrics, `freightctl_gateway_sessions_total{route="echo",outcome="closed"} 1`) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("metrics after a session: %s", metrics)
		}
	}
	for _, want := range []string{"# TYPE freightctl_gateway_idle_links gauge", `freightctl_gateway_active_sessions{route="echo"} 0`, "# TYPE freightctl_gateway_sessions_total counter"} {
		if !strings.Contains(metrics, want) {
			t.Fatalf("metrics lack %s: %s", want, metrics)
		}
	}
	p.edgeLog.mu.Unlock()
	held = false
	if strings.Contains(metrics, "127.0.0.1") || strings.Contains(metrics, target) {
		t.Fatal("the metrics name an address")
	}
	if code, _ := get("POST", "/readyz"); code != http.StatusMethodNotAllowed {
		t.Fatal("POST /readyz answered", code)
	}
	if code, _ := get("GET", "/sessions"); code != http.StatusNotFound {
		t.Fatal("an unknown path answered", code)
	}

	for _, address := range []string{"0.0.0.0:9090", "192.0.2.10:9090", "localhost:9090"} {
		c := *p.edge.cfg
		c.HealthListen = address
		if err := c.validate(); !errors.Is(err, ErrConfig) {
			t.Errorf("health_listen %s: %v", address, err)
		}
	}
}
