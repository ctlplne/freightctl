//go:build integration

package api

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

// A server that is full says so and says when to come back, still answers
// its probes and its scrape, and still has room for clients from elsewhere:
// one address may hold only its share.
func TestAFullServerStillServesOthersAndAnswersProbes(t *testing.T) {
	service, scope, credential, _, _ := browserAPIWithReferences(t, time.Minute)
	scrape := strings.Repeat("a1", 32)
	s, server, narrow := crowdServer(t, service, Options{MaxRequests: 16, MetricsTokenDigest: secure.Digest([]byte(scrape))})
	identity := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner + "/identity"
	account := "Bearer " + string(credential.Bytes)

	// The same server reached from a second address.
	elsewhere, elsewhereURL := server.Client(), server.URL
	if listener, err := net.Listen("tcp", "[::1]:0"); err == nil {
		second := httptest.NewUnstartedServer(server.Config.Handler)
		second.Listener.Close()
		second.Listener = listener
		second.StartTLS()
		t.Cleanup(second.Close)
		elsewhere, elsewhereURL = second.Client(), second.URL
	} else {
		transport := server.Client().Transport.(*http.Transport).Clone()
		transport.DialContext = (&net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 2)}}).DialContext
		elsewhere = &http.Client{Transport: transport}
	}
	ask := func(client *http.Client, url, authorization string, want int) (string, http.Header) {
		t.Helper()
		r, _ := http.NewRequestWithContext(t.Context(), "GET", url, nil)
		if authorization != "" {
			r.Header.Set("Authorization", authorization)
		}
		resp, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if resp.StatusCode != want {
			t.Fatalf("%s: %d, want %d: %.200s", url, resp.StatusCode, want, body)
		}
		return string(body), resp.Header
	}
	// ask first, so that no idle connection of the crowd is reused.
	ask(server.Client(), server.URL+identity, account, 200)

	ctx, leave := context.WithCancel(t.Context())
	defer leave()
	share := 16 / 4
	for range share {
		reader, writer := io.Pipe()
		defer writer.Close()
		go func() { _, _ = writer.Write([]byte("{")) }()
		r, _ := http.NewRequestWithContext(ctx, "POST", server.URL+"/v1/tenants/x/partners/y/browser-session", reader)
		r.ContentLength = 100
		go func() {
			if resp, err := narrow.Do(r); err == nil {
				resp.Body.Close()
			}
		}()
	}
	for deadline := time.Now().Add(10 * time.Second); s.door.Inside() != share; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("inside:", s.door.Inside())
		}
	}
	answer, header := ask(server.Client(), server.URL+identity, account, 503)
	if !strings.Contains(answer, `"capacity_busy"`) || header.Get("Retry-After") != "1" {
		t.Fatal("a full server must say when to come back:", answer, header.Get("Retry-After"))
	}
	ask(server.Client(), server.URL+"/healthz", "", 200)
	ask(server.Client(), server.URL+"/readyz", "", 200)
	metrics, _ := ask(server.Client(), server.URL+"/metrics", "Bearer "+scrape, 200)
	for _, want := range []string{"freightctl_http_places 16", "freightctl_http_places_in_use 4", "freightctl_http_in_flight 0", "freightctl_http_capacity 8", `freightctl_http_rejected_total{reason="address_share_busy"} 1`} {
		if !strings.Contains(metrics, want) {
			t.Fatalf("missing %q in:\n%s", want, metrics)
		}
	}
	ask(elsewhere, elsewhereURL+identity, account, 200)
	leave()
	for deadline := time.Now().Add(10 * time.Second); s.door.Inside() != 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("places are still taken:", s.door.Inside())
		}
	}
	ask(server.Client(), server.URL+identity, account, 200)
}

// While every turn is taken, a request waits for the next one instead of
// being sent away, and is told to come back only when none comes. Guests
// wait for their own few turns and cannot keep an account waiting. A file
// being downloaded takes a turn for each part it reads.
func TestRequestsWaitForTheirTurn(t *testing.T) {
	service, scope, credential, _, _ := browserAPIWithReferences(t, time.Minute)
	service.MaxFile, service.MaxStored = 64<<20, 1<<30
	s, server, _ := crowdServer(t, service, Options{})
	base := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	get := func(path string) (*http.Response, error) {
		r, _ := http.NewRequestWithContext(t.Context(), "GET", server.URL+path, nil)
		r.Header.Set("Authorization", "Bearer "+string(credential.Bytes))
		return server.Client().Do(r)
	}
	type outcome struct {
		code int
		body string
		took time.Duration
	}
	request := func(path string) chan outcome {
		done := make(chan outcome, 1)
		began := time.Now()
		go func() {
			resp, err := get(path)
			if err != nil {
				done <- outcome{body: err.Error()}
				return
			}
			defer resp.Body.Close()
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
			done <- outcome{resp.StatusCode, string(body), time.Since(began)}
		}()
		return done
	}
	occupy := func(pool chan struct{}) (free func()) {
		for range cap(pool) {
			pool <- struct{}{}
		}
		return func() {
			for range cap(pool) {
				<-pool
			}
		}
	}

	free := occupy(s.turns)
	waiting := request(base + "/identity")
	select {
	case o := <-waiting:
		t.Fatal("served without a turn:", o.code, o.body)
	case <-time.After(300 * time.Millisecond):
	}
	free()
	if o := <-waiting; o.code != 200 {
		t.Fatal("a request that waited:", o.code, o.body)
	}
	free = occupy(s.turns)
	if o := <-request(base + "/identity"); o.code != 503 || !strings.Contains(o.body, "capacity_busy") || o.took < turnWait || o.took > turnWait+5*time.Second {
		t.Fatal("no turn came:", o.code, o.body, o.took)
	}
	free()

	free = occupy(s.guestTurns)
	guest := request("/v1/shared/" + scope.Tenant + "/" + scope.Partner + "/branding")
	for range 20 {
		if o := <-request(base + "/identity"); o.code != 200 || o.took > 3*time.Second {
			t.Fatal("guests kept an account waiting:", o.code, o.body, o.took)
		}
	}
	if o := <-guest; o.code != 503 || !strings.Contains(o.body, "share_capacity_busy") {
		t.Fatal("a guest beyond the guests' turns:", o.code, o.body)
	}
	free()

	content := make([]byte, 24<<20)
	secure.FillRandom(content)
	file, _, err := service.Accept(t.Context(), scope, "in-parts", int64(len(content)), secure.Digest(content), bytes.NewReader(content))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := get(base + "/files/" + file.ID)
	if err != nil || resp.StatusCode != 200 {
		t.Fatal(err, resp)
	}
	defer resp.Body.Close()
	free = occupy(s.turns)
	var arrived atomic.Int64
	received := make(chan []byte, 1)
	go func() {
		data, _ := io.ReadAll(io.TeeReader(resp.Body, counted{&arrived}))
		received <- data
	}()
	// What was on its way still arrives; then nothing more may come.
	last, since := int64(-1), time.Now()
	for time.Since(since) < time.Second {
		time.Sleep(20 * time.Millisecond)
		if n := arrived.Load(); n != last {
			last, since = n, time.Now()
		}
	}
	if last >= int64(len(content)) {
		t.Fatal("a download read its file without a turn")
	}
	free()
	if data := <-received; !bytes.Equal(data, content) {
		t.Fatal("the download differs after waiting:", len(data))
	}
	if len(s.turns) != 0 || len(s.guestTurns) != 0 {
		t.Fatal("turns left behind", len(s.turns), len(s.guestTurns))
	}
}

type counted struct{ n *atomic.Int64 }

func (c counted) Write(p []byte) (int, error) { c.n.Add(int64(len(p))); return len(p), nil }
