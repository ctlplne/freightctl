//go:build integration

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/admission"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/notify"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

// Other servers can be slow too. Ten people publish links while the mail
// relay takes the connection and then says nothing: they wait, and nobody
// else does. When the relay is gone, each link is recalled, as ever.
func TestASilentMailRelayKeepsNobodyElseWaiting(t *testing.T) {
	service, scope, credential, plain := browserAPI(t, time.Minute)
	relay, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	taken := make(chan net.Conn, 32)
	go func() {
		for {
			c, err := relay.Accept()
			if err != nil {
				close(taken)
				return
			}
			taken <- c
		}
	}()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: plain.Certificate().Raw})
	caRef := filepath.Join(t.TempDir(), "relay-ca.pem")
	if err = os.WriteFile(caRef, ca, 0o600); err != nil {
		t.Fatal(err)
	}
	s, server, _ := crowdServer(t, service, Options{LinkMail: &notify.LinkMail{SchemaVersion: 1, LinkBase: "https://files.corp.example", RecipientDomains: []string{"partner.example"},
		Relay: store.NotificationMail{Address: relay.Addr().String(), ServerName: "relay.corp.example", CAReference: caRef, CASHA256: secure.Digest(ca), From: "links@corp.example"}}})
	base := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	file, _, err := service.Accept(t.Context(), scope, "shared", 5, secure.Digest([]byte("notes")), bytes.NewReader([]byte("notes")))
	if err != nil {
		t.Fatal(err)
	}
	const people = 10
	answers := make(chan string, people)
	for i := range people {
		body, _ := json.Marshal(store.ShareInput{FileID: file.ID, FileName: "notes.txt", Recipient: "Ana", ExpiresInSeconds: 3600, MaxDownloads: 1, MailTo: "ana@partner.example"})
		r, _ := http.NewRequestWithContext(t.Context(), "POST", server.URL+base+"/shares", bytes.NewReader(body))
		for k, v := range map[string]string{"Authorization": "Bearer " + string(credential.Bytes), "Idempotency-Key": "mail-" + strconv.Itoa(i), "Content-Type": "application/json"} {
			r.Header.Set(k, v)
		}
		go func() {
			resp, err := (&http.Client{Transport: server.Client().Transport, Timeout: 60 * time.Second}).Do(r)
			if err != nil {
				answers <- err.Error()
				return
			}
			defer resp.Body.Close()
			answer, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<12))
			answers <- strconv.Itoa(resp.StatusCode) + " " + string(answer)
		}()
	}
	var silent []net.Conn
	for range people {
		select {
		case c := <-taken:
			silent = append(silent, c)
		case answer := <-answers:
			t.Fatal("a link was answered before the relay was asked:", answer)
		case <-time.After(20 * time.Second):
			t.Fatalf("%d of %d people reached the relay; the others wait for a turn", len(silent), people)
		}
	}
	for range 5 {
		exchangeAPIRequest(t, server, "GET", base+"/identity", nil, map[string]string{"Authorization": "Bearer " + string(credential.Bytes)}, nil, 200)
	}
	if s.door.Inside() < people {
		t.Fatal("somebody stopped waiting for the relay:", s.door.Inside())
	}
	relay.Close()
	for _, c := range silent {
		c.Close()
	}
	for range people {
		if answer := <-answers; !strings.HasPrefix(answer, "502 ") || !strings.Contains(answer, "share_mail_failed") {
			t.Fatal("a link whose mail failed:", answer)
		}
	}
	if len(s.turns) != 0 {
		t.Fatal("turns left behind:", len(s.turns))
	}
}

// Requests that hold a database connection while another server works, and
// those that read whole files, each have their own few turns. When those are
// taken, one more is told to come back, and everybody else is served.
func TestSlowErrandsKeepTheirOwnTurns(t *testing.T) {
	service, scope, credential, _ := browserAPI(t, time.Minute)
	s, server, _ := crowdServer(t, service, Options{})
	base := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	id, hash := secure.NewID(), strings.Repeat("ab", 32)
	contract := `{"definition_hash":"` + hash + `"}`
	onward, err := json.Marshal(workflow.OnwardReconcileRequest{OnwardLookup: workflow.OnwardLookup{Start: workflow.OnwardStart{ReviewHash: hash}, ReceiptKey: "k"}, RunID: id, DeliveryID: id})
	if err != nil {
		t.Fatal(err)
	}
	type route struct{ method, path, body string }
	pools := map[*admission.Pool][]route{
		&s.errandTurns: {
			{"POST", "/workflow-runs/" + id + "/work", ""},
			{"POST", "/workflow-runs/" + id + "/refresh", ""},
			{"POST", "/workflow-collections/" + id + "/work", contract},
			{"POST", "/workflow-schedule-arrivals/" + id + "/probe", contract},
			{"POST", "/onboarding-probes/" + id + "/work", contract},
			{"POST", "/checks/" + id + "/run", ""},
			{"POST", "/ai/jobs/" + id + "/generate", ""},
			{"POST", "/onward/reconcile", string(onward)},
		},
		&s.longTurns: {
			{"POST", "/uploads/" + id + "/complete", ""},
			{"POST", "/rechecks/" + id + "/copy", ""},
			{"POST", "/exchange-copies", "{}"},
			{"GET", "/custody/reconcile", ""},
		},
	}
	ask := func(x route) string {
		r, _ := http.NewRequestWithContext(t.Context(), x.method, server.URL+base+x.path, strings.NewReader(x.body))
		for k, v := range map[string]string{"Authorization": "Bearer " + string(credential.Bytes), "Idempotency-Key": "errand-" + secure.NewID(), "Content-Type": "application/json"} {
			r.Header.Set(k, v)
		}
		resp, err := server.Client().Do(r)
		if err != nil {
			return err.Error()
		}
		defer resp.Body.Close()
		answer, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
		return strconv.Itoa(resp.StatusCode) + " " + resp.Header.Get("Retry-After") + " " + string(answer)
	}
	for pool, routes := range pools {
		for _, x := range routes {
			if answer := ask(x); strings.Contains(answer, "capacity_busy") {
				t.Fatalf("%s %s with free turns: %s", x.method, x.path, answer)
			}
		}
		for range cap(*pool) {
			*pool <- struct{}{}
		}
		answers := make(chan [2]string, len(routes))
		for _, x := range routes {
			go func() { answers <- [2]string{x.method + " " + x.path, ask(x)} }()
		}
		ctx, stop := context.WithTimeout(t.Context(), turnWait/2)
		for ctx.Err() == nil {
			if answer := ask(route{"GET", "/identity", ""}); !strings.HasPrefix(answer, "200 ") {
				t.Fatal("an account waited for somebody's errand:", answer)
			}
		}
		stop()
		for range routes {
			if a := <-answers; !strings.HasPrefix(a[1], "503 1 ") || !strings.Contains(a[1], `"capacity_busy"`) {
				t.Errorf("%s with no turn left: %s", a[0], a[1])
			}
		}
		for range cap(*pool) {
			<-*pool
		}
	}
	if len(s.turns) != 0 {
		t.Fatal("turns left behind:", len(s.turns))
	}
}
