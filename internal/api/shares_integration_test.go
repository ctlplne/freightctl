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
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestShareLinksOverHTTPSWithStockCurl issues links under ordinary account
// authority and retrieves them with the system's stock curl, an independent
// HTTP client that knows nothing of freightctl: it admits with the passcode,
// then saves the file under the server-supplied name.
func TestShareLinksOverHTTPSWithStockCurl(t *testing.T) {
	service, scope, admin, server := browserAPI(t, time.Minute)
	ctx := context.Background()
	content := make([]byte, 8<<20)
	secure.FillRandom(content)
	file, _, err := service.Accept(ctx, scope, "share-source", int64(len(content)), secure.Digest(content), bytes.NewReader(content))
	if err != nil {
		t.Fatal(err)
	}
	base := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	bearer := func(key string) map[string]string {
		h := map[string]string{"Authorization": "Bearer " + string(admin.Bytes), "Content-Type": "application/json"}
		if key != "" {
			h["Idempotency-Key"] = key
		}
		return h
	}
	issue := func(key string, max int) store.ShareIssue {
		t.Helper()
		body, _ := json.Marshal(store.ShareInput{FileID: file.ID, FileName: "q4-manifest.bin", Recipient: "Acme receiving desk", ExpiresInSeconds: 3600, MaxDownloads: max})
		response, raw := exchangeAPIRequest(t, server, "POST", base+"/shares", nil, bearer(key), body, 201)
		var v store.ShareIssue
		if json.Unmarshal(raw, &v) != nil || len(v.Secret) != 64 || len(v.Passcode) != 11 || response.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("issue: %s", raw)
		}
		return v
	}
	share := issue("share-curl", 2)
	body, _ := json.Marshal(store.ShareInput{FileID: file.ID, FileName: "q4-manifest.bin", Recipient: "Acme receiving desk", ExpiresInSeconds: 3600, MaxDownloads: 2})
	if _, raw := exchangeAPIRequest(t, server, "POST", base+"/shares", nil, bearer("share-curl"), body, 200); strings.Contains(string(raw), share.Secret) || strings.Contains(string(raw), share.Passcode) {
		t.Fatal("a replay showed the secrets again")
	}
	exchangeAPIRequest(t, server, "POST", base+"/shares", nil, bearer("share-bad"), []byte(`{"file_id":"`+file.ID+`","file_name":"x","recipient":"x","expires_in_seconds":3600,"max_downloads":1,"extra":true}`), 400)

	// Stock curl as the recipient. Secrets go through files, never argv.
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	if err = os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	shared := "/v1/shared/" + scope.Tenant + "/" + scope.Partner + "/" + share.Share.ID
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	curl := func(work string, args ...string) (string, string) {
		t.Helper()
		cmd := exec.Command("curl", append([]string{"--silent", "--show-error", "--cacert", ca, "--max-time", "20"}, args...)...)
		cmd.Dir = work
		var out, errOut bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errOut
		if err := cmd.Run(); err != nil {
			t.Fatalf("curl: %v %s", err, errOut.String())
		}
		return out.String(), errOut.String()
	}
	admissionBody := write("admit.json", `{"secret":"`+share.Secret+`","passcode":"`+strings.ToLower(share.Passcode)+`"}`)
	out, _ := curl(dir, "--fail-with-body", "-H", "Content-Type: application/json", "--data-binary", "@"+admissionBody, server.URL+shared+"/retrievals")
	var admitted ShareAdmission
	if json.Unmarshal([]byte(out), &admitted) != nil || admitted.FileSize != int64(len(content)) || admitted.FileName != "q4-manifest.bin" || admitted.DownloadsRemaining != 1 || admitted.TicketSeconds != 60 {
		t.Fatalf("admission: %s", out)
	}
	header := write("secret.header", shareSecretHeader+": "+share.Secret+"\n")
	saveDir := filepath.Join(dir, "saved")
	if err = os.Mkdir(saveDir, 0700); err != nil {
		t.Fatal(err)
	}
	curl(saveDir, "--fail", "-H", "@"+header, "--remote-name", "--remote-header-name", server.URL+admitted.Download)
	saved, err := os.ReadFile(filepath.Join(saveDir, "q4-manifest.bin"))
	if err != nil || !bytes.Equal(saved, content) {
		t.Fatal("curl did not save the exact bytes under the shared name", err)
	}
	// The ticket is single use.
	if out, _ = curl(dir, "-H", "@"+header, "--write-out", "%{http_code}", "--output", "/dev/null", server.URL+admitted.Download); out != "410" {
		t.Fatalf("ticket reuse answered %s", out)
	}

	statusOf := func(id string) store.Share {
		t.Helper()
		_, raw := exchangeAPIRequest(t, server, "GET", base+"/shares/"+id, nil, bearer(""), nil, 200)
		var s store.Share
		if json.Unmarshal(raw, &s) != nil {
			t.Fatalf("status: %s", raw)
		}
		return s
	}
	if s := statusOf(share.Share.ID); s.Downloads != 1 || s.Completed != 1 || len(s.Retrievals) != 1 || s.Retrievals[0].State != "completed" || s.Retrievals[0].BytesSent != int64(len(content)) {
		t.Fatalf("after curl: %+v", s)
	}

	// A recipient who hangs up early is recorded as interrupted, not done.
	admit := func(secret, passcode string, expected int) (ShareAdmission, []byte) {
		t.Helper()
		b, _ := json.Marshal(map[string]string{"secret": secret, "passcode": passcode})
		_, raw := exchangeAPIRequest(t, server, "POST", shared+"/retrievals", nil, map[string]string{"Content-Type": "application/json"}, b, expected)
		var a ShareAdmission
		if expected == 200 && json.Unmarshal(raw, &a) != nil {
			t.Fatalf("admission: %s", raw)
		}
		return a, raw
	}
	second, _ := admit(share.Secret, share.Passcode, 200)
	request, _ := http.NewRequest("GET", server.URL+second.Download, nil)
	request.Header.Set(shareSecretHeader, share.Secret)
	response, err := server.Client().Do(request)
	if err != nil || response.StatusCode != 200 {
		t.Fatal("second stream", err)
	}
	if _, err = io.CopyN(io.Discard, response.Body, 256<<10); err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	server.Client().CloseIdleConnections()
	deadline := time.Now().Add(15 * time.Second)
	for {
		s := statusOf(share.Share.ID)
		if len(s.Retrievals) == 2 && s.Retrievals[1].State == "interrupted" && s.Retrievals[1].BytesSent < int64(len(content)) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("hang-up not recorded as interrupted: %+v", s.Retrievals)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if _, raw := admit(share.Secret, share.Passcode, 410); string(raw) != `{"error":"share_used_up"}`+"\n" {
		t.Fatalf("download limit: %s", raw)
	}

	// A recall stops a download already streaming at its next bounded read.
	// The client keeps a small receive window so the server cannot have
	// written the whole 8 MiB ahead of it.
	mid := issue("share-midstream", 1)
	midShared := "/v1/shared/" + scope.Tenant + "/" + scope.Partner + "/" + mid.Share.ID
	b, _ := json.Marshal(map[string]string{"secret": mid.Secret, "passcode": mid.Passcode})
	_, raw := exchangeAPIRequest(t, server, "POST", midShared+"/retrievals", nil, nil, b, 200)
	var midTicket ShareAdmission
	if json.Unmarshal(raw, &midTicket) != nil {
		t.Fatalf("mid-stream admission: %s", raw)
	}
	slow := server.Client().Transport.(*http.Transport).Clone()
	slow.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		c, err := (&net.Dialer{}).DialContext(ctx, network, address)
		if tcp, ok := c.(*net.TCPConn); ok {
			tcp.SetReadBuffer(4096)
		}
		return c, err
	}
	defer slow.CloseIdleConnections()
	request, _ = http.NewRequest("GET", server.URL+midTicket.Download, nil)
	request.Header.Set(shareSecretHeader, mid.Secret)
	response, err = (&http.Client{Transport: slow, Timeout: 30 * time.Second}).Do(request)
	if err != nil || response.StatusCode != 200 {
		t.Fatal("mid-stream download", err)
	}
	first, err := io.CopyN(io.Discard, response.Body, 256<<10)
	if err != nil {
		t.Fatal(err)
	}
	exchangeAPIRequest(t, server, "POST", base+"/shares/"+mid.Share.ID+"/recall", nil, bearer("recall-midstream"), nil, 200)
	rest, err := io.Copy(io.Discard, response.Body)
	response.Body.Close()
	if err == nil || first+rest >= int64(len(content)) {
		t.Fatalf("a recalled download kept streaming: %d bytes, %v", first+rest, err)
	}
	for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		s := statusOf(mid.Share.ID)
		if s.Status == "recalled" && len(s.Retrievals) == 1 && s.Retrievals[0].State == "interrupted" && s.Retrievals[0].BytesSent < int64(len(content)) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("mid-stream recall not recorded: %+v", s)
		}
	}

	// Refusals a recipient can act on.
	other := issue("share-refusals", 3)
	otherShared := "/v1/shared/" + scope.Tenant + "/" + scope.Partner + "/" + other.Share.ID
	exchangeAPIRequest(t, server, "POST", otherShared+"/retrievals", nil, map[string]string{"Content-Type": "application/json"}, []byte(`{"secret":"`+other.Secret+`"}`), 401)
	if _, raw := exchangeAPIRequest(t, server, "POST", otherShared+"/retrievals", nil, nil, []byte(`{"secret":"`+other.Secret+`","passcode":"ZZZZZ-ZZZZZ"}`), 401); string(raw) != `{"error":"share_passcode_rejected"}`+"\n" {
		t.Fatalf("wrong passcode: %s", raw)
	}
	if _, raw := exchangeAPIRequest(t, server, "POST", otherShared+"/retrievals", nil, nil, []byte(`{"secret":"`+strings.Repeat("ab", 32)+`","passcode":"`+other.Passcode+`"}`), 404); string(raw) != `{"error":"share_not_found"}`+"\n" {
		t.Fatalf("wrong secret: %s", raw)
	}
	exchangeAPIRequest(t, server, "POST", otherShared+"/retrievals", nil, nil, []byte(`{"secret":"`+other.Secret+`","passcode":"`+other.Passcode+`","x":1}`), 400)
	// A recipient who also has a signed-in session needs no CSRF token here:
	// the link secret, not the session, is the authority.
	cookie, _ := loginBrowser(t, server, scope, admin)
	b, _ = json.Marshal(map[string]string{"secret": other.Secret, "passcode": other.Passcode})
	response, raw = exchangeAPIRequest(t, server, "POST", otherShared+"/retrievals", cookie, map[string]string{"Origin": server.URL}, b, 200)
	var pending ShareAdmission
	if json.Unmarshal(raw, &pending) != nil {
		t.Fatalf("admission with a session cookie: %s", raw)
	}
	var ticketCookie *http.Cookie
	for _, c := range response.Cookies() {
		if c.Name == shareSecretCookie {
			ticketCookie = c
		}
	}
	if ticketCookie == nil || !ticketCookie.HttpOnly || !ticketCookie.Secure || ticketCookie.SameSite != http.SameSiteStrictMode || ticketCookie.Path != otherShared+"/retrievals/"+pending.RetrievalID || ticketCookie.Path != pending.Download || ticketCookie.MaxAge != 60 {
		t.Fatal("missing or incorrectly scoped ticket cookie")
	}
	// Recall ends it before the bytes are requested.
	_, raw = exchangeAPIRequest(t, server, "POST", base+"/shares/"+other.Share.ID+"/recall", nil, bearer("recall-other"), nil, 200)
	var recalled store.ShareResult
	if json.Unmarshal(raw, &recalled) != nil || recalled.Share.Status != "recalled" {
		t.Fatalf("recall: %s", raw)
	}
	if _, raw = exchangeAPIRequest(t, server, "GET", pending.Download, ticketCookie, nil, nil, 410); string(raw) != `{"error":"share_recalled"}`+"\n" {
		t.Fatalf("recalled stream: %s", raw)
	}
	exchangeAPIRequest(t, server, "POST", base+"/shares/"+other.Share.ID+"/recall", nil, bearer("recall-other-2"), nil, 410)

	// Only the creator sees a link, and only accounts with deliver issue one.
	readerPath := filepath.Join(t.TempDir(), "reader")
	if err = secure.WriteToken(readerPath); err != nil {
		t.Fatal(err)
	}
	reader, err := secure.ReadSecret(readerPath, 64)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if _, err = service.DB.ChangeAccount(ctx, scope, "create-reader", store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: secure.Digest(reader.Bytes),
		Policy: &store.AccountPolicy{Label: "reader", Root: "/", Permissions: []string{"read", "list"}}}); err != nil {
		t.Fatal(err)
	}
	readerHeaders := map[string]string{"Authorization": "Bearer " + string(reader.Bytes), "Idempotency-Key": "reader-share"}
	exchangeAPIRequest(t, server, "POST", base+"/shares", nil, readerHeaders, body, 403)
	exchangeAPIRequest(t, server, "GET", base+"/shares/"+share.Share.ID, nil, map[string]string{"Authorization": "Bearer " + string(reader.Bytes)}, nil, 404)
	_, raw = exchangeAPIRequest(t, server, "GET", base+"/shares", nil, bearer(""), nil, 200)
	var list struct {
		Shares []store.Share `json:"shares"`
	}
	if json.Unmarshal(raw, &list) != nil || len(list.Shares) != 3 || list.Shares[0].ID != other.Share.ID || list.Shares[1].ID != mid.Share.ID || list.Shares[2].Status != "used_up" {
		t.Fatalf("list: %s", raw)
	}
	if strings.Contains(string(raw), share.Secret) || strings.Contains(string(raw), share.Passcode) {
		t.Fatal("the list leaked a secret")
	}
}
