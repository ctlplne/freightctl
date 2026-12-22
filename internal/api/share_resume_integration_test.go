//go:build integration

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestShareDownloadResumesWithStockCurl: a share link's download is cut
// part way and stock curl continues it with -C - (Range: bytes=N-), like
// picking a book up at the page you stopped on: 206 Partial Content, the
// exact file, one download used. The link allowed one download, so a new
// passcode entry is then refused, and the finished retrieval cannot be
// replayed. On a second link, a resume from beyond the bytes sent, one
// whose If-Range names another file, and one from the start after most of
// the file was sent are each refused (416), and a resume from where the
// client stopped still works.
func TestShareDownloadResumesWithStockCurl(t *testing.T) {
	service, scope, admin, server := browserAPI(t, time.Minute)
	ctx := context.Background()
	if service.MaxFile < 64<<20 {
		service.MaxFile = 64 << 20
	}
	if service.MaxStored < 256<<20 {
		service.MaxStored = 256 << 20
	}
	content := make([]byte, 64<<20)
	secure.FillRandom(content)
	file, _, err := service.Accept(ctx, scope, "resume-source", int64(len(content)), secure.Digest(content), bytes.NewReader(content))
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
		body, _ := json.Marshal(store.ShareInput{FileID: file.ID, FileName: "estate.bin", Recipient: "Acme receiving desk", ExpiresInSeconds: 3600, MaxDownloads: max})
		_, raw := exchangeAPIRequest(t, server, "POST", base+"/shares", nil, bearer(key), body, 201)
		var v store.ShareIssue
		if json.Unmarshal(raw, &v) != nil || len(v.Secret) != 64 {
			t.Fatalf("issue: %s", raw)
		}
		return v
	}
	status := func(id string) store.Share {
		t.Helper()
		_, raw := exchangeAPIRequest(t, server, "GET", base+"/shares/"+id, nil, bearer(""), nil, 200)
		var v store.Share
		if err := json.Unmarshal(raw, &v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	completedStatus := func(id string) store.Share {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
			s := status(id)
			if len(s.Retrievals) == 1 && s.Retrievals[0].State == "completed" {
				return s
			}
			if time.Now().After(deadline) {
				t.Fatalf("server did not commit the download finish: %+v", s.Retrievals)
			}
		}
	}
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	if err = os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	write := func(name, text string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	// command is stock curl with the link secret from a private header file;
	// curl runs it and returns its exit code and the HTTP status.
	command := func(share store.ShareIssue, args ...string) *exec.Cmd {
		t.Helper()
		header := write("secret-"+share.Share.ID+".header", shareSecretHeader+": "+share.Secret+"\n")
		return exec.Command("curl", append([]string{"--silent", "--show-error", "--cacert", ca, "-H", "@" + header, "--write-out", "%{http_code}"}, args...)...)
	}
	curl := func(share store.ShareIssue, args ...string) (int, string) {
		t.Helper()
		cmd := command(share, args...)
		var out bytes.Buffer
		cmd.Stdout = &out
		err := cmd.Run()
		code := 0
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			code = exit.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		return code, out.String()
	}
	admit := func(share store.ShareIssue, expected int) string {
		t.Helper()
		shared := "/v1/shared/" + scope.Tenant + "/" + scope.Partner + "/" + share.Share.ID
		body := []byte(`{"secret":"` + share.Secret + `","passcode":"` + share.Passcode + `"}`)
		_, raw := exchangeAPIRequest(t, server, "POST", shared+"/retrievals", nil, map[string]string{"Content-Type": "application/json"}, body, expected)
		var admitted ShareAdmission
		if expected == 200 && json.Unmarshal(raw, &admitted) != nil {
			t.Fatalf("admission: %s", raw)
		}
		return server.URL + admitted.Download
	}
	// cut starts a rate-limited download and cuts its line once that many
	// bytes have arrived, then waits until the server has recorded it.
	cut := func(share store.ShareIssue, url, output, rate string, received int64) int64 {
		t.Helper()
		cutCurl(t, command(share, "--limit-rate", rate, "--output", output, url), output, received)
		for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
			if r := status(share.Share.ID).Retrievals; len(r) == 1 && r[0].State == "interrupted" {
				st, _ := os.Stat(output)
				t.Logf("cut after %d bytes received, %d sent", st.Size(), r[0].BytesSent)
				return r[0].BytesSent
			}
			if time.Now().After(deadline) {
				t.Fatal("the cut was not recorded as interrupted")
			}
		}
	}

	// One link, one download: cut, then resumed by curl -C - to the exact file.
	share := issue("resume-one", 1)
	url := admit(share, 200)
	// A HEAD probe must never record bytes or consume a ticket.
	if code, http := curl(share, "--head", "--output", "/dev/null", url); code != 0 || http != "405" {
		t.Fatalf("HEAD: exit %d, HTTP %s, retrieval %+v", code, http, status(share.Share.ID).Retrievals)
	}
	// A failed precondition must leave the fresh ticket available for its first GET.
	wrong := `If-Range: "` + strings.Repeat("0", 64) + `"`
	if code, http := curl(share, "-H", "Range: bytes=0-", "-H", wrong, "--output", "/dev/null", url); code != 0 || http != "416" {
		t.Fatalf("wrong validator on fresh ticket: exit %d, HTTP %s", code, http)
	}
	if r := status(share.Share.ID).Retrievals; len(r) != 1 || r[0].State != "admitted" || r[0].Resumes != 0 {
		t.Fatalf("refused Range spent the fresh ticket: %+v", r)
	}
	got := filepath.Join(dir, "estate.bin")
	cut(share, url, got, "5M", 4<<20)
	if code, http := curl(share, "--continue-at", "-", "--output", got, url); code != 0 || http != "206" {
		t.Fatalf("resume: exit %d, HTTP %s", code, http)
	}
	if saved, _ := os.ReadFile(got); !bytes.Equal(saved, content) {
		t.Fatal("the resumed download differs from the file")
	}
	s := completedStatus(share.Share.ID)
	if r := s.Retrievals; s.Downloads != 1 || len(r) != 1 || r[0].State != "completed" || r[0].BytesSent != int64(len(content)) || r[0].Resumes != 1 ||
		r[0].BytesTotal < int64(len(content)) || r[0].BytesTotal > int64(len(content))+store.ShareResumeAllowance(int64(len(content))) {
		t.Fatalf("after the resume: %+v", s)
	}
	if code, http := curl(share, "-H", "Range: bytes=0-", "--output", "/dev/null", url); code != 0 || http != "410" {
		t.Fatalf("a finished retrieval resumed again: exit %d, HTTP %s", code, http)
	}
	admit(share, 410) // the one download was used by the resumed retrieval

	// A second link: refusals that keep the download honest.
	other := issue("resume-two", 2)
	url = admit(other, 200)
	got = filepath.Join(dir, "second.bin")
	sent := cut(other, url, got, "20M", 36<<20)
	if sent >= int64(len(content)) || sent <= store.ShareResumeAllowance(int64(len(content))) {
		t.Fatalf("the cut sent %d bytes; the test needs more than the allowance and less than the file", sent)
	}
	for name, header := range map[string]string{
		"beyond the bytes sent": "Range: bytes=" + formatSize(sent+1) + "-",
		"from the start":        "Range: bytes=0-",
	} {
		if code, http := curl(other, "-H", header, "--output", "/dev/null", url); code != 0 || http != "416" {
			t.Fatalf("a resume %s: exit %d, HTTP %s", name, code, http)
		}
	}
	have, err := os.Stat(got)
	if err != nil {
		t.Fatal(err)
	}
	before := status(other.Share.ID).Retrievals
	match := `If-Range: "` + file.SHA256 + `"`
	for _, headers := range [][]string{{"-H", wrong}, {"-H", match, "-H", wrong}} {
		args := []string{"-H", "Range: bytes=" + formatSize(have.Size()) + "-", "--output", "/dev/null", url}
		if code, http := curl(other, append(args, headers...)...); code != 0 || http != "416" {
			t.Fatalf("mismatched or conflicting validators: exit %d, HTTP %s", code, http)
		}
		if after := status(other.Share.ID).Retrievals; !reflect.DeepEqual(before, after) {
			t.Fatalf("refused Range changed the interrupted retrieval: before %+v, after %+v", before, after)
		}
	}
	if code, http := curl(other, "-H", match, "--continue-at", "-", "--output", got, url); code != 0 || http != "206" {
		t.Fatalf("resume from where the client stopped: exit %d, HTTP %s", code, http)
	}
	if saved, _ := os.ReadFile(got); !bytes.Equal(saved, content) {
		t.Fatal("the second resumed download differs from the file")
	}
	if s := completedStatus(other.Share.ID); s.Downloads != 1 || s.Retrievals[0].Resumes != 1 {
		t.Fatalf("second link: %+v", s)
	}
}
