package crypto

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"crypto/ecdsa"
	"crypto/elliptic"
	"github.com/ctlplne/freightctl/internal/egress/egresstest"
	"github.com/ctlplne/freightctl/internal/protectedfs"
)

const (
	graphTestTenant = "11111111-2222-3333-4444-555555555555"
	graphTestClient = "66666666-7777-8888-9999-aaaaaaaaaaaa"
	graphTestDrive  = "b!AbC-dEf_123"
	graphTestPath   = "inbound/acme/x-invoices.csv"
)

// graphFake plays the three services: Entra ID's token endpoint, Graph and
// the drive's content host. It checks every request freightctl makes.
type graphFake struct {
	t              *testing.T
	mu             sync.Mutex
	cert           *x509.Certificate
	content        string // host:port of the content host as URLs name it
	items          map[string][]byte
	folders        map[string]bool // folder paths this application can see
	sessions       map[string]*graphFakeSession
	tokens         int
	refuse         string // "credential", "throttle-chunk", "foreign-upload", "tamper", "race", or one of the interruptions below
	authSeen       []string
	puts           int   // chunk PUTs that reached the content host
	received       int64 // chunk bytes the content host kept
	statuses       int   // session status reads
	sessionsOpened int
}

type graphFakeSession struct {
	name  string
	data  []byte
	total int64
}

// hangUp closes the connection without an answer.
func (f *graphFake) hangUp(w http.ResponseWriter) {
	conn, _, err := w.(http.Hijacker).Hijack()
	if err != nil {
		f.t.Errorf("hijack: %v", err)
		return
	}
	conn.Close()
}

func (f *graphFake) token(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Method != http.MethodPost || r.URL.Path != "/"+graphTestTenant+"/oauth2/v2.0/token" || r.ParseForm() != nil {
		f.t.Errorf("token request %s %s", r.Method, r.URL.Path)
		w.WriteHeader(400)
		return
	}
	if r.PostForm.Get("client_id") != graphTestClient || r.PostForm.Get("grant_type") != "client_credentials" ||
		r.PostForm.Get("scope") != "https://graph.example.test/.default" || r.PostForm.Get("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" {
		f.t.Errorf("token form %v", r.PostForm)
	}
	parts := strings.Split(r.PostForm.Get("client_assertion"), ".")
	header, _ := base64.RawURLEncoding.DecodeString(parts[0])
	claims, _ := base64.RawURLEncoding.DecodeString(parts[1])
	signature, _ := base64.RawURLEncoding.DecodeString(parts[2])
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	thumb := sha256.Sum256(f.cert.Raw)
	var h map[string]string
	var c map[string]any
	json.Unmarshal(header, &h)
	json.Unmarshal(claims, &c)
	if rsa.VerifyPSS(f.cert.PublicKey.(*rsa.PublicKey), crypto.SHA256, sum[:], signature, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) != nil || h["alg"] != "PS256" || len(h) != 3 ||
		h["x5t#S256"] != base64.RawURLEncoding.EncodeToString(thumb[:]) || c["iss"] != graphTestClient || c["sub"] != graphTestClient ||
		c["aud"] != "https://login.example.test/"+graphTestTenant+"/oauth2/v2.0/token" {
		f.t.Errorf("client assertion %v %v", h, c)
	}
	if f.refuse == "credential" {
		w.WriteHeader(401)
		io.WriteString(w, `{"error":"invalid_client"}`)
		return
	}
	f.tokens++
	json.NewEncoder(w).Encode(map[string]any{"token_type": "Bearer", "expires_in": 3599, "access_token": "graph-token-" + strconv.Itoa(f.tokens) + "-not-for-logs"})
}

func (f *graphFake) item(name string, data []byte) map[string]any {
	q := NewQuickXorHash()
	q.Write(data)
	return map[string]any{"id": "01ITEM" + strconv.Itoa(len(name)), "name": name[strings.LastIndexByte(name, '/')+1:], "eTag": `"{E}",1`, "size": len(data),
		"file":                         map[string]any{"hashes": map[string]string{"quickXorHash": QuickXorBase64(q)}},
		"@microsoft.graph.downloadUrl": "https://" + f.content + "/download/" + url.PathEscape(name) + "?tempauth=capability"}
}

func (f *graphFake) graph(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.authSeen = append(f.authSeen, r.Header.Get("Authorization"))
	if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer graph-token-") {
		w.WriteHeader(401)
		return
	}
	drive := "/v1.0/drives/" + graphTestDrive
	path := r.URL.Path
	switch {
	case r.Method == http.MethodGet && path == drive:
		json.NewEncoder(w).Encode(map[string]string{"id": graphTestDrive})
	case r.Method == http.MethodPost && strings.HasSuffix(path, ":/createUploadSession"):
		f.sessionsOpened++
		if f.refuse == "throttle-graph" && f.sessionsOpened == 1 {
			w.Header().Set("Retry-After", "2")
			w.WriteHeader(429)
			return
		}
		name := strings.TrimSuffix(strings.TrimPrefix(path, drive+"/root:/"), ":/createUploadSession")
		var body struct {
			Item  map[string]string `json:"item"`
			Defer bool              `json:"deferCommit"`
		}
		if json.NewDecoder(r.Body).Decode(&body) != nil || !body.Defer || body.Item["@microsoft.graph.conflictBehavior"] != "fail" {
			f.t.Errorf("upload session request %+v", body)
		}
		if _, exists := f.items[name]; exists {
			w.WriteHeader(409)
			return
		}
		id := NewID()
		f.sessions[id] = &graphFakeSession{name: name}
		host := f.content
		if f.refuse == "foreign-upload" {
			host = "elsewhere.example.test"
		}
		json.NewEncoder(w).Encode(map[string]any{"uploadUrl": "https://" + host + "/up/" + id + "?guid=capability", "nextExpectedRanges": []string{"0-"}})
	case r.Method == http.MethodPut && strings.HasSuffix(path, ":/content"):
		name := strings.TrimSuffix(strings.TrimPrefix(path, drive+"/root:/"), ":/content")
		if r.URL.Query().Get("@microsoft.graph.conflictBehavior") != "fail" {
			f.t.Errorf("empty-file PUT without conflictBehavior=fail")
		}
		if _, exists := f.items[name]; exists {
			w.WriteHeader(409)
			return
		}
		data, _ := io.ReadAll(r.Body)
		f.items[name] = data
		w.WriteHeader(201)
		json.NewEncoder(w).Encode(f.item(name, data))
	case r.Method == http.MethodGet && strings.HasPrefix(path, drive+"/root:/"):
		name := strings.TrimPrefix(path, drive+"/root:/")
		if f.folders[name] {
			json.NewEncoder(w).Encode(map[string]any{"id": "01FOLDER", "name": name[strings.LastIndexByte(name, '/')+1:], "folder": map[string]any{"childCount": len(f.items)}})
			return
		}
		data, ok := f.items[name]
		if !ok {
			w.WriteHeader(404)
			io.WriteString(w, `{"error":{"code":"itemNotFound"}}`)
			return
		}
		json.NewEncoder(w).Encode(f.item(name, data))
	default:
		f.t.Errorf("unexpected Graph request %s %s", r.Method, r.URL)
		w.WriteHeader(400)
	}
}

func (f *graphFake) contentHost(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "" {
		f.t.Errorf("the content host received an Authorization header")
	}
	switch {
	case strings.HasPrefix(r.URL.Path, "/up/") && r.URL.Query().Get("guid") == "capability":
		s, ok := f.sessions[strings.TrimPrefix(r.URL.Path, "/up/")]
		if !ok {
			w.WriteHeader(404)
			return
		}
		switch r.Method {
		case http.MethodGet:
			// The session's status: which byte it expects next.
			f.statuses++
			next := []string{}
			if f.refuse == "status-lies" {
				next = []string{strconv.Itoa(len(s.data)+1) + "-"}
			} else if int64(len(s.data)) < s.total {
				next = []string{strconv.Itoa(len(s.data)) + "-"}
			}
			json.NewEncoder(w).Encode(map[string]any{"expirationDateTime": time.Now().Add(time.Hour).UTC().Format(time.RFC3339), "nextExpectedRanges": next})
		case http.MethodPut:
			f.puts++
			var from, to, total int64
			if _, err := fmt.Sscanf(r.Header.Get("Content-Range"), "bytes %d-%d/%d", &from, &to, &total); err != nil || from != int64(len(s.data)) {
				f.t.Errorf("content range %q after %d", r.Header.Get("Content-Range"), len(s.data))
			}
			s.total = total
			switch {
			case f.refuse == "throttle-chunk", f.refuse == "throttle-long", f.refuse == "throttle-once" && f.puts == 1, f.refuse == "busy-once" && f.puts == 2:
				io.Copy(io.Discard, r.Body)
				switch f.refuse {
				case "throttle-long":
					w.Header().Set("Retry-After", "3600")
				case "busy-once":
					w.Header().Set("Retry-After", time.Now().Add(3*time.Second).UTC().Format(http.TimeFormat))
				default:
					w.Header().Set("Retry-After", "5")
				}
				status := 429
				if f.refuse == "busy-once" {
					status = 503
				}
				w.WriteHeader(status)
				return
			case f.refuse == "session-gone":
				io.Copy(io.Discard, r.Body)
				w.WriteHeader(404)
				io.WriteString(w, `{"error":{"code":"itemNotFound"}}`)
				return
			}
			chunk, _ := io.ReadAll(r.Body)
			if int64(len(chunk)) != to-from+1 || (to+1 < total && len(chunk)%(320<<10) != 0) {
				f.t.Errorf("chunk of %d bytes for %d-%d", len(chunk), from, to)
			}
			// The second chunk's connection breaks: before the service
			// keeps the bytes (a cut upload) or after (a lost answer).
			broken := f.puts == 2 && (f.refuse == "cut-chunk" || f.refuse == "lost-answer" || f.refuse == "status-lies")
			if broken && f.refuse != "lost-answer" {
				f.hangUp(w)
				return
			}
			s.data = append(s.data, chunk...)
			f.received += int64(len(chunk))
			if broken {
				f.hangUp(w)
				return
			}
			next := []string{}
			if int64(len(s.data)) < total {
				next = []string{strconv.Itoa(len(s.data)) + "-"}
			}
			w.WriteHeader(202)
			json.NewEncoder(w).Encode(map[string]any{"nextExpectedRanges": next})
		case http.MethodPost:
			if f.refuse == "race" {
				f.items[s.name] = []byte("someone else")
			}
			if _, exists := f.items[s.name]; exists {
				w.WriteHeader(409)
				return
			}
			f.items[s.name] = s.data
			delete(f.sessions, strings.TrimPrefix(r.URL.Path, "/up/"))
			w.WriteHeader(201)
			json.NewEncoder(w).Encode(f.item(s.name, s.data))
		}
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/download/") && r.URL.Query().Get("tempauth") == "capability":
		data := f.items[strings.TrimPrefix(r.URL.Path, "/download/")]
		if f.refuse == "tamper" && len(data) > 0 {
			data = append([]byte{data[0] ^ 1}, data[1:]...)
		}
		w.Write(data)
	default:
		f.t.Errorf("unexpected content request %s %s", r.Method, r.URL)
		w.WriteHeader(400)
	}
}

func graphCredentialPEM(t *testing.T) ([]byte, *x509.Certificate) {
	t.Helper()
	key := gcsTestKey(t)
	template := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "freightctl-graph"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pkcs8, _ := x509.MarshalPKCS8PrivateKey(key)
	return append(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...), cert
}

func graphFixture(t *testing.T) (*graphFake, GraphDriveDestination) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{"graph.example.test", "login.example.test", "content.example.test"}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	credential, cert := graphCredentialPEM(t)
	f := &graphFake{t: t, cert: cert, items: map[string][]byte{}, sessions: map[string]*graphFakeSession{}}
	start := func(h http.HandlerFunc) string {
		server := httptest.NewUnstartedServer(h)
		server.Config.ErrorLog = log.New(io.Discard, "", 0)
		server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
		server.StartTLS()
		t.Cleanup(server.Close)
		return strings.TrimPrefix(server.URL, "https://")
	}
	graph, token, content := start(f.graph), start(f.token), start(f.contentHost)
	f.content = "content.example.test:" + content[strings.LastIndexByte(content, ':')+1:]
	private := t.TempDir()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	d := GraphDriveDestination{Address: graph, ServerName: names[0], TokenAddress: token, TokenServerName: names[1], ContentAddress: content, ContentServerName: names[2],
		CAFile: filepath.Join(private, "ca.pem"), CASHA256: Digest(ca), Tenant: graphTestTenant, ClientID: graphTestClient,
		CredentialFile: filepath.Join(private, "app.pem"), CredentialSHA256: Digest(credential), DriveID: graphTestDrive}
	for p, data := range map[string][]byte{d.CAFile: ca, d.CredentialFile: credential} {
		file, err := protectedfs.CreateExclusive(p)
		if err != nil {
			t.Fatal(err)
		}
		_, writeErr := file.Write(data)
		if err = errors.Join(writeErr, file.Close()); err != nil {
			t.Fatal(err)
		}
	}
	return f, d
}

func graphDeliver(t *testing.T, d GraphDriveDestination, data []byte) (*GraphDriveDeliveryClient, *GraphItem, error) {
	c, item, _, err := graphDeliverWaits(t, d, data)
	return c, item, err
}

// graphDeliverWaits records the pauses the client asks for instead of
// sleeping through them.
func graphDeliverWaits(t *testing.T, d GraphDriveDestination, data []byte) (*GraphDriveDeliveryClient, *GraphItem, *[]time.Duration, error) {
	t.Helper()
	source := gcsSource(t, data)
	sum := sha256.Sum256(data)
	waits := new([]time.Duration)
	c, err := NewGraphDriveDeliveryClient(egresstest.Here(t.Context()), d, graphTestPath, "x", int64(len(data)), fmt.Sprintf("%x", sum), source, func() error { return nil })
	if err != nil {
		return nil, nil, waits, err
	}
	t.Cleanup(func() { c.Close() })
	c.wait = func(_ context.Context, d time.Duration) error {
		*waits = append(*waits, d)
		return nil
	}
	item, err := graphUploadCommitVerify(t, c, source)
	return c, item, waits, err
}

func graphUploadCommitVerify(t *testing.T, c *GraphDriveDeliveryClient, source *os.File) (*GraphItem, error) {
	t.Helper()
	if err := c.RequireAbsent(egresstest.Here(t.Context())); err != nil {
		return nil, err
	}
	upload, err := c.Upload(egresstest.Here(t.Context()), source)
	if err != nil {
		return nil, err
	}
	item, err := c.Commit(egresstest.Here(t.Context()), upload)
	if err != nil {
		return nil, err
	}
	final, err := c.VerifyFinal(egresstest.Here(t.Context()))
	if err == nil && (final.ID != item.ID || final.QuickXor != c.QuickXor()) {
		t.Fatalf("read-back %+v differs from commit %+v", final, item)
	}
	return final, err
}

func graphData(n int) []byte {
	data := make([]byte, n)
	for i := range data {
		data[i] = byte(i*7 + i/1000)
	}
	return data
}

func TestGraphDriveDeliversInChunksAndReadsBack(t *testing.T) {
	f, d := graphFixture(t)
	data := graphData(2*GraphChunkSize + 12345)
	c, item, err := graphDeliver(t, d, data)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(f.items[graphTestPath], data) || item.Size != int64(len(data)) || item.QuickXor != c.QuickXor() || f.tokens != 1 {
		t.Fatalf("delivered %d bytes, item %+v, tokens %d", len(f.items[graphTestPath]), item, f.tokens)
	}
	// Delivering again finds the name taken before anything is uploaded.
	if _, _, err = graphDeliver(t, d, data); !errors.Is(err, ErrGraphOccupied) {
		t.Fatalf("second delivery: %v", err)
	}
}

func TestGraphDriveEmptyFile(t *testing.T) {
	f, d := graphFixture(t)
	if _, item, err := graphDeliver(t, d, nil); err != nil || item.Size != 0 || len(f.sessions) != 0 {
		t.Fatalf("empty file: %+v %v", item, err)
	}
	if _, ok := f.items[graphTestPath]; !ok {
		t.Fatal("empty file not created")
	}
}

func TestGraphDriveRefusals(t *testing.T) {
	for _, c := range []struct {
		refuse string
		want   error
	}{
		{"credential", ErrGraphCredential},
		{"throttle-chunk", ErrGraphBusy},
		{"throttle-long", ErrGraphBusy},
		{"status-lies", ErrGraph},
		{"session-gone", ErrGraph},
		{"foreign-upload", ErrGraph},
		{"race", ErrGraphOccupied},
		{"tamper", ErrGraph},
	} {
		t.Run(c.refuse, func(t *testing.T) {
			f, d := graphFixture(t)
			f.refuse = c.refuse
			_, _, waits, err := graphDeliverWaits(t, d, graphData(GraphChunkSize+1))
			if !errors.Is(err, c.want) || c.want == ErrGraph && errors.Is(err, ErrGraphNotFound) {
				t.Fatalf("%s: %v, want %v", c.refuse, err, c.want)
			}
			if _, ok := f.items[graphTestPath]; ok && c.refuse != "race" && c.refuse != "tamper" {
				t.Fatalf("%s: a file became visible", c.refuse)
			}
			switch c.refuse {
			case "throttle-chunk":
				// Every pause honours Retry-After, the session is asked
				// after each, and the attempt stops after the last allowed.
				if len(*waits) != graphMaxRecoveries || f.statuses != graphMaxRecoveries || f.puts != graphMaxRecoveries+1 {
					t.Fatalf("throttled: waits %v, statuses %d, puts %d", *waits, f.statuses, f.puts)
				}
				for _, w := range *waits {
					if w != 5*time.Second {
						t.Fatalf("throttled: waited %v, Retry-After said 5s", w)
					}
				}
			case "throttle-long", "session-gone":
				// Too long a pause, or a session that is gone, ends the
				// attempt at once.
				if len(*waits) != 0 || f.statuses != 0 || f.puts != 1 {
					t.Fatalf("%s: waits %v, statuses %d, puts %d", c.refuse, *waits, f.statuses, f.puts)
				}
			}
		})
	}
}

// TestGraphDriveResumesAnInterruptedSession breaks one chunk in each way
// a real network or a busy service can, and checks that the upload goes on
// from the byte the session says it expects: a cut chunk is sent again, a
// chunk whose answer was lost is not, and throttling waits as Retry-After
// asks (seconds or an HTTP date). The drive ends with exactly the bytes.
func TestGraphDriveResumesAnInterruptedSession(t *testing.T) {
	data := graphData(3*GraphChunkSize + 777)
	for _, c := range []struct {
		refuse   string
		received int64 // chunk bytes the drive kept
		puts     int
		statuses int
		waits    []time.Duration
	}{
		{"cut-chunk", int64(len(data)), 5, 1, []time.Duration{time.Second}},
		{"lost-answer", int64(len(data)), 4, 1, []time.Duration{time.Second}},
		{"throttle-once", int64(len(data)), 5, 1, []time.Duration{5 * time.Second}},
		{"busy-once", int64(len(data)), 5, 1, nil},
		{"throttle-graph", int64(len(data)), 4, 0, []time.Duration{2 * time.Second}},
	} {
		t.Run(c.refuse, func(t *testing.T) {
			f, d := graphFixture(t)
			f.refuse = c.refuse
			_, item, waits, err := graphDeliverWaits(t, d, data)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(f.items[graphTestPath], data) || item.Size != int64(len(data)) || f.received != c.received || f.puts != c.puts || f.statuses != c.statuses {
				t.Fatalf("drive holds %d bytes, kept %d chunk bytes, %d PUTs, %d status reads", len(f.items[graphTestPath]), f.received, f.puts, f.statuses)
			}
			if c.refuse == "busy-once" {
				// Retry-After as an HTTP date three seconds ahead.
				if len(*waits) != 1 || (*waits)[0] <= time.Second || (*waits)[0] > 3*time.Second {
					t.Fatalf("busy: waits %v", *waits)
				}
			} else if fmt.Sprint(*waits) != fmt.Sprint(c.waits) {
				t.Fatalf("waits %v, want %v", *waits, c.waits)
			}
		})
	}
}

func TestGraphRetryAfter(t *testing.T) {
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		header string
		want   time.Duration
		ok     bool
	}{
		{"", 4 * time.Second, true},
		{"0", 0, true},
		{"60", time.Minute, true},
		{"61", 0, false},
		{"-1", 0, false},
		{"99999999999999999999", 4 * time.Second, true},
		{now.Add(30 * time.Second).Format(http.TimeFormat), 30 * time.Second, true},
		{now.Add(-time.Minute).Format(http.TimeFormat), 0, true},
		{now.Add(2 * time.Minute).Format(http.TimeFormat), 2 * time.Minute, false},
		{"soon", 4 * time.Second, true},
	} {
		h := http.Header{}
		if c.header != "" {
			h.Set("Retry-After", c.header)
		}
		if got, ok := graphRetryAfter(h, 4*time.Second, now); ok != c.ok || ok && got != c.want {
			t.Errorf("Retry-After %q: %v %v, want %v %v", c.header, got, ok, c.want, c.ok)
		}
	}
	if graphBackoff(0) != time.Second || graphBackoff(3) != 8*time.Second || graphBackoff(4) != graphMaxBackoff || graphBackoff(60) != graphMaxBackoff {
		t.Fatal("backoff schedule changed")
	}
}

func TestGraphDriveCredentialAndDestinationChecks(t *testing.T) {
	_, d := graphFixture(t)
	// A key whose certificate is for another key is refused.
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	credential, _ := graphCredentialPEM(t)
	pkcs8, _ := x509.MarshalPKCS8PrivateKey(other)
	mismatched := append(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}), credential[bytes.Index(credential, []byte("-----BEGIN CERTIFICATE")):]...)
	if _, err = parseGraphCredential(mismatched); !errors.Is(err, ErrGraphTrust) {
		t.Fatalf("mismatched key and certificate: %v", err)
	}
	if _, err = parseGraphCredential(credential[:bytes.Index(credential, []byte("-----BEGIN CERTIFICATE"))]); !errors.Is(err, ErrGraphTrust) {
		t.Fatalf("key without certificate: %v", err)
	}
	// A changed credential file no longer matches its pin.
	changed := d
	changed.CredentialSHA256 = strings.Repeat("0", 64)
	if _, err = NewGraphDriveDeliveryClient(egresstest.Here(t.Context()), changed, graphTestPath, "x", 1, strings.Repeat("a", 64), nil, func() error { return nil }); !errors.Is(err, ErrGraphTrust) {
		t.Fatalf("changed credential: %v", err)
	}
	for name, mutate := range map[string]func(*GraphDriveDestination){
		"tenant":       func(d *GraphDriveDestination) { d.Tenant = "common" },
		"drive":        func(d *GraphDriveDestination) { d.DriveID = "../x" },
		"server ip":    func(d *GraphDriveDestination) { d.ServerName = "127.0.0.1" },
		"relative ref": func(d *GraphDriveDestination) { d.CAFile = "ca.pem" },
		"one label":    func(d *GraphDriveDestination) { d.ContentAddress = "content:443" },
	} {
		bad := d
		mutate(&bad)
		if ValidateGraphDriveDestination(bad) == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

func TestGraphDriveReadClientReadsNamedFilesOnly(t *testing.T) {
	f, d := graphFixture(t)
	data := graphData(700000)
	f.items["inbound/acme/manifest.json"] = data
	r, err := NewGraphDriveReadClient(egresstest.Here(t.Context()), d, "inbound/acme", func() error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	got, err := r.Get(egresstest.Here(t.Context()), "/inbound/acme/manifest.json")
	if err != nil || got.ContentLength != int64(len(data)) {
		t.Fatal(got, err)
	}
	read, err := io.ReadAll(got.Body)
	got.Body.Close()
	if err != nil || !bytes.Equal(read, data) {
		t.Fatalf("read %d bytes: %v", len(read), err)
	}
	// Graph answers 404 both for "no such file yet" and for "this
	// application cannot see the folder". Only a visible folder makes a
	// missing name mean "not there yet" (os.ErrNotExist, keep waiting).
	if _, err = r.Get(egresstest.Here(t.Context()), "/inbound/acme/absent.csv"); !errors.Is(err, ErrGraphNotFound) || errors.Is(err, os.ErrNotExist) {
		t.Fatalf("absent file in an invisible folder: %v", err)
	}
	f.mu.Lock()
	f.folders = map[string]bool{"inbound/acme": true}
	f.mu.Unlock()
	if _, err = r.Get(egresstest.Here(t.Context()), "/inbound/acme/absent.csv"); !errors.Is(err, ErrGraphFileAbsent) || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("absent file in a visible folder: %v", err)
	}
	f.mu.Lock()
	f.folders = nil
	f.items["inbound/acme"] = []byte("a file where the folder should be")
	f.mu.Unlock()
	if _, err = r.Get(egresstest.Here(t.Context()), "/inbound/acme/absent.csv"); !errors.Is(err, ErrGraph) || errors.Is(err, os.ErrNotExist) {
		t.Fatalf("absent file under a file named like the folder: %v", err)
	}
	f.mu.Lock()
	delete(f.items, "inbound/acme")
	f.mu.Unlock()
	for _, bad := range []string{"/inbound/other/manifest.json", "/inbound/acme/../acme/manifest.json", "/inbound/acme/sub/x.csv", "inbound/acme/manifest.json"} {
		if _, err = r.Get(egresstest.Here(t.Context()), bad); !errors.Is(err, ErrGraph) {
			t.Fatalf("%s: %v", bad, err)
		}
	}
	// Bytes that differ from the reported QuickXorHash fail at their end.
	f.refuse = "tamper"
	got, err = r.Get(egresstest.Here(t.Context()), "/inbound/acme/manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = io.ReadAll(got.Body); !errors.Is(err, ErrGraph) {
		t.Fatalf("tampered read: %v", err)
	}
	got.Body.Close()
}
