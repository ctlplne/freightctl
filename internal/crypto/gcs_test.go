package crypto

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"hash/crc32"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/egress/egresstest"
	"github.com/ctlplne/freightctl/internal/protectedfs"
)

const (
	gcsTestAccount = "freightctl-sender@partner-project.iam.gserviceaccount.com"
	gcsTestKeyID   = "0123456789abcdef0123456789abcdef01234567"
	gcsTestName    = "acme/invoices/x-invoices.csv"
	gcsTestSession = "c2Vzc2lvbi1jYXBhYmlsaXR5LW5vdC1mb3ItbG9ncw"
)

func gcsKeyFile(t *testing.T, key *rsa.PrivateKey, email, keyID string) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]string{"type": "service_account", "project_id": "partner-project", "private_key_id": keyID,
		"private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), "client_email": email, "token_uri": "https://oauth2.googleapis.com/token"})
	return raw
}

var (
	gcsKeyOnce sync.Once
	gcsKey     *rsa.PrivateKey
)

func gcsTestKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	gcsKeyOnce.Do(func() {
		var err error
		if gcsKey, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			panic(err)
		}
	})
	return gcsKey
}

// gcsFixture serves handler over TLS 1.3 with a certificate for
// storage.example.test and returns a destination pinned to it.
func gcsFixture(t *testing.T, handler http.Handler) GCSDestination {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "storage.example.test"}, DNSNames: []string{"storage.example.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(handler)
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	server.StartTLS()
	t.Cleanup(server.Close)
	private := t.TempDir()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyFile := gcsKeyFile(t, gcsTestKey(t), gcsTestAccount, gcsTestKeyID)
	d := GCSDestination{Address: strings.TrimPrefix(server.URL, "https://"), ServerName: "storage.example.test", CAFile: filepath.Join(private, "ca.pem"), CASHA256: Digest(ca),
		Bucket: "partner-inbound", ServiceAccount: gcsTestAccount, KeyFile: filepath.Join(private, "sa.json"), KeySHA256: Digest(keyFile)}
	for p, data := range map[string][]byte{d.CAFile: ca, d.KeyFile: keyFile} {
		f, err := protectedfs.CreateExclusive(p)
		if err != nil {
			t.Fatal(err)
		}
		_, writeErr := f.Write(data)
		if err = errors.Join(writeErr, f.Close()); err != nil {
			t.Fatal(err)
		}
	}
	return d
}

func gcsSource(t *testing.T, data []byte) *os.File {
	t.Helper()
	path := filepath.Join(t.TempDir(), "source")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

func gcsTestClient(t *testing.T, d GCSDestination, data []byte) (*GCSDeliveryClient, *os.File) {
	t.Helper()
	source := gcsSource(t, data)
	client, err := NewGCSDeliveryClient(egresstest.Here(t.Context()), d, gcsTestName, "x", int64(len(data)), Digest(data), source, func() error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	return client, source
}

// gcsVerifyJWT checks a bearer token the way Cloud Storage does: the
// signature against the service account's public key, then the claims.
func gcsVerifyJWT(token string, public *rsa.PublicKey, now time.Time) error {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return errors.New("not a JWT")
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return err
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err = rsa.VerifyPKCS1v15(public, crypto.SHA256, sum[:], signature); err != nil {
		return err
	}
	var header map[string]string
	var claims map[string]any
	h, _ := base64.RawURLEncoding.DecodeString(parts[0])
	c, _ := base64.RawURLEncoding.DecodeString(parts[1])
	if json.Unmarshal(h, &header) != nil || json.Unmarshal(c, &claims) != nil {
		return errors.New("undecodable")
	}
	iat, _ := claims["iat"].(float64)
	exp, _ := claims["exp"].(float64)
	if header["alg"] != "RS256" || header["kid"] != gcsTestKeyID || claims["iss"] != gcsTestAccount || claims["sub"] != gcsTestAccount ||
		claims["aud"] != "https://storage.googleapis.com/" || int64(iat) > now.Unix()+5 || int64(exp)-int64(iat) > 3600 || int64(exp) <= now.Unix() {
		return errors.New("wrong claims")
	}
	return nil
}

func TestGCSDestinationsPinTrustAndNameTheAccount(t *testing.T) {
	good := GCSDestination{Address: "127.0.0.1:4443", ServerName: "storage.googleapis.com", CAFile: "/private/ca.pem", CASHA256: strings.Repeat("a", 64),
		Bucket: "partner-inbound", ServiceAccount: gcsTestAccount, KeyFile: "/private/sa.json", KeySHA256: strings.Repeat("b", 64)}
	if ValidateGCSDestination(good) != nil {
		t.Fatal("refused a pinned destination")
	}
	for name, change := range map[string]func(*GCSDestination){
		"name of one label": func(d *GCSDestination) { d.Address = "storage:443" },
		"ip server name":    func(d *GCSDestination) { d.ServerName = "127.0.0.1" },
		"upper bucket":      func(d *GCSDestination) { d.Bucket = "Partner" },
		"short bucket":      func(d *GCSDestination) { d.Bucket = "pa" },
		"dotted dots":       func(d *GCSDestination) { d.Bucket = "partner..inbound" },
		"ip bucket":         func(d *GCSDestination) { d.Bucket = "192.168.5.4" },
		"goog prefix":       func(d *GCSDestination) { d.Bucket = "goog-inbound" },
		"google inside":     func(d *GCSDestination) { d.Bucket = "my-google-inbound" },
		"user account":      func(d *GCSDestination) { d.ServiceAccount = "someone@example.com" },
		"relative key":      func(d *GCSDestination) { d.KeyFile = "sa.json" },
		"unclean key":       func(d *GCSDestination) { d.KeyFile = "/private/../sa.json" },
		"unpinned key":      func(d *GCSDestination) { d.KeySHA256 = "" },
		"unpinned ca":       func(d *GCSDestination) { d.CASHA256 = "x" },
		"slash bucket":      func(d *GCSDestination) { d.Bucket = "partner/inbound" },
		"underscore at end": func(d *GCSDestination) { d.Bucket = "partner_" },
	} {
		d := good
		change(&d)
		if ValidateGCSDestination(d) == nil {
			t.Error("accepted", name)
		}
	}
}

// The key file must be a service account key for exactly the reviewed
// account, with an RSA key strong enough to sign.
func TestGCSServiceAccountKeyMustBelongToTheReviewedAccount(t *testing.T) {
	key := gcsTestKey(t)
	if _, err := parseGCSServiceAccount(gcsKeyFile(t, key, gcsTestAccount, gcsTestKeyID), gcsTestAccount); err != nil {
		t.Fatal("refused the reviewed account's key:", err)
	}
	small, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecDER, _ := x509.MarshalPKCS8PrivateKey(ec)
	ecFile, _ := json.Marshal(map[string]string{"type": "service_account", "private_key_id": gcsTestKeyID, "client_email": gcsTestAccount,
		"private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ecDER}))})
	user, _ := json.Marshal(map[string]string{"type": "authorized_user", "client_id": "x", "client_secret": "y", "refresh_token": "z"})
	for name, raw := range map[string][]byte{
		"other account":   gcsKeyFile(t, key, "someone-else@partner-project.iam.gserviceaccount.com", gcsTestKeyID),
		"short key id":    gcsKeyFile(t, key, gcsTestAccount, "abc"),
		"1024-bit key":    gcsKeyFile(t, small, gcsTestAccount, gcsTestKeyID),
		"ecdsa key":       ecFile,
		"user credential": user,
		"not json":        []byte("-----BEGIN PRIVATE KEY-----"),
	} {
		if _, err := parseGCSServiceAccount(raw, gcsTestAccount); !errors.Is(err, ErrGCSTrust) {
			t.Errorf("%s: accepted: %v", name, err)
		}
	}
}

// Every request carries a JWT the service can verify with the account's
// public key, for the storage audience, expiring within the hour.
func TestGCSSelfSignedJWTVerifiesWithTheAccountKey(t *testing.T) {
	sa, err := parseGCSServiceAccount(gcsKeyFile(t, gcsTestKey(t), gcsTestAccount, gcsTestKeyID), gcsTestAccount)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	token, err := gcsSelfSignedJWT(sa, now)
	if err != nil {
		t.Fatal(err)
	}
	if err = gcsVerifyJWT(token, &gcsTestKey(t).PublicKey, now); err != nil {
		t.Fatal(err)
	}
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	if gcsVerifyJWT(token, &other.PublicKey, now) == nil {
		t.Fatal("a JWT verified with a stranger's key")
	}
	if gcsVerifyJWT(token, &gcsTestKey(t).PublicKey, now.Add(2*time.Hour)) == nil {
		t.Fatal("a JWT outlived its hour")
	}
}

// The upload session URL is accepted only for this bucket on the pinned
// service, with one upload_id and no other parameters.
func TestGCSUploadSessionMustBeThisBucketOnThePinnedService(t *testing.T) {
	d := gcsFixture(t, http.NotFoundHandler())
	client, _ := gcsTestClient(t, d, []byte("x"))
	_, port, _ := net.SplitHostPort(d.Address)
	good := "https://storage.example.test:" + port + "/upload/storage/v1/b/partner-inbound/o?uploadType=resumable&upload_id=" + gcsTestSession
	if s, err := client.session(good); err != nil || s != "/upload/storage/v1/b/partner-inbound/o?uploadType=resumable&upload_id="+gcsTestSession {
		t.Fatal("refused the service's own session:", s, err)
	}
	for _, bad := range []string{
		"http://storage.example.test:" + port + "/upload/storage/v1/b/partner-inbound/o?upload_id=a",
		"https://attacker.example.test:" + port + "/upload/storage/v1/b/partner-inbound/o?upload_id=a",
		"https://storage.example.test:1/upload/storage/v1/b/partner-inbound/o?upload_id=a",
		"https://storage.example.test:" + port + "/upload/storage/v1/b/other-bucket/o?upload_id=a",
		"https://storage.example.test:" + port + "/storage/v1/b/partner-inbound/o?upload_id=a",
		"https://storage.example.test:" + port + "/upload/storage/v1/b/partner-inbound/o?upload_id=a&upload_id=b",
		"https://storage.example.test:" + port + "/upload/storage/v1/b/partner-inbound/o?upload_id=",
		"https://storage.example.test:" + port + "/upload/storage/v1/b/partner-inbound/o?upload_id=a&ifGenerationMatch=0&destinationPredefinedAcl=publicRead",
		"https://user@storage.example.test:" + port + "/upload/storage/v1/b/partner-inbound/o?upload_id=a",
		"https://storage.example.test:" + port + "/upload/storage/v1/b/partner-inbound/o?upload_id=a#x",
		"https://storage.example.test:" + port + "/upload/storage/v1/b/partner-inbound/o?upload_id=a%20b",
		"",
	} {
		if _, err := client.session(bad); err == nil {
			t.Error("accepted session", bad)
		}
	}
}

// A status decides what a refusal means: credential, authority, absence,
// an existing object, or load.
func TestGCSStatusesMapToTheirMeaning(t *testing.T) {
	var reply atomic.Int64
	d := gcsFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(int(reply.Load())) }))
	client, _ := gcsTestClient(t, d, []byte("x"))
	for _, c := range []struct {
		status int
		want   error
	}{
		{404, nil}, {200, ErrGCSOccupied}, {401, ErrGCSCredential}, {403, ErrGCSDenied}, {429, ErrGCSBusy}, {503, ErrGCSBusy},
		{500, ErrGCSBusy}, {408, ErrGCSBusy}, {400, ErrGCS},
	} {
		reply.Store(int64(c.status))
		if err := client.RequireAbsent(egresstest.Here(t.Context())); c.want == nil && err != nil || c.want != nil && !errors.Is(err, c.want) {
			t.Errorf("%d: %v", c.status, err)
		}
	}
	for status, want := range map[int]error{404: ErrGCSNotFound, 412: ErrGCSOccupied, 403: ErrGCSDenied, 401: ErrGCSCredential, 503: ErrGCSBusy} {
		reply.Store(int64(status))
		if _, err := client.open(egresstest.Here(t.Context())); !errors.Is(err, want) {
			t.Errorf("open %d: %v", status, err)
		}
	}
}

// gcsService is a minimal resumable-upload service: just enough of the JSON
// API to check freightctl's requests and to answer wrongly on purpose.
type gcsService struct {
	mu         sync.Mutex
	t          *testing.T
	public     *rsa.PublicKey
	port       string
	received   []byte
	declared   map[string]any
	object     map[string]any
	media      []byte
	rangeReply func(string) string
	final      func(map[string]any) map[string]any
	cut        bool // close the connection without an answer at finalization
}

func (s *gcsService) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") || gcsVerifyJWT(strings.TrimPrefix(auth, "Bearer "), s.public, time.Now()) != nil || !strings.HasPrefix(r.Host, "storage.example.test:") {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	object := "/storage/v1/b/partner-inbound/o/" + gcsTestName
	switch {
	case r.Method == http.MethodGet && r.URL.Path == object && r.URL.Query().Get("alt") == "media":
		if s.object == nil || r.URL.Query().Get("generation") != s.object["generation"] {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("x-goog-generation", s.object["generation"].(string))
		w.Header().Set("Content-Length", strconv.Itoa(len(s.media)))
		_, _ = w.Write(s.media)
	case r.Method == http.MethodGet && r.URL.Path == object:
		if s.object == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(s.object)
	case r.Method == http.MethodPost && r.URL.Path == "/upload/storage/v1/b/partner-inbound/o":
		q := r.URL.Query()
		if q.Get("uploadType") != "resumable" || q.Get("ifGenerationMatch") != "0" || q.Get("name") != gcsTestName || json.NewDecoder(r.Body).Decode(&s.declared) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Location", "https://storage.example.test:"+s.port+"/upload/storage/v1/b/partner-inbound/o?uploadType=resumable&upload_id="+gcsTestSession)
		w.WriteHeader(http.StatusOK)
	case r.Method == http.MethodPut && r.URL.Query().Get("upload_id") == gcsTestSession:
		data, _ := io.ReadAll(r.Body)
		s.received = append(s.received, data...)
		if strings.HasSuffix(r.Header.Get("Content-Range"), "/*") {
			reply := "bytes=0-" + strconv.Itoa(len(s.received)-1)
			if s.rangeReply != nil {
				reply = s.rangeReply(reply)
			}
			w.Header().Set("Range", reply)
			w.WriteHeader(http.StatusPermanentRedirect)
			return
		}
		m := md5.Sum(s.received)
		if s.declared["md5Hash"] != base64.StdEncoding.EncodeToString(m[:]) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		s.media = s.received
		s.object = map[string]any{"bucket": "partner-inbound", "name": gcsTestName, "size": strconv.Itoa(len(s.received)), "generation": "1700000000000001",
			"md5Hash": s.declared["md5Hash"], "crc32c": s.declared["crc32c"], "metadata": s.declared["metadata"]}
		if s.cut {
			conn, _, _ := w.(http.Hijacker).Hijack()
			conn.Close()
			return
		}
		answer := s.object
		if s.final != nil {
			answer = s.final(s.object)
		}
		_ = json.NewEncoder(w).Encode(answer)
	default:
		w.WriteHeader(http.StatusBadRequest)
	}
}

func gcsServiceFixture(t *testing.T) (*gcsService, GCSDestination) {
	s := &gcsService{t: t, public: &gcsTestKey(t).PublicKey}
	d := gcsFixture(t, s)
	_, s.port, _ = net.SplitHostPort(d.Address)
	return s, d
}

// Two chunks then a finalizing one: the service sees a verifiable JWT, the
// declared hashes and metadata, and freightctl reads back exactly the bytes.
func TestGCSResumableUploadFinalizesAndReadsBack(t *testing.T) {
	data := make([]byte, 2*GCSChunkSize+17)
	for i := range data {
		data[i] = byte(i * 7)
	}
	s, d := gcsServiceFixture(t)
	client, source := gcsTestClient(t, d, data)
	if err := client.RequireAbsent(egresstest.Here(t.Context())); err != nil {
		t.Fatal(err)
	}
	upload, err := client.Upload(egresstest.Here(t.Context()), source)
	if err != nil || upload.Chunks != 3 || s.object != nil {
		t.Fatal("upload:", upload, err, s.object != nil)
	}
	object, err := client.Finalize(egresstest.Here(t.Context()), upload, source)
	if err != nil {
		t.Fatal("finalize:", err)
	}
	meta, _ := s.declared["metadata"].(map[string]any)
	if meta["freightctl_delivery"] != "x" || meta["freightctl_sha256"] != Digest(data) || meta["freightctl_size"] != strconv.Itoa(len(data)) {
		t.Fatal("declared metadata:", meta)
	}
	if read, err := client.VerifyFinal(egresstest.Here(t.Context()), object.Generation); err != nil || read.Generation != object.Generation {
		t.Fatal("read-back:", read, err)
	}
	if _, err := client.VerifyFinal(egresstest.Here(t.Context()), "1700000000000002"); err == nil {
		t.Fatal("read-back accepted another generation")
	}
	s.media = append([]byte(nil), data...)
	s.media[5] ^= 1
	if _, err := client.VerifyFinal(egresstest.Here(t.Context()), object.Generation); !errors.Is(err, ErrGCS) {
		t.Fatal("read-back accepted other bytes:", err)
	}
}

func TestGCSEmptyFileFinalizesInOneRequest(t *testing.T) {
	s, d := gcsServiceFixture(t)
	client, source := gcsTestClient(t, d, nil)
	upload, err := client.Upload(egresstest.Here(t.Context()), source)
	if err != nil || upload.Chunks != 1 {
		t.Fatal(upload, err)
	}
	if _, err = client.Finalize(egresstest.Here(t.Context()), upload, source); err != nil || s.object["size"] != "0" {
		t.Fatal(err, s.object)
	}
}

// A chunk counts only when the service acknowledges exactly the bytes sent
// so far; finalization counts only when the answer describes this
// delivery's object.
func TestGCSAcknowledgementsMustDescribeExactlyThisUpload(t *testing.T) {
	data := make([]byte, GCSChunkSize+3)
	for name, reply := range map[string]func(string) string{
		"short range": func(string) string { return "bytes=0-1023" },
		"no range":    func(string) string { return "" },
		"other form":  func(r string) string { return strings.TrimPrefix(r, "bytes=") },
	} {
		s, d := gcsServiceFixture(t)
		s.rangeReply = reply
		client, source := gcsTestClient(t, d, data)
		if _, err := client.Upload(egresstest.Here(t.Context()), source); !errors.Is(err, ErrGCS) {
			t.Errorf("%s: chunk counted: %v", name, err)
		}
	}
	for name, change := range map[string]func(map[string]any){
		"other name":       func(o map[string]any) { o["name"] = "acme/invoices/y" },
		"other size":       func(o map[string]any) { o["size"] = "1" },
		"other md5":        func(o map[string]any) { o["md5Hash"] = "AAAAAAAAAAAAAAAAAAAAAA==" },
		"other crc32c":     func(o map[string]any) { o["crc32c"] = "AAAAAA==" },
		"other delivery":   func(o map[string]any) { o["metadata"] = map[string]any{"freightctl_delivery": "y"} },
		"no generation":    func(o map[string]any) { delete(o, "generation") },
		"other bucket":     func(o map[string]any) { o["bucket"] = "elsewhere" },
		"leading zero gen": func(o map[string]any) { o["generation"] = "01" },
	} {
		s, d := gcsServiceFixture(t)
		s.final = func(o map[string]any) map[string]any {
			copy := map[string]any{}
			for k, v := range o {
				copy[k] = v
			}
			change(copy)
			return copy
		}
		client, source := gcsTestClient(t, d, data)
		upload, err := client.Upload(egresstest.Here(t.Context()), source)
		if err != nil {
			t.Fatal(name, err)
		}
		if _, err = client.Finalize(egresstest.Here(t.Context()), upload, source); !errors.Is(err, ErrGCS) {
			t.Errorf("%s: finalization counted: %v", name, err)
		}
	}
}

// The upload session's URL is a capability: whoever holds it can add bytes
// to the upload. It must not reach an error, even when the connection drops
// mid-request.
func TestGCSSessionCapabilityNeverReachesAnError(t *testing.T) {
	s, d := gcsServiceFixture(t)
	s.cut = true
	client, source := gcsTestClient(t, d, []byte("invoice 1001\n"))
	upload, err := client.Upload(egresstest.Here(t.Context()), source)
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.Finalize(egresstest.Here(t.Context()), upload, source)
	if err == nil || strings.Contains(err.Error(), gcsTestSession) || strings.Contains(err.Error(), "upload_id") || strings.Contains(err.Error(), "Bearer") {
		t.Fatalf("a transport error carried the session or credential: %v", err)
	}
}

// The hashes declared at the start are computed from the custody file, whose
// SHA-256 must be the accepted one.
func TestGCSHashesComeFromTheAcceptedFile(t *testing.T) {
	data := []byte("invoice 1001\n")
	source := gcsSource(t, data)
	m, c, err := gcsHashes(source, int64(len(data)), Digest(data))
	sum := md5.Sum(data)
	var crc [4]byte
	binary.BigEndian.PutUint32(crc[:], crc32.Checksum(data, crc32.MakeTable(crc32.Castagnoli)))
	if err != nil || m != base64.StdEncoding.EncodeToString(sum[:]) || c != base64.StdEncoding.EncodeToString(crc[:]) {
		t.Fatal(m, c, err)
	}
	if _, _, err = gcsHashes(source, int64(len(data)), hex.EncodeToString(make([]byte, 32))); err == nil {
		t.Fatal("hashed a file that is not the accepted one")
	}
	if _, _, err = gcsHashes(source, int64(len(data))+1, Digest(data)); err == nil {
		t.Fatal("hashed a file of another size")
	}
}
