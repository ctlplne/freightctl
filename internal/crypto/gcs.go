package crypto

import (
	"bytes"
	"context"
	"crypto"
	"crypto/md5"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"hash/crc32"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Google Cloud Storage delivery speaks the JSON API to one bucket: requests
// to a pinned numeric address, TLS 1.3 to a pinned CA and server name, and a
// self-signed JWT from a service account key kept in a protected reference.
//
// A resumable upload is a numbered ticket for one object. freightctl opens
// the ticket with the object's name, its whole-file MD5 and CRC32C, and the
// condition ifGenerationMatch=0 ("only if no live object has this name").
// Chunks go up against the ticket and stay invisible. The last chunk
// finalizes: the service checks the whole file against the declared MD5 and
// CRC32C and the name against the condition, and only then creates the
// object. The ticket's URL is a capability nobody else can list, so nobody
// else can add bytes to it.
var (
	ErrGCS           = errors.New("Cloud Storage identity, authority or protocol acknowledgement failed")
	ErrGCSTrust      = errors.New("Cloud Storage trust anchor or service account key reference changed")
	ErrGCSDenied     = errors.New("Cloud Storage denied this service account the operation")
	ErrGCSCredential = errors.New("Cloud Storage refused the service account credential")
	ErrGCSNotFound   = errors.New("Cloud Storage bucket or object is absent")
	ErrGCSBusy       = errors.New("Cloud Storage is throttling or busy")
	ErrGCSOccupied   = errors.New("Cloud Storage object name already exists")
)

// GCSChunkSize is the fixed chunk size, a multiple of the 256 KiB the
// service requires for every chunk but the last.
const (
	GCSChunkSize = 8 << 20
	gcsMaxChunks = 10000
	gcsAudience  = "https://storage.googleapis.com/"
)

type GCSDestination struct {
	Address        string `json:"address"`
	ServerName     string `json:"server_name"`
	CAFile         string `json:"ca_reference"`
	CASHA256       string `json:"ca_sha256"`
	Bucket         string `json:"bucket"`
	ServiceAccount string `json:"service_account"`
	KeyFile        string `json:"key_reference"`
	KeySHA256      string `json:"key_sha256"`
}

var (
	gcsBucket  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]$`)
	gcsAccount = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]@[a-z][a-z0-9-]{4,28}[a-z0-9]\.iam\.gserviceaccount\.com$`)
	gcsKeyID   = regexp.MustCompile(`^[0-9a-f]{40}$`)
	gcsDigits  = regexp.MustCompile(`^[1-9][0-9]{0,19}$`)
)

func ValidGCSObjectName(name string) bool { return ValidS3Key(name) }

func ValidateGCSDestination(d GCSDestination) error {
	if !ValidHTTPSPeer(d.Address, d.ServerName) || net.ParseIP(d.ServerName) != nil || !gcsBucket.MatchString(d.Bucket) || strings.Contains(d.Bucket, "..") || net.ParseIP(d.Bucket) != nil ||
		strings.HasPrefix(d.Bucket, "goog") || strings.Contains(d.Bucket, "google") || !gcsAccount.MatchString(d.ServiceAccount) ||
		!httpsReadDigest(d.CASHA256) || !httpsReadDigest(d.KeySHA256) {
		return ErrGCS
	}
	for _, ref := range []string{d.CAFile, d.KeyFile} {
		if !filepath.IsAbs(ref) || filepath.Clean(ref) != ref || !ftpsText(ref, 1024) {
			return ErrGCS
		}
	}
	return nil
}

// gcsServiceAccount is the part of a service account key file freightctl
// uses. The key signs; it is never sent.
type gcsServiceAccount struct {
	email string
	keyID string
	key   *rsa.PrivateKey
}

// parseGCSServiceAccount reads a standard service account key file and
// requires it to belong to the reviewed account.
func parseGCSServiceAccount(raw []byte, account string) (*gcsServiceAccount, error) {
	var file struct {
		Type         string `json:"type"`
		ClientEmail  string `json:"client_email"`
		PrivateKeyID string `json:"private_key_id"`
		PrivateKey   string `json:"private_key"`
	}
	if json.Unmarshal(raw, &file) != nil || file.Type != "service_account" || file.ClientEmail != account || !gcsKeyID.MatchString(file.PrivateKeyID) {
		return nil, ErrGCSTrust
	}
	block, rest := pem.Decode([]byte(file.PrivateKey))
	if block == nil || block.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, ErrGCSTrust
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	Clear(block.Bytes)
	key, ok := parsed.(*rsa.PrivateKey)
	if err != nil || !ok || key.N.BitLen() < 2048 {
		return nil, ErrGCSTrust
	}
	return &gcsServiceAccount{email: file.ClientEmail, keyID: file.PrivateKeyID, key: key}, nil
}

// GCSSelfSignedJWT is the bearer credential for one request: an RS256 JWT
// issued and signed by the service account for the Cloud Storage audience,
// valid for at most one hour. No token endpoint is involved.
func gcsSelfSignedJWT(sa *gcsServiceAccount, now time.Time) (string, error) {
	header, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": sa.keyID})
	claims, _ := json.Marshal(map[string]any{"iss": sa.email, "sub": sa.email, "aud": gcsAudience, "iat": now.Unix(), "exp": now.Add(time.Hour).Unix()})
	input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(claims)
	sum := sha256.Sum256([]byte(input))
	signature, err := rsa.SignPKCS1v15(nil, sa.key, crypto.SHA256, sum[:])
	if err != nil {
		return "", ErrGCS
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

// GCSUpload is an open ticket with every chunk but the last uploaded.
type GCSUpload struct {
	session string // capability: path and query of the upload session
	sent    int64
	Chunks  int
}

// GCSObject is what a read-back observed.
type GCSObject struct {
	Generation string
	MD5        string
	CRC32C     string
}

// GCSDeliveryClient binds one exact object name, size and SHA-256. It has
// no arbitrary method, object, bucket, delete or overwrite capability: the
// upload is conditional on the name having no live object.
type GCSDeliveryClient struct {
	peerCertificateExpiry
	ctx       context.Context
	cancel    context.CancelFunc
	transport *http.Transport
	client    *http.Client
	dest      GCSDestination
	account   *gcsServiceAccount
	name      string
	delivery  string
	size      int64
	digest    string
	md5       string
	crc32c    string
	check     func() error
	now       func() time.Time
}

// NewGCSDeliveryClient also hashes the exact custody file for the MD5 and
// CRC32C the service will check at finalization.
func NewGCSDeliveryClient(ctx context.Context, d GCSDestination, name, delivery string, size int64, digest string, source *os.File, check func() error) (*GCSDeliveryClient, error) {
	if ValidateGCSDestination(d) != nil || !ValidGCSObjectName(name) || !s3Segment.MatchString(delivery) || size < 0 || size > GCSChunkSize*gcsMaxChunks || !httpsReadDigest(digest) || check == nil {
		return nil, ErrGCS
	}
	if err := check(); err != nil {
		return nil, err
	}
	trust, err := httpsReadTrust(HTTPSReadDestination{Address: d.Address, ServerName: d.ServerName, CAFile: d.CAFile, CASHA256: d.CASHA256})
	if err != nil {
		return nil, ErrGCSTrust
	}
	secret, err := ReadSecret(d.KeyFile, 16<<10)
	if err != nil {
		return nil, ErrGCSTrust
	}
	if !EqualString(Digest(secret.Bytes), d.KeySHA256) {
		secret.Close()
		return nil, ErrGCSTrust
	}
	account, err := parseGCSServiceAccount(secret.Bytes, d.ServiceAccount)
	secret.Close()
	if err != nil {
		return nil, err
	}
	c := &GCSDeliveryClient{dest: d, account: account, name: name, delivery: delivery, size: size, digest: digest, check: check, now: time.Now}
	if source != nil {
		if c.md5, c.crc32c, err = gcsHashes(source, size, digest); err != nil {
			return nil, err
		}
	}
	root, cancel := context.WithCancel(ctx)
	transport := pinnedHTTPTransport(trust, d.Address)
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	transport.Protocols = protocols
	// One exchange per connection: a write is never replayed on a reused
	// connection.
	transport.DisableKeepAlives = true
	transport.ResponseHeaderTimeout = 30 * time.Second
	c.ctx, c.cancel, c.transport = root, cancel, transport
	c.client = &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return c, nil
}

// gcsHashes computes the MD5 and CRC32C of the custody file and checks its
// SHA-256 in the same pass.
func gcsHashes(file *os.File, size int64, digest string) (string, string, error) {
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() != size {
		return "", "", ErrGCS
	}
	m, c, s := md5.New(), crc32.New(crc32.MakeTable(crc32.Castagnoli)), sha256.New()
	if n, err := io.Copy(io.MultiWriter(m, c, s), io.NewSectionReader(file, 0, size)); err != nil || n != size || hex.EncodeToString(s.Sum(nil)) != digest {
		return "", "", ErrGCS
	}
	var crc [4]byte
	binary.BigEndian.PutUint32(crc[:], c.Sum32())
	return base64.StdEncoding.EncodeToString(m.Sum(nil)), base64.StdEncoding.EncodeToString(crc[:]), nil
}

func (c *GCSDeliveryClient) Close() error {
	c.cancel()
	c.transport.CloseIdleConnections()
	c.account = nil
	return nil
}

type gcsResponse struct {
	status int
	header http.Header
	body   io.ReadCloser
}

// do sends one request to the pinned address with a fresh JWT. target is a
// path with its query; transport errors are returned without it, because an
// upload session's query is a capability.
func (c *GCSDeliveryClient) do(ctx context.Context, method, target string, body []byte, extra map[string]string) (*gcsResponse, error) {
	if err := errors.Join(c.ctx.Err(), ctx.Err()); err != nil {
		return nil, err
	}
	if err := c.check(); err != nil {
		return nil, err
	}
	token, err := gcsSelfSignedJWT(c.account, c.now())
	if err != nil {
		return nil, err
	}
	_, port, _ := net.SplitHostPort(c.dest.Address)
	op, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(c.ctx, cancel)
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	request, err := http.NewRequestWithContext(op, method, "https://"+c.dest.Address+target, reader)
	if err != nil {
		stop()
		cancel()
		return nil, ErrGCS
	}
	request.Host = net.JoinHostPort(c.dest.ServerName, port)
	request.GetBody = nil
	if body != nil {
		request.ContentLength = int64(len(body))
		if len(body) == 0 {
			request.Body = http.NoBody
		}
	}
	for k, v := range extra {
		request.Header.Set(k, v)
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Accept-Encoding", "identity")
	response, err := c.client.Do(request)
	if err == nil {
		c.observe(response.TLS)
	}
	if err != nil {
		stop()
		cancel()
		var wrapped *url.Error
		if errors.As(err, &wrapped) {
			err = wrapped.Err
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, errors.Join(ErrGCS, err)
		}
		return nil, ErrGCS
	}
	return &gcsResponse{status: response.StatusCode, header: response.Header, body: &s3Body{ReadCloser: response.Body, done: func() { stop(); cancel() }}}, nil
}

// gcsFailure maps a refusal by status. Throttling and server errors can be
// retried before anything is visible; refusals of authority cannot.
func gcsFailure(r *gcsResponse) error {
	_, _ = io.Copy(io.Discard, io.LimitReader(r.body, 64<<10))
	_ = r.body.Close()
	switch r.status {
	case http.StatusUnauthorized:
		return ErrGCSCredential
	case http.StatusForbidden:
		return ErrGCSDenied
	case http.StatusNotFound:
		return ErrGCSNotFound
	case http.StatusPreconditionFailed, http.StatusConflict:
		return ErrGCSOccupied
	case http.StatusRequestTimeout, http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return ErrGCSBusy
	}
	return ErrGCS
}

func (c *GCSDeliveryClient) objectPath() string {
	return "/storage/v1/b/" + c.dest.Bucket + "/o/" + url.PathEscape(c.name)
}

// gcsResource is the object resource the service reports.
type gcsResource struct {
	Bucket     string            `json:"bucket"`
	Name       string            `json:"name"`
	Size       string            `json:"size"`
	Generation string            `json:"generation"`
	MD5Hash    string            `json:"md5Hash"`
	CRC32C     string            `json:"crc32c"`
	Metadata   map[string]string `json:"metadata"`
}

func gcsDecode(r *gcsResponse, v any) error {
	defer r.body.Close()
	data, err := io.ReadAll(io.LimitReader(r.body, 1<<20+1))
	if err != nil || len(data) > 1<<20 || json.Unmarshal(data, v) != nil {
		return ErrGCS
	}
	return nil
}

// ours reports whether an object resource is the one this delivery
// uploaded: its name, size and service-computed MD5 and CRC32C are the
// accepted file's, and its metadata names the delivery. Encoders that drop
// zero values (the testbench's proto3 JSON) omit the size of an empty
// object; that is read as zero only when zero is expected, and the media
// read-back still checks the length and the hash.
func (c *GCSDeliveryClient) ours(o gcsResource) bool {
	size := o.Size == strconv.FormatInt(c.size, 10) || c.size == 0 && o.Size == ""
	return o.Bucket == c.dest.Bucket && o.Name == c.name && size && gcsDigits.MatchString(o.Generation) &&
		(c.md5 == "" || o.MD5Hash == c.md5 && o.CRC32C == c.crc32c) &&
		o.Metadata["freightctl_delivery"] == c.delivery && o.Metadata["freightctl_sha256"] == c.digest && o.Metadata["freightctl_size"] == strconv.FormatInt(c.size, 10)
}

// RequireAbsent checks that no live object has the name yet. A missing
// bucket also answers 404 here; opening the upload tells the two apart.
func (c *GCSDeliveryClient) RequireAbsent(ctx context.Context) error {
	r, err := c.do(ctx, http.MethodGet, c.objectPath(), nil, nil)
	if err != nil {
		return err
	}
	if r.status == http.StatusOK {
		_ = r.body.Close()
		return ErrGCSOccupied
	}
	if err = gcsFailure(r); errors.Is(err, ErrGCSNotFound) {
		return nil
	}
	return err
}

func (c *GCSDeliveryClient) chunkCount() int {
	if c.size == 0 {
		return 1
	}
	return int((c.size + GCSChunkSize - 1) / GCSChunkSize)
}

// open starts the upload session. The declared MD5 and CRC32C and the
// ifGenerationMatch=0 condition are checked by the service at finalization.
func (c *GCSDeliveryClient) open(ctx context.Context) (string, error) {
	resource, _ := json.Marshal(map[string]any{"name": c.name, "contentType": "application/octet-stream", "md5Hash": c.md5, "crc32c": c.crc32c,
		"metadata": map[string]string{"freightctl_delivery": c.delivery, "freightctl_sha256": c.digest, "freightctl_size": strconv.FormatInt(c.size, 10)}})
	query := url.Values{"uploadType": {"resumable"}, "name": {c.name}, "ifGenerationMatch": {"0"}}
	r, err := c.do(ctx, http.MethodPost, "/upload/storage/v1/b/"+c.dest.Bucket+"/o?"+query.Encode(), resource, map[string]string{
		"Content-Type": "application/json; charset=UTF-8", "X-Upload-Content-Type": "application/octet-stream", "X-Upload-Content-Length": strconv.FormatInt(c.size, 10)})
	if err != nil {
		return "", err
	}
	if r.status != http.StatusOK && r.status != http.StatusCreated {
		return "", gcsFailure(r)
	}
	location := r.header.Get("Location")
	_ = r.body.Close()
	return c.session(location)
}

// session accepts only an upload session for this bucket on the pinned
// service; requests to it still go to the pinned address.
func (c *GCSDeliveryClient) session(location string) (string, error) {
	u, err := url.Parse(location)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Fragment != "" || u.Path != "/upload/storage/v1/b/"+c.dest.Bucket+"/o" {
		return "", ErrGCS
	}
	_, port, _ := net.SplitHostPort(c.dest.Address)
	if u.Host != c.dest.ServerName && u.Host != net.JoinHostPort(c.dest.ServerName, port) {
		return "", ErrGCS
	}
	query, err := url.ParseQuery(u.RawQuery)
	id := query.Get("upload_id")
	if err != nil || len(query["upload_id"]) != 1 || id == "" || len(id) > 1024 || strings.IndexFunc(id, func(r rune) bool { return r < 0x21 || r > 0x7e }) >= 0 {
		return "", ErrGCS
	}
	for k := range query {
		if k != "upload_id" && k != "uploadType" && k != "name" && k != "ifGenerationMatch" {
			return "", ErrGCS
		}
	}
	return u.Path + "?" + u.RawQuery, nil
}

func (c *GCSDeliveryClient) readChunk(file *os.File, n int) ([]byte, error) {
	start := int64(n) * GCSChunkSize
	data := make([]byte, min(int64(GCSChunkSize), c.size-start))
	if _, err := file.ReadAt(data, start); err != nil && !(errors.Is(err, io.EOF) && len(data) == 0) {
		return nil, ErrGCS
	}
	return data, nil
}

// Upload opens the session and sends every chunk but the last. The service
// must acknowledge each with 308 and exactly the bytes received so far.
// Nothing is visible yet.
func (c *GCSDeliveryClient) Upload(ctx context.Context, file *os.File) (*GCSUpload, error) {
	if c.md5 == "" {
		return nil, ErrGCS
	}
	session, err := c.open(ctx)
	if err != nil {
		return nil, err
	}
	upload := &GCSUpload{session: session, Chunks: c.chunkCount()}
	for n := 0; n < upload.Chunks-1; n++ {
		data, err := c.readChunk(file, n)
		if err != nil {
			return nil, err
		}
		end := upload.sent + int64(len(data)) - 1
		r, err := c.do(ctx, http.MethodPut, session, data, map[string]string{"Content-Type": "application/octet-stream", "Content-Range": "bytes " + strconv.FormatInt(upload.sent, 10) + "-" + strconv.FormatInt(end, 10) + "/*"})
		Clear(data)
		if err != nil {
			return nil, err
		}
		if r.status != http.StatusPermanentRedirect {
			return nil, gcsFailure(r)
		}
		received := r.header.Values("Range")
		_ = r.body.Close()
		if len(received) != 1 || received[0] != "bytes=0-"+strconv.FormatInt(end, 10) {
			return nil, ErrGCS
		}
		upload.sent = end + 1
	}
	return upload, nil
}

// Finalize sends the last chunk. This is the one call that makes the object
// visible, and only if the whole file matches the declared MD5 and CRC32C
// and no live object has the name. A failure or missing answer says nothing
// about whether the object exists.
func (c *GCSDeliveryClient) Finalize(ctx context.Context, upload *GCSUpload, file *os.File) (*GCSObject, error) {
	if upload == nil || upload.session == "" || upload.sent != int64(upload.Chunks-1)*GCSChunkSize {
		return nil, ErrGCS
	}
	data, err := c.readChunk(file, upload.Chunks-1)
	if err != nil {
		return nil, err
	}
	rangeHeader := "bytes */0"
	if c.size > 0 {
		rangeHeader = "bytes " + strconv.FormatInt(upload.sent, 10) + "-" + strconv.FormatInt(c.size-1, 10) + "/" + strconv.FormatInt(c.size, 10)
	}
	r, err := c.do(ctx, http.MethodPut, upload.session, data, map[string]string{"Content-Type": "application/octet-stream", "Content-Range": rangeHeader})
	Clear(data)
	if err != nil {
		return nil, err
	}
	if r.status != http.StatusOK && r.status != http.StatusCreated {
		return nil, gcsFailure(r)
	}
	var o gcsResource
	if err = gcsDecode(r, &o); err != nil || !c.ours(o) {
		return nil, ErrGCS
	}
	return &GCSObject{Generation: o.Generation, MD5: o.MD5Hash, CRC32C: o.CRC32C}, nil
}

// VerifyFinal is read-only. The live object must be this delivery's (name,
// size, metadata and, when known, the service's MD5 and CRC32C), and if a
// generation is expected it must be that one. The media of exactly that
// generation must then hash to the accepted SHA-256. Matching bytes
// establish integrity at read time, not business acceptance.
func (c *GCSDeliveryClient) VerifyFinal(ctx context.Context, generation string) (*GCSObject, error) {
	r, err := c.do(ctx, http.MethodGet, c.objectPath(), nil, nil)
	if err != nil {
		return nil, err
	}
	if r.status != http.StatusOK {
		_ = gcsFailure(r)
		return nil, ErrGCS
	}
	var o gcsResource
	if err = gcsDecode(r, &o); err != nil || !c.ours(o) || generation != "" && o.Generation != generation {
		return nil, ErrGCS
	}
	r, err = c.do(ctx, http.MethodGet, c.objectPath()+"?alt=media&generation="+o.Generation, nil, nil)
	if err != nil {
		return nil, err
	}
	defer r.body.Close()
	encoding := r.header.Values("Content-Encoding")
	if r.status != http.StatusOK || r.header.Get("x-goog-generation") != o.Generation || r.header.Get("Content-Length") != strconv.FormatInt(c.size, 10) ||
		len(encoding) > 1 || len(encoding) == 1 && encoding[0] != "identity" {
		return nil, ErrGCS
	}
	hash := sha256.New()
	buffer := make([]byte, 32<<10)
	for copied := int64(0); copied < c.size; {
		n, err := io.ReadFull(r.body, buffer[:min(int64(len(buffer)), c.size-copied)])
		if err != nil {
			return nil, ErrGCS
		}
		hash.Write(buffer[:n])
		copied += int64(n)
		if err = c.check(); err != nil {
			return nil, err
		}
	}
	var extra [1]byte
	if n, err := r.body.Read(extra[:]); n != 0 || err != io.EOF || hex.EncodeToString(hash.Sum(nil)) != c.digest {
		return nil, ErrGCS
	}
	return &GCSObject{Generation: o.Generation, MD5: o.MD5Hash, CRC32C: o.CRC32C}, nil
}
