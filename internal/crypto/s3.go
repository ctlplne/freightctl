package crypto

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// S3 delivery speaks the S3 REST API to one bucket on one S3-compatible
// service: path-style requests to a pinned numeric address, TLS 1.3 to a
// pinned CA and server name, and AWS Signature Version 4 with an access key
// whose secret stays in a protected reference. Every byte sent is covered by
// the signature (x-amz-content-sha256) and by a per-part SHA-256 checksum
// the service checks and echoes.
var (
	ErrS3           = errors.New("S3 identity, authority or protocol acknowledgement failed")
	ErrS3Trust      = errors.New("S3 trust anchor or secret key reference changed")
	ErrS3Denied     = errors.New("S3 service denied this access key the operation")
	ErrS3Credential = errors.New("S3 service refused the access key or its signature")
	ErrS3Occupied   = errors.New("S3 object key already exists")
	ErrS3NoSuchKey  = errors.New("S3 object key is absent")
)

// S3PartSize is the fixed multipart part size. Every part but the last is
// exactly this size, so part numbers and boundaries follow from the file
// size alone and a resumed upload can be checked part by part.
const (
	S3PartSize = 8 << 20
	s3MaxParts = 10000
)

type S3Destination struct {
	Address      string `json:"address"`
	ServerName   string `json:"server_name"`
	CAFile       string `json:"ca_reference"`
	CASHA256     string `json:"ca_sha256"`
	Region       string `json:"region"`
	Bucket       string `json:"bucket"`
	AccessKeyID  string `json:"access_key_id"`
	SecretFile   string `json:"secret_key_reference"`
	SecretSHA256 string `json:"secret_key_sha256"`
}

var (
	s3Bucket    = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	s3Region    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	s3AccessKey = regexp.MustCompile(`^[A-Za-z0-9._-]{3,128}$`)
	s3Segment   = regexp.MustCompile(`^[A-Za-z0-9._-]{1,255}$`)
)

// ValidS3Key accepts object keys made of plain segments separated by "/":
// no leading or trailing slash, no "." or ".." segment, nothing to encode.
func ValidS3Key(key string) bool {
	if len(key) < 1 || len(key) > 1024 {
		return false
	}
	for _, segment := range strings.Split(key, "/") {
		if !s3Segment.MatchString(segment) || segment == "." || segment == ".." {
			return false
		}
	}
	return true
}

func ValidateS3Destination(d S3Destination) error {
	if !ValidHTTPSPeer(d.Address, d.ServerName) || !s3Region.MatchString(d.Region) || !s3Bucket.MatchString(d.Bucket) ||
		strings.Contains(d.Bucket, "..") || net.ParseIP(d.Bucket) != nil || !s3AccessKey.MatchString(d.AccessKeyID) ||
		!httpsReadDigest(d.CASHA256) || !httpsReadDigest(d.SecretSHA256) {
		return ErrS3
	}
	for _, ref := range []string{d.CAFile, d.SecretFile} {
		if !filepath.IsAbs(ref) || filepath.Clean(ref) != ref || !ftpsText(ref, 1024) {
			return ErrS3
		}
	}
	return nil
}

// s3Escape is the RFC 3986 encoding SigV4 uses: unreserved characters stay,
// everything else is %XX with upper-case hex.
func s3Escape(s string, slash bool) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || c == '~' || slash && c == '/' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func s3HMAC(key []byte, data string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(data))
	return m.Sum(nil)
}

// S3Signature computes an AWS Signature Version 4 Authorization header for
// the s3 service. headers must already hold host, x-amz-date and
// x-amz-content-sha256; every header given is signed.
func S3Signature(method, path string, query url.Values, headers map[string]string, accessKey string, secret []byte, region string, now time.Time) string {
	keys := make([]string, 0, len(query))
	for k := range query {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var canonicalQuery []string
	for _, k := range keys {
		values := append([]string(nil), query[k]...)
		sort.Strings(values)
		for _, v := range values {
			canonicalQuery = append(canonicalQuery, s3Escape(k, false)+"="+s3Escape(v, false))
		}
	}
	names := make([]string, 0, len(headers))
	lower := map[string]string{}
	for k, v := range headers {
		n := strings.ToLower(k)
		names = append(names, n)
		lower[n] = strings.Join(strings.Fields(v), " ")
	}
	sort.Strings(names)
	var canonicalHeaders strings.Builder
	for _, n := range names {
		canonicalHeaders.WriteString(n + ":" + lower[n] + "\n")
	}
	signed := strings.Join(names, ";")
	request := strings.Join([]string{method, s3Escape(path, true), strings.Join(canonicalQuery, "&"), canonicalHeaders.String(), signed, lower["x-amz-content-sha256"]}, "\n")
	day := now.UTC().Format("20060102")
	scope := day + "/" + region + "/s3/aws4_request"
	sum := sha256.Sum256([]byte(request))
	toSign := "AWS4-HMAC-SHA256\n" + now.UTC().Format("20060102T150405Z") + "\n" + scope + "\n" + hex.EncodeToString(sum[:])
	seed := append([]byte("AWS4"), secret...)
	key := s3HMAC(s3HMAC(s3HMAC(s3HMAC(seed, day), region), "s3"), "aws4_request")
	Clear(seed)
	signature := hex.EncodeToString(s3HMAC(key, toSign))
	Clear(key)
	return "AWS4-HMAC-SHA256 Credential=" + accessKey + "/" + scope + ",SignedHeaders=" + signed + ",Signature=" + signature
}

// S3Part is one uploaded part as the service reports it.
type S3Part struct {
	Number         int    `xml:"PartNumber"`
	ETag           string `xml:"ETag"`
	Size           int64  `xml:"Size"`
	ChecksumSHA256 string `xml:"ChecksumSHA256"`
}

// S3Upload is the outcome of the parts phase: the upload to complete, every
// part in order, and how many were found already uploaded and verified.
type S3Upload struct {
	ID       string
	Parts    []S3Part
	Reused   int
	Uploaded int
}

// S3Object is what a read-back observed.
type S3Object struct {
	ETag      string
	VersionID string
}

// S3DeliveryClient binds one exact object key, size and SHA-256. It has no
// arbitrary method, key, bucket, delete-object or overwrite capability:
// completion is conditional on the key being absent, and the only removal it
// can perform is aborting an unfinished upload of its own key.
type S3DeliveryClient struct {
	peerCertificateExpiry
	ctx       context.Context
	cancel    context.CancelFunc
	transport *http.Transport
	client    *http.Client
	dest      S3Destination
	secret    *Secret
	key       string
	delivery  string
	size      int64
	digest    string
	check     func() error
	now       func() time.Time
}

func NewS3DeliveryClient(ctx context.Context, d S3Destination, key, delivery string, size int64, digest string, check func() error) (*S3DeliveryClient, error) {
	if ValidateS3Destination(d) != nil || !ValidS3Key(key) || !s3Segment.MatchString(delivery) || size < 0 || size > S3PartSize*s3MaxParts || !httpsReadDigest(digest) || check == nil {
		return nil, ErrS3
	}
	if err := check(); err != nil {
		return nil, err
	}
	trust, err := httpsReadTrust(HTTPSReadDestination{Address: d.Address, ServerName: d.ServerName, CAFile: d.CAFile, CASHA256: d.CASHA256})
	if err != nil {
		return nil, ErrS3Trust
	}
	secret, err := ReadSecret(d.SecretFile, 1024)
	if err != nil {
		return nil, ErrS3Trust
	}
	if !EqualString(Digest(secret.Bytes), d.SecretSHA256) || len(secret.Bytes) == 0 || bytes.IndexFunc(secret.Bytes, func(r rune) bool { return r < 0x21 || r > 0x7e }) >= 0 {
		secret.Close()
		return nil, ErrS3Trust
	}
	root, cancel := context.WithCancel(ctx)
	transport := pinnedHTTPTransport(trust, d.Address)
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	transport.Protocols = protocols
	// One exchange per connection: Go's transport never silently replays a
	// request on a reused connection, so every write is sent at most once.
	transport.DisableKeepAlives = true
	transport.ResponseHeaderTimeout = 30 * time.Second
	return &S3DeliveryClient{ctx: root, cancel: cancel, transport: transport, dest: d, secret: secret, key: key, delivery: delivery, size: size, digest: digest, check: check, now: time.Now,
		client: &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func (c *S3DeliveryClient) Close() error {
	c.cancel()
	c.transport.CloseIdleConnections()
	c.secret.Close()
	return nil
}

type s3Response struct {
	status int
	header http.Header
	body   io.ReadCloser
}

// do sends one signed request for this client's bucket (object is false) or
// object key. The body, if any, is fully in memory and hashed into the
// signature.
func (c *S3DeliveryClient) do(ctx context.Context, method string, object bool, query url.Values, body []byte, extra map[string]string) (*s3Response, error) {
	if err := errors.Join(c.ctx.Err(), ctx.Err()); err != nil {
		return nil, err
	}
	if err := c.check(); err != nil {
		return nil, err
	}
	path := "/" + c.dest.Bucket
	if object {
		path += "/" + c.key
	}
	_, port, _ := net.SplitHostPort(c.dest.Address)
	host := net.JoinHostPort(c.dest.ServerName, port)
	now := c.now()
	payload := sha256.Sum256(body)
	headers := map[string]string{"host": host, "x-amz-date": now.UTC().Format("20060102T150405Z"), "x-amz-content-sha256": hex.EncodeToString(payload[:])}
	for k, v := range extra {
		if strings.HasPrefix(strings.ToLower(k), "x-amz-") {
			headers[strings.ToLower(k)] = v
		}
	}
	u := url.URL{Scheme: "https", Host: c.dest.Address, Path: path, RawQuery: s3Query(query)}
	op, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(c.ctx, cancel)
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	request, err := http.NewRequestWithContext(op, method, u.String(), reader)
	if err != nil {
		stop()
		cancel()
		return nil, ErrS3
	}
	request.Host = host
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
	for k, v := range headers {
		if k != "host" {
			request.Header.Set(k, v)
		}
	}
	request.Header.Set("Authorization", S3Signature(method, path, query, headers, c.dest.AccessKeyID, c.secret.Bytes, c.dest.Region, now))
	request.Header.Set("Accept-Encoding", "identity")
	response, err := c.client.Do(request)
	if err == nil {
		c.observe(response.TLS)
	}
	if err != nil {
		stop()
		cancel()
		return nil, errors.Join(ErrS3, err)
	}
	return &s3Response{status: response.StatusCode, header: response.Header, body: &s3Body{ReadCloser: response.Body, done: func() { stop(); cancel() }}}, nil
}

type s3Body struct {
	io.ReadCloser
	done func()
}

func (b *s3Body) Close() error {
	err := b.ReadCloser.Close()
	b.done()
	return err
}

func s3Query(query url.Values) string {
	keys := make([]string, 0, len(query))
	for k := range query {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		for _, v := range query[k] {
			parts = append(parts, s3Escape(k, false)+"="+s3Escape(v, false))
		}
	}
	return strings.Join(parts, "&")
}

// s3Document reads a bounded XML body into v. An S3 <Error> document, which
// the service may send even with status 200, is mapped to an error.
func s3Document(r *s3Response, limit int64, v any) error {
	defer r.body.Close()
	data, err := io.ReadAll(io.LimitReader(r.body, limit+1))
	if err != nil || int64(len(data)) > limit {
		return ErrS3
	}
	var failure struct {
		XMLName xml.Name
		Code    string `xml:"Code"`
	}
	if len(bytes.TrimSpace(data)) > 0 && xml.Unmarshal(data, &failure) == nil && failure.XMLName.Local == "Error" {
		return s3Failure(failure.Code)
	}
	if r.status/100 != 2 {
		if r.status == http.StatusForbidden {
			return ErrS3Denied
		}
		return ErrS3
	}
	if v == nil {
		return nil
	}
	if xml.Unmarshal(data, v) != nil {
		return ErrS3
	}
	return nil
}

func s3Failure(code string) error {
	switch code {
	case "AccessDenied", "AllAccessDisabled":
		return ErrS3Denied
	case "InvalidAccessKeyId", "SignatureDoesNotMatch", "InvalidToken", "ExpiredToken":
		return ErrS3Credential
	case "PreconditionFailed":
		return ErrS3Occupied
	case "NoSuchKey":
		return ErrS3NoSuchKey
	}
	return ErrS3
}

// RequireAbsent checks that nothing is stored at the key yet. It asks for
// one byte rather than a HEAD, because only a GET's error document says
// whether a refusal was the key's policy or the signature.
func (c *S3DeliveryClient) RequireAbsent(ctx context.Context) error {
	r, err := c.do(ctx, http.MethodGet, true, nil, nil, map[string]string{"Range": "bytes=0-0"})
	if err != nil {
		return err
	}
	switch r.status {
	case http.StatusOK, http.StatusPartialContent, http.StatusRequestedRangeNotSatisfiable:
		_ = r.body.Close()
		return ErrS3Occupied
	}
	err = s3Document(r, 64<<10, nil)
	if errors.Is(err, ErrS3NoSuchKey) {
		return nil
	}
	if err == nil {
		return ErrS3
	}
	return err
}

func (c *S3DeliveryClient) head(ctx context.Context) (http.Header, error) {
	r, err := c.do(ctx, http.MethodHead, true, nil, nil, nil)
	if err != nil {
		return nil, err
	}
	_ = r.body.Close()
	if r.status != http.StatusOK {
		return nil, ErrS3
	}
	return r.header, nil
}

func s3Base64SHA256(data []byte) string {
	sum := sha256.Sum256(data)
	return base64.StdEncoding.EncodeToString(sum[:])
}

func (c *S3DeliveryClient) partCount() int {
	if c.size == 0 {
		return 1
	}
	return int((c.size + S3PartSize - 1) / S3PartSize)
}

func (c *S3DeliveryClient) partBounds(n int) (int64, int64) {
	start := int64(n-1) * S3PartSize
	return start, min(int64(S3PartSize), c.size-start)
}

// uploads lists unfinished uploads whose key is exactly this client's key.
func (c *S3DeliveryClient) uploads(ctx context.Context) ([]string, error) {
	r, err := c.do(ctx, http.MethodGet, false, url.Values{"uploads": {""}, "prefix": {c.key}, "max-uploads": {"100"}}, nil, nil)
	if err != nil {
		return nil, err
	}
	var result struct {
		Truncated bool `xml:"IsTruncated"`
		Uploads   []struct {
			Key      string `xml:"Key"`
			UploadID string `xml:"UploadId"`
		} `xml:"Upload"`
	}
	if err = s3Document(r, 1<<20, &result); err != nil {
		return nil, err
	}
	if result.Truncated {
		return nil, ErrS3
	}
	var ids []string
	for _, u := range result.Uploads {
		if u.Key == c.key {
			if u.UploadID == "" || len(u.UploadID) > 1024 {
				return nil, ErrS3
			}
			ids = append(ids, u.UploadID)
		}
	}
	return ids, nil
}

func (c *S3DeliveryClient) parts(ctx context.Context, id string) ([]S3Part, error) {
	var all []S3Part
	marker := 0
	for {
		r, err := c.do(ctx, http.MethodGet, true, url.Values{"uploadId": {id}, "max-parts": {"1000"}, "part-number-marker": {strconv.Itoa(marker)}}, nil, nil)
		if err != nil {
			return nil, err
		}
		var result struct {
			Truncated bool     `xml:"IsTruncated"`
			Next      int      `xml:"NextPartNumberMarker"`
			Parts     []S3Part `xml:"Part"`
		}
		if err = s3Document(r, 4<<20, &result); err != nil {
			return nil, err
		}
		all = append(all, result.Parts...)
		if len(all) > s3MaxParts {
			return nil, ErrS3
		}
		if !result.Truncated {
			return all, nil
		}
		if result.Next <= marker {
			return nil, ErrS3
		}
		marker = result.Next
	}
}

func (c *S3DeliveryClient) abort(ctx context.Context, id string) error {
	r, err := c.do(ctx, http.MethodDelete, true, url.Values{"uploadId": {id}}, nil, nil)
	if err != nil {
		return err
	}
	if err = s3Document(r, 64<<10, nil); err != nil {
		return err
	}
	if r.status != http.StatusNoContent && r.status != http.StatusOK {
		return ErrS3
	}
	return nil
}

func (c *S3DeliveryClient) create(ctx context.Context) (string, error) {
	r, err := c.do(ctx, http.MethodPost, true, url.Values{"uploads": {""}}, []byte{}, map[string]string{
		"Content-Type": "application/octet-stream", "x-amz-checksum-algorithm": "SHA256",
		"x-amz-meta-freightctl-delivery": c.delivery, "x-amz-meta-freightctl-sha256": c.digest, "x-amz-meta-freightctl-size": strconv.FormatInt(c.size, 10)})
	if err != nil {
		return "", err
	}
	var result struct {
		Bucket   string `xml:"Bucket"`
		Key      string `xml:"Key"`
		UploadID string `xml:"UploadId"`
	}
	if err = s3Document(r, 64<<10, &result); err != nil {
		return "", err
	}
	if result.Bucket != c.dest.Bucket || result.Key != c.key || result.UploadID == "" || len(result.UploadID) > 1024 {
		return "", ErrS3
	}
	return result.UploadID, nil
}

// readPart reads part n from the exact custody descriptor.
func (c *S3DeliveryClient) readPart(file *os.File, n int) ([]byte, error) {
	start, length := c.partBounds(n)
	data := make([]byte, length)
	if _, err := file.ReadAt(data, start); err != nil && !(errors.Is(err, io.EOF) && length == 0) {
		return nil, ErrS3
	}
	return data, nil
}

func (c *S3DeliveryClient) uploadPart(ctx context.Context, id string, n int, data []byte) (S3Part, error) {
	checksum := s3Base64SHA256(data)
	r, err := c.do(ctx, http.MethodPut, true, url.Values{"partNumber": {strconv.Itoa(n)}, "uploadId": {id}}, data, map[string]string{"x-amz-checksum-sha256": checksum})
	if err != nil {
		return S3Part{}, err
	}
	etag := r.header.Get("ETag")
	echo := r.header.Get("x-amz-checksum-sha256")
	if err = s3Document(r, 64<<10, nil); err != nil {
		return S3Part{}, err
	}
	// The service must have computed the same SHA-256 over what it stored.
	if r.status != http.StatusOK || !s3ETag(etag) || echo != checksum {
		return S3Part{}, ErrS3
	}
	return S3Part{Number: n, ETag: etag, Size: int64(len(data)), ChecksumSHA256: checksum}, nil
}

func s3ETag(tag string) bool {
	if len(tag) < 3 || len(tag) > 1024 || tag[0] != '"' || tag[len(tag)-1] != '"' {
		return false
	}
	for _, b := range []byte(tag[1 : len(tag)-1]) {
		if b < 0x21 || b > 0x7e || b == '"' {
			return false
		}
	}
	return true
}

// UploadParts makes sure an unfinished upload of this key holds every part
// of the file, without making anything visible. Parts an earlier attempt
// left are reused only when their number, size and SHA-256 equal this file's
// part exactly; anything else, or more than one unfinished upload, is
// aborted and the upload starts again.
func (c *S3DeliveryClient) UploadParts(ctx context.Context, file *os.File) (*S3Upload, error) {
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() != c.size {
		return nil, ErrS3
	}
	ids, err := c.uploads(ctx)
	if err != nil {
		return nil, err
	}
	count := c.partCount()
	upload := &S3Upload{Parts: make([]S3Part, count)}
	have := make([]bool, count)
	if len(ids) == 1 {
		listed, err := c.parts(ctx, ids[0])
		if err != nil {
			return nil, err
		}
		upload.ID = ids[0]
		for _, p := range listed {
			if p.Number < 1 || p.Number > count || have[p.Number-1] || !s3ETag(p.ETag) {
				upload.ID = ""
				break
			}
			data, err := c.readPart(file, p.Number)
			if err != nil {
				return nil, err
			}
			if p.Size != int64(len(data)) || p.ChecksumSHA256 != s3Base64SHA256(data) {
				upload.ID = ""
				break
			}
			have[p.Number-1], upload.Parts[p.Number-1] = true, p
			upload.Reused++
		}
	}
	if upload.ID == "" {
		for _, id := range ids {
			if err = c.abort(ctx, id); err != nil {
				return nil, err
			}
		}
		if upload.ID, err = c.create(ctx); err != nil {
			return nil, err
		}
		upload.Reused, have = 0, make([]bool, count)
	}
	for n := 1; n <= count; n++ {
		if have[n-1] {
			continue
		}
		data, err := c.readPart(file, n)
		if err != nil {
			return nil, err
		}
		part, err := c.uploadPart(ctx, upload.ID, n, data)
		Clear(data)
		if err != nil {
			return nil, err
		}
		upload.Parts[n-1] = part
		upload.Uploaded++
	}
	return upload, nil
}

// Complete asks the service to assemble the parts into the object, only if
// the key is still absent. This is the one call that makes bytes visible: a
// failure or missing answer says nothing about whether the object exists.
func (c *S3DeliveryClient) Complete(ctx context.Context, upload *S3Upload) (string, error) {
	if upload == nil || upload.ID == "" || len(upload.Parts) != c.partCount() {
		return "", ErrS3
	}
	var body bytes.Buffer
	body.WriteString(`<CompleteMultipartUpload xmlns="http://s3.amazonaws.com/doc/2006-03-01/">`)
	for i, p := range upload.Parts {
		if p.Number != i+1 || !s3ETag(p.ETag) || p.ChecksumSHA256 == "" {
			return "", ErrS3
		}
		fmt.Fprintf(&body, "<Part><PartNumber>%d</PartNumber><ETag>", p.Number)
		_ = xml.EscapeText(&body, []byte(p.ETag))
		body.WriteString("</ETag><ChecksumSHA256>")
		_ = xml.EscapeText(&body, []byte(p.ChecksumSHA256))
		body.WriteString("</ChecksumSHA256></Part>")
	}
	body.WriteString("</CompleteMultipartUpload>")
	r, err := c.do(ctx, http.MethodPost, true, url.Values{"uploadId": {upload.ID}}, body.Bytes(), map[string]string{"If-None-Match": "*", "Content-Type": "application/xml"})
	if err != nil {
		return "", err
	}
	if r.status == http.StatusPreconditionFailed {
		_ = r.body.Close()
		return "", ErrS3Occupied
	}
	var result struct {
		Bucket string `xml:"Bucket"`
		Key    string `xml:"Key"`
		ETag   string `xml:"ETag"`
	}
	if err = s3Document(r, 64<<10, &result); err != nil {
		return "", err
	}
	if r.status != http.StatusOK || result.Bucket != c.dest.Bucket || result.Key != c.key || !s3ETag(result.ETag) {
		return "", ErrS3
	}
	return result.ETag, nil
}

// VerifyFinal is read-only. The object must carry this delivery's
// identifier and digest in its metadata, have exactly the accepted size, and
// its full GET must hash to the accepted SHA-256. Matching bytes establish
// integrity at read time, not business acceptance.
// ours reports whether a response describes the object this delivery
// created: its metadata names the delivery and the accepted SHA-256, and its
// length is the accepted size.
func (c *S3DeliveryClient) ours(h http.Header) bool {
	return len(h.Values("x-amz-meta-freightctl-delivery")) == 1 && h.Get("x-amz-meta-freightctl-delivery") == c.delivery &&
		len(h.Values("x-amz-meta-freightctl-sha256")) == 1 && h.Get("x-amz-meta-freightctl-sha256") == c.digest &&
		h.Get("Content-Length") == strconv.FormatInt(c.size, 10)
}

func (c *S3DeliveryClient) VerifyFinal(ctx context.Context) (*S3Object, error) {
	header, err := c.head(ctx)
	if err != nil {
		return nil, err
	}
	etag := header.Get("ETag")
	if !s3ETag(etag) || !c.ours(header) {
		return nil, ErrS3
	}
	r, err := c.do(ctx, http.MethodGet, true, nil, nil, map[string]string{"If-Match": etag})
	if err != nil {
		return nil, err
	}
	defer r.body.Close()
	// An ETag does not name one stored object: the same bytes uploaded again
	// in the same part layout get the same ETag. So the GET must carry this
	// delivery's metadata too, or an object swapped in between the HEAD and
	// the GET would be claimed.
	encoding := r.header.Values("Content-Encoding")
	if r.status != http.StatusOK || r.header.Get("ETag") != etag || !c.ours(r.header) || len(r.header.Values("Content-Range")) != 0 || len(encoding) > 1 || len(encoding) == 1 && encoding[0] != "identity" {
		return nil, ErrS3
	}
	hash := sha256.New()
	buffer := make([]byte, 32<<10)
	for copied := int64(0); copied < c.size; {
		n, err := io.ReadFull(r.body, buffer[:min(int64(len(buffer)), c.size-copied)])
		if err != nil {
			return nil, errors.Join(ErrS3, err)
		}
		hash.Write(buffer[:n])
		copied += int64(n)
		if err = c.check(); err != nil {
			return nil, err
		}
	}
	var extra [1]byte
	if n, err := r.body.Read(extra[:]); n != 0 || err != io.EOF || hex.EncodeToString(hash.Sum(nil)) != c.digest {
		return nil, ErrS3
	}
	version := header.Get("x-amz-version-id")
	if len(version) > 1024 || strings.IndexFunc(version, func(r rune) bool { return r < 0x21 || r > 0x7e }) >= 0 {
		return nil, ErrS3
	}
	return &S3Object{ETag: etag, VersionID: version}, nil
}
