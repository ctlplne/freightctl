package crypto

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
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

// Azure Blob delivery speaks the Blob service REST API to one container of
// one storage account: production-style requests (the account is the first
// label of the TLS server name) to a pinned numeric address, TLS 1.3 to a
// pinned CA, and a shared access signature (SAS) kept in a protected
// reference. A SAS is a bearer token carried in the query string, so no URL
// built here ever reaches an error, a log or a receipt.
//
// A block blob is assembled like a puzzle: blocks are staged invisibly under
// block IDs, then one Put Block List names the blocks in order and makes the
// blob visible. The service checks each block's Content-MD5 and echoes it.
// Put Block List checks only block names, never contents, so a writer with
// rights to the same blob could restage a block between staging and commit;
// the full read-back after the commit is what tells such a blob apart.
var (
	ErrAzure           = errors.New("Azure Blob identity, authority or protocol acknowledgement failed")
	ErrAzureTrust      = errors.New("Azure Blob trust anchor or SAS reference changed")
	ErrAzureDenied     = errors.New("Azure Blob service denied this SAS the operation")
	ErrAzureCredential = errors.New("Azure Blob service refused the SAS signature")
	ErrAzureContainer  = errors.New("Azure Blob container does not exist")
	ErrAzureBusy       = errors.New("Azure Blob service is throttling or busy")
	ErrAzureOccupied   = errors.New("Azure Blob name already exists")
	ErrAzureNoSuchBlob = errors.New("Azure Blob name is absent")
)

// AzureBlockSize is the fixed block size: every block but the last is
// exactly this size, so the block count follows from the file size alone.
const (
	AzureBlockSize  = 8 << 20
	azureMaxBlocks  = 50000
	azureAPIVersion = "2025-11-05"
)

type AzureBlobDestination struct {
	Address    string `json:"address"`
	ServerName string `json:"server_name"`
	CAFile     string `json:"ca_reference"`
	CASHA256   string `json:"ca_sha256"`
	Account    string `json:"account"`
	Container  string `json:"container"`
	SASFile    string `json:"sas_reference"`
	SASSHA256  string `json:"sas_sha256"`
}

var (
	azureAccount   = regexp.MustCompile(`^[a-z0-9]{3,24}$`)
	azureContainer = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9]|-[a-z0-9]){2,62}$`)
	azureMetaName  = map[string]string{"delivery": "x-ms-meta-freightctl_delivery", "sha256": "x-ms-meta-freightctl_sha256", "size": "x-ms-meta-freightctl_size"}
	// Query names freightctl itself sets; a SAS that carries one could change
	// the operation a request performs.
	azureReservedQuery = map[string]bool{"comp": true, "blockid": true, "blocklisttype": true, "restype": true, "snapshot": true, "versionid": true, "timeout": true, "prefix": true}
)

// ValidAzureBlobName accepts the same plain names as S3 keys: segments of
// [A-Za-z0-9._-] separated by "/", nothing to encode.
func ValidAzureBlobName(name string) bool { return ValidS3Key(name) }

func ValidateAzureBlobDestination(d AzureBlobDestination) error {
	// The account is the first label of the server name, as in
	// <account>.blob.core.windows.net, so the TLS identity names the account.
	if !ValidHTTPSPeer(d.Address, d.ServerName) || net.ParseIP(d.ServerName) != nil || !azureAccount.MatchString(d.Account) ||
		!strings.HasPrefix(d.ServerName, d.Account+".blob.") || !azureContainer.MatchString(d.Container) ||
		!httpsReadDigest(d.CASHA256) || !httpsReadDigest(d.SASSHA256) {
		return ErrAzure
	}
	for _, ref := range []string{d.CAFile, d.SASFile} {
		if !filepath.IsAbs(ref) || filepath.Clean(ref) != ref || !ftpsText(ref, 1024) {
			return ErrAzure
		}
	}
	return nil
}

// AzureBlock is one staged block.
type AzureBlock struct {
	ID   string
	Size int64
	MD5  string
}

// AzureStaging is the outcome of the block phase: every block in order,
// staged by this attempt under IDs nobody could have predicted.
type AzureStaging struct {
	Blocks []AzureBlock
}

// AzureObject is what a read-back observed.
type AzureObject struct {
	ETag      string
	VersionID string
}

// AzureBlobDeliveryClient binds one exact blob name, size and SHA-256. It has
// no arbitrary method, blob, container, delete or overwrite capability:
// the commit is conditional on the name being absent, and nothing here can
// remove a blob.
type AzureBlobDeliveryClient struct {
	peerCertificateExpiry
	ctx       context.Context
	cancel    context.CancelFunc
	transport *http.Transport
	client    *http.Client
	dest      AzureBlobDestination
	sas       *Secret
	name      string
	delivery  string
	size      int64
	digest    string
	check     func() error
}

func NewAzureBlobDeliveryClient(ctx context.Context, d AzureBlobDestination, name, delivery string, size int64, digest string, check func() error) (*AzureBlobDeliveryClient, error) {
	if ValidateAzureBlobDestination(d) != nil || !ValidAzureBlobName(name) || !s3Segment.MatchString(delivery) || size < 0 || size > AzureBlockSize*azureMaxBlocks || !httpsReadDigest(digest) || check == nil {
		return nil, ErrAzure
	}
	if err := check(); err != nil {
		return nil, err
	}
	trust, err := httpsReadTrust(HTTPSReadDestination{Address: d.Address, ServerName: d.ServerName, CAFile: d.CAFile, CASHA256: d.CASHA256})
	if err != nil {
		return nil, ErrAzureTrust
	}
	sas, err := ReadSecret(d.SASFile, 4096)
	if err != nil {
		return nil, ErrAzureTrust
	}
	if !EqualString(Digest(sas.Bytes), d.SASSHA256) || !validAzureSAS(sas.Bytes) {
		sas.Close()
		return nil, ErrAzureTrust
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
	return &AzureBlobDeliveryClient{ctx: root, cancel: cancel, transport: transport, dest: d, sas: sas, name: name, delivery: delivery, size: size, digest: digest, check: check,
		client: &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

// validAzureSAS accepts a query string with a signature and nothing that
// could name another operation.
func validAzureSAS(raw []byte) bool {
	if len(raw) == 0 || bytes.IndexFunc(raw, func(r rune) bool { return r < 0x21 || r > 0x7e || r == '#' || r == '?' }) >= 0 {
		return false
	}
	query, err := url.ParseQuery(string(raw))
	if err != nil || len(query["sig"]) != 1 || query.Get("sig") == "" {
		return false
	}
	for k := range query {
		if azureReservedQuery[strings.ToLower(k)] {
			return false
		}
	}
	return true
}

func (c *AzureBlobDeliveryClient) Close() error {
	c.cancel()
	c.transport.CloseIdleConnections()
	c.sas.Close()
	return nil
}

type azureResponse struct {
	status int
	header http.Header
	body   io.ReadCloser
}

// do sends one request for this client's exact blob. The SAS is appended to
// the query; transport errors are returned without the URL that carries it.
func (c *AzureBlobDeliveryClient) do(ctx context.Context, method string, query url.Values, body []byte, extra map[string]string) (*azureResponse, error) {
	if err := errors.Join(c.ctx.Err(), ctx.Err()); err != nil {
		return nil, err
	}
	if err := c.check(); err != nil {
		return nil, err
	}
	_, port, _ := net.SplitHostPort(c.dest.Address)
	raw := query.Encode()
	if raw != "" {
		raw += "&"
	}
	raw += string(c.sas.Bytes)
	u := url.URL{Scheme: "https", Host: c.dest.Address, Path: "/" + c.dest.Container + "/" + c.name, RawQuery: raw}
	target := u.String()
	op, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(c.ctx, cancel)
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	request, err := http.NewRequestWithContext(op, method, target, reader)
	if err != nil {
		stop()
		cancel()
		return nil, ErrAzure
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
	request.Header.Set("x-ms-version", azureAPIVersion)
	request.Header.Set("x-ms-date", time.Now().UTC().Format(http.TimeFormat))
	request.Header.Set("Accept-Encoding", "identity")
	response, err := c.client.Do(request)
	if err == nil {
		c.observe(response.TLS)
	}
	if err != nil {
		stop()
		cancel()
		// *url.Error prints the URL, and the URL carries the SAS.
		var wrapped *url.Error
		if errors.As(err, &wrapped) {
			err = wrapped.Err
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, errors.Join(ErrAzure, err)
		}
		return nil, ErrAzure
	}
	return &azureResponse{status: response.StatusCode, header: response.Header, body: &s3Body{ReadCloser: response.Body, done: func() { stop(); cancel() }}}, nil
}

// azureFailure maps the service's x-ms-error-code. Throttling and server
// errors can be retried before anything is visible; refusals of authority
// cannot.
func azureFailure(r *azureResponse) error {
	_, _ = io.Copy(io.Discard, io.LimitReader(r.body, 64<<10))
	_ = r.body.Close()
	switch r.header.Get("x-ms-error-code") {
	case "AuthenticationFailed", "InvalidAuthenticationInfo", "NoAuthenticationInformation":
		return ErrAzureCredential
	case "AuthorizationFailure", "AuthorizationPermissionMismatch", "AuthorizationResourceTypeMismatch", "AuthorizationServiceMismatch",
		"AuthorizationProtocolMismatch", "AuthorizationSourceIPMismatch", "InsufficientAccountPermissions", "AccountIsDisabled":
		return ErrAzureDenied
	case "ContainerNotFound", "ContainerBeingDeleted", "ContainerDisabled":
		return ErrAzureContainer
	case "BlobNotFound":
		return ErrAzureNoSuchBlob
	case "BlobAlreadyExists", "ConditionNotMet":
		return ErrAzureOccupied
	case "ServerBusy", "OperationTimedOut", "InternalError":
		return ErrAzureBusy
	}
	switch r.status {
	case http.StatusForbidden:
		return ErrAzureDenied
	case http.StatusServiceUnavailable, http.StatusInternalServerError:
		return ErrAzureBusy
	}
	return ErrAzure
}

// RequireAbsent checks that nothing is committed at the name yet.
func (c *AzureBlobDeliveryClient) RequireAbsent(ctx context.Context) error {
	r, err := c.do(ctx, http.MethodHead, nil, nil, nil)
	if err != nil {
		return err
	}
	if r.status == http.StatusOK {
		_ = r.body.Close()
		return ErrAzureOccupied
	}
	err = azureFailure(r)
	if errors.Is(err, ErrAzureNoSuchBlob) {
		return nil
	}
	return err
}

func (c *AzureBlobDeliveryClient) blockCount() int {
	if c.size == 0 {
		return 0
	}
	return int((c.size + AzureBlockSize - 1) / AzureBlockSize)
}

func (c *AzureBlobDeliveryClient) readBlock(file *os.File, n int) ([]byte, error) {
	start := int64(n) * AzureBlockSize
	data := make([]byte, min(int64(AzureBlockSize), c.size-start))
	if _, err := file.ReadAt(data, start); err != nil {
		return nil, ErrAzure
	}
	return data, nil
}

func azureMD5(data []byte) string {
	sum := md5.Sum(data)
	return base64.StdEncoding.EncodeToString(sum[:])
}

func (c *AzureBlobDeliveryClient) stageBlock(ctx context.Context, id string, data []byte) (AzureBlock, error) {
	checksum := azureMD5(data)
	r, err := c.do(ctx, http.MethodPut, url.Values{"comp": {"block"}, "blockid": {id}}, data, map[string]string{"Content-MD5": checksum})
	if err != nil {
		return AzureBlock{}, err
	}
	if r.status != http.StatusCreated {
		return AzureBlock{}, azureFailure(r)
	}
	echo := r.header.Values("Content-MD5")
	_ = r.body.Close()
	// The service must have computed the same MD5 over what it staged.
	if len(echo) != 1 || echo[0] != checksum {
		return AzureBlock{}, ErrAzure
	}
	return AzureBlock{ID: id, Size: int64(len(data)), MD5: checksum}, nil
}

// StageBlocks stages every block of the file under fresh IDs: 16 random
// bytes for this attempt and the block's index. Azure cannot report what a
// staged block contains, so blocks staged by an earlier attempt, or by
// anyone else, are never reused; the commit names only this attempt's IDs
// and Azure discards every other uncommitted block of the name.
func (c *AzureBlobDeliveryClient) StageBlocks(ctx context.Context, file *os.File) (*AzureStaging, error) {
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() != c.size {
		return nil, ErrAzure
	}
	var attempt [16]byte
	if _, err = rand.Read(attempt[:]); err != nil {
		return nil, ErrAzure
	}
	staging := &AzureStaging{Blocks: make([]AzureBlock, 0, c.blockCount())}
	for n := range c.blockCount() {
		var raw [20]byte
		copy(raw[:], attempt[:])
		binary.BigEndian.PutUint32(raw[16:], uint32(n))
		data, err := c.readBlock(file, n)
		if err != nil {
			return nil, err
		}
		block, err := c.stageBlock(ctx, base64.StdEncoding.EncodeToString(raw[:]), data)
		Clear(data)
		if err != nil {
			return nil, err
		}
		staging.Blocks = append(staging.Blocks, block)
	}
	return staging, nil
}

// Commit names the staged blocks in order and makes the blob visible, only
// if nothing is committed at the name. This is the one call that publishes:
// a failure or missing answer says nothing about whether the blob exists.
func (c *AzureBlobDeliveryClient) Commit(ctx context.Context, staging *AzureStaging) (string, error) {
	if staging == nil || len(staging.Blocks) != c.blockCount() {
		return "", ErrAzure
	}
	var body bytes.Buffer
	body.WriteString(`<?xml version="1.0" encoding="utf-8"?><BlockList>`)
	for _, b := range staging.Blocks {
		if len(b.ID) != 28 || b.MD5 == "" {
			return "", ErrAzure
		}
		body.WriteString("<Latest>" + b.ID + "</Latest>")
	}
	body.WriteString("</BlockList>")
	r, err := c.do(ctx, http.MethodPut, url.Values{"comp": {"blocklist"}}, body.Bytes(), map[string]string{
		"If-None-Match": "*", "Content-Type": "application/xml", "Content-MD5": azureMD5(body.Bytes()), "x-ms-blob-content-type": "application/octet-stream",
		azureMetaName["delivery"]: c.delivery, azureMetaName["sha256"]: c.digest, azureMetaName["size"]: strconv.FormatInt(c.size, 10)})
	if err != nil {
		return "", err
	}
	if r.status != http.StatusCreated {
		return "", azureFailure(r)
	}
	etag := r.header.Get("ETag")
	_ = r.body.Close()
	if !s3ETag(etag) {
		return "", ErrAzure
	}
	return etag, nil
}

// ours reports whether a response describes the blob this delivery
// committed: a block blob whose metadata names the delivery and the accepted
// SHA-256 and whose length is the accepted size.
func (c *AzureBlobDeliveryClient) ours(h http.Header) bool {
	for key, want := range map[string]string{azureMetaName["delivery"]: c.delivery, azureMetaName["sha256"]: c.digest, azureMetaName["size"]: strconv.FormatInt(c.size, 10)} {
		if values := h.Values(key); len(values) != 1 || values[0] != want {
			return false
		}
	}
	return h.Get("x-ms-blob-type") == "BlockBlob" && h.Get("Content-Length") == strconv.FormatInt(c.size, 10)
}

// VerifyFinal is read-only. The blob's properties and its full GET (bound to
// the same ETag) must both carry this delivery's metadata and length, and
// every byte must hash to the accepted SHA-256. Matching bytes establish
// integrity at read time, not business acceptance.
func (c *AzureBlobDeliveryClient) VerifyFinal(ctx context.Context) (*AzureObject, error) {
	r, err := c.do(ctx, http.MethodHead, nil, nil, nil)
	if err != nil {
		return nil, err
	}
	if r.status != http.StatusOK {
		_ = azureFailure(r)
		return nil, ErrAzure
	}
	header := r.header
	_ = r.body.Close()
	etag := header.Get("ETag")
	if !s3ETag(etag) || !c.ours(header) {
		return nil, ErrAzure
	}
	r, err = c.do(ctx, http.MethodGet, nil, nil, map[string]string{"If-Match": etag})
	if err != nil {
		return nil, err
	}
	defer r.body.Close()
	encoding := r.header.Values("Content-Encoding")
	if r.status != http.StatusOK || r.header.Get("ETag") != etag || !c.ours(r.header) || len(r.header.Values("Content-Range")) != 0 || len(encoding) > 1 || len(encoding) == 1 && encoding[0] != "identity" {
		return nil, ErrAzure
	}
	hash := sha256.New()
	buffer := make([]byte, 32<<10)
	for copied := int64(0); copied < c.size; {
		n, err := io.ReadFull(r.body, buffer[:min(int64(len(buffer)), c.size-copied)])
		if err != nil {
			return nil, ErrAzure
		}
		hash.Write(buffer[:n])
		copied += int64(n)
		if err = c.check(); err != nil {
			return nil, err
		}
	}
	var extra [1]byte
	if n, err := r.body.Read(extra[:]); n != 0 || err != io.EOF || hex.EncodeToString(hash.Sum(nil)) != c.digest {
		return nil, ErrAzure
	}
	version := header.Get("x-ms-version-id")
	if len(version) > 1024 || strings.IndexFunc(version, func(r rune) bool { return r < 0x21 || r > 0x7e }) >= 0 {
		return nil, ErrAzure
	}
	return &AzureObject{ETag: etag, VersionID: version}, nil
}
