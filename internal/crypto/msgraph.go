package crypto

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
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

// Microsoft Graph drive delivery writes one file into a OneDrive for
// Business or SharePoint document library ("drive") through Microsoft
// Graph. Three services take part, each reached at a pinned numeric
// address with TLS 1.3, its own server name and one pinned CA bundle:
//
//   - the token service (login.microsoftonline.com) issues an access token
//     to the registered application; freightctl proves the application with
//     a certificate (a client assertion signed by its private key), so no
//     shared secret ever travels;
//   - Graph (graph.microsoft.com) answers questions about the drive and
//     opens upload sessions;
//   - the drive's own host (contoso.sharepoint.com) takes the session's
//     bytes and serves the read-back.
//
// An upload session is a numbered ticket for one name. With deferCommit
// the bytes stay invisible until one final empty POST makes the file
// appear, refused if the name already exists. Like posting pages into a
// sealed envelope and then dropping it in the box: everything before the
// drop can be redone, the drop cannot. The session URL is a capability
// (it needs no token), so it is never logged, stored or returned.
var (
	ErrGraph           = errors.New("Microsoft Graph identity, authority or protocol acknowledgement failed")
	ErrGraphTrust      = errors.New("Microsoft Graph trust anchor or application credential reference changed")
	ErrGraphDenied     = errors.New("Microsoft Graph denied this application the operation")
	ErrGraphCredential = errors.New("Microsoft Entra ID refused the application credential")
	ErrGraphNotFound   = errors.New("Microsoft Graph drive is absent or not shared with this application")
	ErrGraphBusy       = errors.New("Microsoft Graph is throttling or busy")
	ErrGraphOccupied   = errors.New("Microsoft Graph drive item name already exists")
	// ErrGraphFileAbsent means the folder is visible to this application
	// and the named file is not in it yet. It is os.ErrNotExist, so a
	// scheduled arrival keeps waiting instead of raising attention.
	ErrGraphFileAbsent = fmt.Errorf("Microsoft Graph folder has no file with this name yet: %w", os.ErrNotExist)
)

const (
	// GraphChunkSize is a multiple of the 320 KiB Graph requires.
	GraphChunkSize = 32 * 320 << 10
	graphMaxChunks = 25000
	graphMaxJSON   = 64 << 10
	// An upload survives at most this many interruptions (a cut
	// connection, a lost answer, throttling or a busy service) before the
	// attempt gives up and the delivery is retried with a new session.
	graphMaxRecoveries = 6
	// The longest pause freightctl honours from a Retry-After header; a
	// longer one ends the attempt as busy, so a worker never sleeps on a
	// delivery for long.
	graphMaxRetryAfter = 60 * time.Second
	graphMaxBackoff    = 15 * time.Second
	// Graph API calls (not session uploads) are tried at most this many
	// times when Graph answers 429, or 503 to a read.
	graphCallTries = 3
)

// GraphDriveDestination names one drive and the three pinned services.
type GraphDriveDestination struct {
	Address           string `json:"address"`
	ServerName        string `json:"server_name"`
	TokenAddress      string `json:"token_address"`
	TokenServerName   string `json:"token_server_name"`
	ContentAddress    string `json:"content_address"`
	ContentServerName string `json:"content_server_name"`
	CAFile            string `json:"ca_reference"`
	CASHA256          string `json:"ca_sha256"`
	Tenant            string `json:"tenant_id"`
	ClientID          string `json:"client_id"`
	CredentialFile    string `json:"credential_reference"`
	CredentialSHA256  string `json:"credential_sha256"`
	DriveID           string `json:"drive_id"`
}

var (
	graphGUID  = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	graphDrive = regexp.MustCompile(`^[A-Za-z0-9!_-]{1,128}$`)
)

// ValidGraphItemPath accepts the same plain names as S3 keys: segments of
// [A-Za-z0-9._-] separated by "/", nothing to encode.
func ValidGraphItemPath(name string) bool { return ValidS3Key(name) }

func ValidateGraphDriveDestination(d GraphDriveDestination) error {
	for _, peer := range [][2]string{{d.Address, d.ServerName}, {d.TokenAddress, d.TokenServerName}, {d.ContentAddress, d.ContentServerName}} {
		if !ValidHTTPSPeer(peer[0], peer[1]) || net.ParseIP(peer[1]) != nil {
			return ErrGraph
		}
	}
	if !graphGUID.MatchString(d.Tenant) || !graphGUID.MatchString(d.ClientID) || !graphDrive.MatchString(d.DriveID) ||
		!httpsReadDigest(d.CASHA256) || !httpsReadDigest(d.CredentialSHA256) {
		return ErrGraph
	}
	for _, ref := range []string{d.CAFile, d.CredentialFile} {
		if !filepath.IsAbs(ref) || filepath.Clean(ref) != ref || !ftpsText(ref, 1024) {
			return ErrGraph
		}
	}
	return nil
}

// graphApplication is the certificate credential: the private key signs
// client assertions; the certificate's SHA-256 thumbprint names it to
// Entra ID.
type graphApplication struct {
	key    *rsa.PrivateKey
	x5t256 string
}

// parseGraphCredential reads a PEM file holding one PKCS #8 RSA private key
// (at least 2048 bits) and the one certificate for its public key.
func parseGraphCredential(raw []byte) (*graphApplication, error) {
	var key *rsa.PrivateKey
	var cert *x509.Certificate
	for rest := raw; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			if len(bytes.TrimSpace(rest)) != 0 {
				return nil, ErrGraphTrust
			}
			break
		}
		switch {
		case block.Type == "PRIVATE KEY" && key == nil:
			parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
			Clear(block.Bytes)
			k, ok := parsed.(*rsa.PrivateKey)
			if err != nil || !ok || k.N.BitLen() < 2048 {
				return nil, ErrGraphTrust
			}
			key = k
		case block.Type == "CERTIFICATE" && cert == nil:
			c, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, ErrGraphTrust
			}
			cert = c
		default:
			return nil, ErrGraphTrust
		}
	}
	if key == nil || cert == nil {
		return nil, ErrGraphTrust
	}
	if public, ok := cert.PublicKey.(*rsa.PublicKey); !ok || !public.Equal(&key.PublicKey) {
		return nil, ErrGraphTrust
	}
	thumbprint := sha256.Sum256(cert.Raw)
	return &graphApplication{key: key, x5t256: base64.RawURLEncoding.EncodeToString(thumbprint[:])}, nil
}

// graphAssertion is the client assertion for one token request, in the
// form Entra ID documents for certificate credentials: a PS256 JWT (RSA-PSS,
// SHA-256) naming the certificate by its SHA-256 thumbprint, issued by the
// application for the tenant's token endpoint, valid ten minutes, with a
// fresh identifier so it cannot be replayed.
func graphAssertion(app *graphApplication, clientID, audience string, now time.Time) (string, error) {
	header, _ := json.Marshal(map[string]string{"alg": "PS256", "typ": "JWT", "x5t#S256": app.x5t256})
	claims, _ := json.Marshal(map[string]any{"iss": clientID, "sub": clientID, "aud": audience, "jti": NewID(),
		"nbf": now.Unix(), "iat": now.Unix(), "exp": now.Add(10 * time.Minute).Unix()})
	input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(claims)
	sum := sha256.Sum256([]byte(input))
	signature, err := rsa.SignPSS(rand.Reader, app.key, crypto.SHA256, sum[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	if err != nil {
		return "", ErrGraph
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

// GraphUpload is an open session with every byte uploaded but not
// committed.
type GraphUpload struct {
	session string // capability: path and query on the content host
	Chunks  int
	// Recovered counts interruptions the session survived: each one was
	// followed by asking the session which byte it expects next.
	Recovered int
}

// GraphItem is what a read-back observed.
type GraphItem struct {
	ID       string
	ETag     string
	QuickXor string
	Size     int64
}

// graphPeer is one pinned service.
type graphPeer struct {
	address, serverName string
	transport           *http.Transport
	client              *http.Client
}

// GraphDriveDeliveryClient binds one exact item path, size and SHA-256. It
// has no arbitrary method, path, drive, delete or overwrite capability:
// every write names this path with conflictBehavior=fail.
type GraphDriveDeliveryClient struct {
	// The Graph API host's certificate on the newest verified answer, for
	// the delivery's receipt.
	peerCertificateExpiry
	ctx      context.Context
	cancel   context.CancelFunc
	graph    graphPeer
	token    graphPeer
	content  graphPeer
	dest     GraphDriveDestination
	app      *graphApplication
	access   *Secret
	expires  time.Time
	path     string
	delivery string
	size     int64
	digest   string
	quickXor string
	check    func() error
	now      func() time.Time
	wait     func(context.Context, time.Duration) error
}

// NewGraphDriveDeliveryClient also hashes the exact custody file for the
// QuickXorHash Graph reports (when source is given).
func NewGraphDriveDeliveryClient(ctx context.Context, d GraphDriveDestination, path, delivery string, size int64, digest string, source *os.File, check func() error) (*GraphDriveDeliveryClient, error) {
	if !ValidGraphItemPath(path) || !s3Segment.MatchString(delivery) || size < 0 || size > GraphChunkSize*graphMaxChunks || !httpsReadDigest(digest) {
		return nil, ErrGraph
	}
	c, err := newGraphClient(ctx, d, check)
	if err != nil {
		return nil, err
	}
	c.path, c.delivery, c.size, c.digest = path, delivery, size, digest
	if source != nil {
		if c.quickXor, err = graphHashes(source, size, digest); err != nil {
			c.Close()
			return nil, err
		}
	}
	return c, nil
}

// newGraphClient checks the destination, reads and checks the pinned
// credential and builds the three pinned peers. It binds no item.
func newGraphClient(ctx context.Context, d GraphDriveDestination, check func() error) (*GraphDriveDeliveryClient, error) {
	if ValidateGraphDriveDestination(d) != nil || check == nil {
		return nil, ErrGraph
	}
	if err := check(); err != nil {
		return nil, err
	}
	secret, err := ReadSecret(d.CredentialFile, 32<<10)
	if err != nil {
		return nil, ErrGraphTrust
	}
	if !EqualString(Digest(secret.Bytes), d.CredentialSHA256) {
		secret.Close()
		return nil, ErrGraphTrust
	}
	app, err := parseGraphCredential(secret.Bytes)
	secret.Close()
	if err != nil {
		return nil, err
	}
	c := &GraphDriveDeliveryClient{dest: d, app: app, check: check, now: time.Now}
	c.wait = c.pause
	peer := func(address, serverName string) (graphPeer, error) {
		trust, err := httpsReadTrust(HTTPSReadDestination{Address: address, ServerName: serverName, CAFile: d.CAFile, CASHA256: d.CASHA256})
		if err != nil {
			return graphPeer{}, ErrGraphTrust
		}
		transport := pinnedHTTPTransport(trust, address)
		protocols := new(http.Protocols)
		protocols.SetHTTP1(true)
		transport.Protocols = protocols
		// One exchange per connection: a write is never replayed on a
		// reused connection.
		transport.DisableKeepAlives = true
		transport.ResponseHeaderTimeout = 60 * time.Second
		return graphPeer{address: address, serverName: serverName, transport: transport,
			client: &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
	}
	if c.graph, err = peer(d.Address, d.ServerName); err != nil {
		return nil, err
	}
	if c.token, err = peer(d.TokenAddress, d.TokenServerName); err != nil {
		return nil, err
	}
	if c.content, err = peer(d.ContentAddress, d.ContentServerName); err != nil {
		return nil, err
	}
	c.ctx, c.cancel = context.WithCancel(ctx)
	return c, nil
}

// graphHashes computes the QuickXorHash of the custody file and checks its
// SHA-256 in the same pass.
func graphHashes(file *os.File, size int64, digest string) (string, error) {
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() != size {
		return "", ErrGraph
	}
	q, s := NewQuickXorHash(), sha256.New()
	if n, err := io.Copy(io.MultiWriter(q, s), io.NewSectionReader(file, 0, size)); err != nil || n != size || hex.EncodeToString(s.Sum(nil)) != digest {
		return "", ErrGraph
	}
	return QuickXorBase64(q), nil
}

// QuickXor is the QuickXorHash of the bound file, in Graph's form.
func (c *GraphDriveDeliveryClient) QuickXor() string { return c.quickXor }

func (c *GraphDriveDeliveryClient) Close() error {
	if c.cancel != nil {
		c.cancel()
	}
	for _, p := range []graphPeer{c.graph, c.token, c.content} {
		if p.transport != nil {
			p.transport.CloseIdleConnections()
		}
	}
	if c.access != nil {
		c.access.Close()
		c.access = nil
	}
	c.app = nil
	return nil
}

type graphResponse struct {
	status int
	header http.Header
	body   io.ReadCloser
}

// send makes one request to one pinned peer. target is a path with its
// query; transport errors are returned without it, because a session's
// query is a capability.
func (c *GraphDriveDeliveryClient) send(ctx context.Context, p graphPeer, method, target string, body []byte, extra map[string]string) (*graphResponse, error) {
	if err := errors.Join(c.ctx.Err(), ctx.Err()); err != nil {
		return nil, err
	}
	if err := c.check(); err != nil {
		return nil, err
	}
	_, port, _ := net.SplitHostPort(p.address)
	op, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(c.ctx, cancel)
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	request, err := http.NewRequestWithContext(op, method, "https://"+p.address+target, reader)
	if err != nil {
		stop()
		cancel()
		return nil, ErrGraph
	}
	request.Host = p.serverName
	if port != "443" {
		request.Host = net.JoinHostPort(p.serverName, port)
	}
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
	request.Header.Set("Accept-Encoding", "identity")
	response, err := p.client.Do(request)
	if err == nil && p.client == c.graph.client {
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
			return nil, errors.Join(ErrGraph, err)
		}
		return nil, ErrGraph
	}
	return &graphResponse{status: response.StatusCode, header: response.Header, body: &s3Body{ReadCloser: response.Body, done: func() { stop(); cancel() }}}, nil
}

// authorize returns a current access token, asking the token service for
// one with a fresh client assertion when none is held or it ends within
// five minutes.
func (c *GraphDriveDeliveryClient) authorize(ctx context.Context) (string, error) {
	if c.access != nil && c.now().Before(c.expires.Add(-5*time.Minute)) {
		return string(c.access.Bytes), nil
	}
	if c.access != nil {
		c.access.Close()
		c.access = nil
	}
	endpoint := "/" + c.dest.Tenant + "/oauth2/v2.0/token"
	audience := "https://" + c.dest.TokenServerName + endpoint
	assertion, err := graphAssertion(c.app, c.dest.ClientID, audience, c.now())
	if err != nil {
		return "", err
	}
	form := url.Values{"client_id": {c.dest.ClientID}, "scope": {"https://" + c.dest.ServerName + "/.default"}, "grant_type": {"client_credentials"},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}, "client_assertion": {assertion}}
	r, err := c.send(ctx, c.token, http.MethodPost, endpoint, []byte(form.Encode()), map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
	if err != nil {
		return "", err
	}
	defer r.body.Close()
	raw, err := io.ReadAll(io.LimitReader(r.body, graphMaxJSON+1))
	if err != nil || len(raw) > graphMaxJSON {
		return "", ErrGraph
	}
	switch {
	case r.status == http.StatusBadRequest || r.status == http.StatusUnauthorized:
		// invalid_client, unauthorized_client, invalid_grant and friends.
		Clear(raw)
		return "", ErrGraphCredential
	case r.status == http.StatusTooManyRequests || r.status >= 500:
		return "", ErrGraphBusy
	case r.status != http.StatusOK:
		return "", ErrGraph
	}
	var answer struct {
		Type    string          `json:"token_type"`
		Expires json.RawMessage `json:"expires_in"`
		Token   string          `json:"access_token"`
	}
	err = json.Unmarshal(raw, &answer)
	Clear(raw)
	seconds, convErr := strconv.Atoi(strings.Trim(string(answer.Expires), `"`))
	if err != nil || !strings.EqualFold(answer.Type, "Bearer") || convErr != nil || seconds < 60 || seconds > 86400 ||
		len(answer.Token) < 16 || len(answer.Token) > 16<<10 || strings.ContainsFunc(answer.Token, func(r rune) bool { return r < 0x21 || r > 0x7e }) {
		return "", ErrGraph
	}
	c.access = ProtectBytes([]byte(answer.Token))
	c.expires = c.now().Add(time.Duration(seconds) * time.Second)
	return answer.Token, nil
}

// graphCall sends one Graph request with the current access token. When
// Graph throttles it (429), or is busy answering a read (503), it waits as
// long as Retry-After asks (at most graphMaxRetryAfter) and tries again,
// at most graphCallTries times in all; a 429 means Graph did not act on
// the request, so repeating it changes nothing.
func (c *GraphDriveDeliveryClient) graphCall(ctx context.Context, method, target string, body []byte) (*graphResponse, error) {
	for try := 1; ; try++ {
		token, err := c.authorize(ctx)
		if err != nil {
			return nil, err
		}
		extra := map[string]string{"Authorization": "Bearer " + token, "Accept": "application/json"}
		if body != nil {
			extra["Content-Type"] = "application/json"
		}
		r, err := c.send(ctx, c.graph, method, target, body, extra)
		if err != nil || try == graphCallTries || !(r.status == http.StatusTooManyRequests || r.status == http.StatusServiceUnavailable && method == http.MethodGet) {
			return r, err
		}
		delay, ok := graphRetryAfter(r.header, graphBackoff(try-1), c.now())
		if !ok {
			return r, nil
		}
		_ = graphFailure(r)
		if err = c.wait(ctx, delay); err != nil {
			return nil, err
		}
	}
}

// graphBackoff is the pause after the k-th interruption when the service
// names none: 1 s, 2 s, 4 s ... at most graphMaxBackoff.
func graphBackoff(k int) time.Duration {
	return min(time.Second<<min(k, 10), graphMaxBackoff)
}

// graphRetryAfter reads Retry-After as seconds or an HTTP date. Without
// one the fallback applies. A pause longer than graphMaxRetryAfter is
// refused (false): the attempt ends as busy instead of holding a worker.
func graphRetryAfter(h http.Header, fallback time.Duration, now time.Time) (time.Duration, bool) {
	v := strings.TrimSpace(h.Get("Retry-After"))
	if v == "" {
		return fallback, true
	}
	var d time.Duration
	if seconds, err := strconv.Atoi(v); err == nil {
		if seconds < 0 || seconds > int(graphMaxRetryAfter/time.Second) {
			return 0, false
		}
		d = time.Duration(seconds) * time.Second
	} else if at, err := http.ParseTime(v); err == nil {
		d = max(at.Sub(now), 0)
	} else {
		return fallback, true
	}
	return d, d <= graphMaxRetryAfter
}

// pause waits d unless the attempt or the client is cancelled first.
func (c *GraphDriveDeliveryClient) pause(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-c.ctx.Done():
		return c.ctx.Err()
	case <-timer.C:
		return nil
	}
}

// graphFailure maps a refusal by status. Throttling and server errors can
// be retried before anything is visible; refusals of authority cannot.
func graphFailure(r *graphResponse) error {
	_, _ = io.Copy(io.Discard, io.LimitReader(r.body, graphMaxJSON))
	_ = r.body.Close()
	switch r.status {
	case http.StatusUnauthorized:
		return ErrGraphCredential
	case http.StatusForbidden:
		return ErrGraphDenied
	case http.StatusNotFound:
		return ErrGraphNotFound
	case http.StatusConflict, http.StatusPreconditionFailed:
		return ErrGraphOccupied
	case http.StatusRequestTimeout, http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return ErrGraphBusy
	}
	return ErrGraph
}

func graphDecode(r *graphResponse, v any) error {
	defer r.body.Close()
	raw, err := io.ReadAll(io.LimitReader(r.body, graphMaxJSON+1))
	if err != nil || len(raw) > graphMaxJSON || json.Unmarshal(raw, v) != nil {
		return ErrGraph
	}
	return nil
}

func (c *GraphDriveDeliveryClient) drivePath() string { return "/v1.0/drives/" + c.dest.DriveID }
func (c *GraphDriveDeliveryClient) itemPath() string  { return c.drivePath() + "/root:/" + c.path }

type graphResource struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	ETag     string `json:"eTag"`
	Size     *int64 `json:"size"`
	Download string `json:"@microsoft.graph.downloadUrl"`
	File     *struct {
		Hashes struct {
			QuickXor string `json:"quickXorHash"`
		} `json:"hashes"`
	} `json:"file"`
	Folder *struct {
		ChildCount int64 `json:"childCount"`
	} `json:"folder"`
	Parent struct {
		DriveID string `json:"driveId"`
	} `json:"parentReference"`
}

// RequireAbsent checks that the drive is reachable and that nothing has
// this item's path yet.
func (c *GraphDriveDeliveryClient) RequireAbsent(ctx context.Context) error {
	r, err := c.graphCall(ctx, http.MethodGet, c.drivePath()+"?$select=id", nil)
	if err != nil {
		return err
	}
	if r.status != http.StatusOK {
		return graphFailure(r)
	}
	var drive struct {
		ID string `json:"id"`
	}
	if err = graphDecode(r, &drive); err != nil || !strings.EqualFold(drive.ID, c.dest.DriveID) {
		return ErrGraph
	}
	r, err = c.graphCall(ctx, http.MethodGet, c.itemPath()+"?$select=id", nil)
	if err != nil {
		return err
	}
	switch r.status {
	case http.StatusNotFound:
		_ = graphFailure(r)
		return nil
	case http.StatusOK:
		_ = graphFailure(r)
		return ErrGraphOccupied
	}
	return graphFailure(r)
}

func (c *GraphDriveDeliveryClient) chunkCount() int {
	return int((c.size + GraphChunkSize - 1) / GraphChunkSize)
}

// session accepts an upload or download URL only on the drive's own pinned
// host and port, over https, and keeps its path and query.
func (c *GraphDriveDeliveryClient) session(raw string) (string, error) {
	u, err := url.Parse(raw)
	_, pinned, _ := net.SplitHostPort(c.dest.ContentAddress)
	port := u.Port()
	if port == "" {
		port = "443"
	}
	if err != nil || u.Scheme != "https" || u.User != nil || u.Fragment != "" || !strings.EqualFold(u.Hostname(), c.dest.ContentServerName) ||
		port != pinned || !strings.HasPrefix(u.EscapedPath(), "/") || len(raw) > 8<<10 {
		return "", ErrGraph
	}
	target := u.EscapedPath()
	if u.RawQuery != "" {
		target += "?" + u.RawQuery
	}
	return target, nil
}

// Upload opens a deferred-commit session conditional on the name being
// absent and uploads every byte. Nothing is visible until Commit. A file
// of zero bytes has no session: its single PUT is the commit.
//
// An interrupted chunk is resumed, not restarted: after a cut connection,
// a lost answer, throttling or a busy service, freightctl waits (as long
// as Retry-After asks, within graphMaxRetryAfter), asks the session which
// byte it expects next, and continues from there. Like a courier who drops
// a box on the stairs and phones the desk: "did page 41 arrive?" The
// answer must be exactly the start of the interrupted chunk (resend it)
// or exactly its end (it landed; go on); any other answer is a protocol
// failure. After graphMaxRecoveries interruptions, or when the session is
// gone (404), the attempt ends and the next one opens a new session.
func (c *GraphDriveDeliveryClient) Upload(ctx context.Context, file *os.File) (*GraphUpload, error) {
	if c.size == 0 {
		return &GraphUpload{}, nil
	}
	name := c.path[strings.LastIndexByte(c.path, '/')+1:]
	body, _ := json.Marshal(map[string]any{"item": map[string]string{"@microsoft.graph.conflictBehavior": "fail", "name": name}, "deferCommit": true})
	r, err := c.graphCall(ctx, http.MethodPost, c.itemPath()+":/createUploadSession", body)
	if err != nil {
		return nil, err
	}
	if r.status != http.StatusOK {
		return nil, graphFailure(r)
	}
	var opened struct {
		UploadURL string `json:"uploadUrl"`
	}
	if err = graphDecode(r, &opened); err != nil {
		return nil, err
	}
	target, err := c.session(opened.UploadURL)
	if err != nil {
		return nil, err
	}
	upload := &GraphUpload{session: target}
	buffer := make([]byte, GraphChunkSize)
	// expects reports whether a nextExpectedRanges answer names exactly
	// the byte at offset (or nothing at all once every byte is in).
	expects := func(next []string, offset int64) bool {
		if offset == c.size {
			return len(next) == 0
		}
		return len(next) == 1 && strings.HasPrefix(next[0], strconv.FormatInt(offset, 10)+"-")
	}
	var progress struct {
		Next []string `json:"nextExpectedRanges"`
	}
	asking := false
	for sent := int64(0); sent < c.size; {
		n := min(int64(GraphChunkSize), c.size-sent)
		if asking {
			// The session's own status: no token, the URL is the credential.
			r, err = c.send(ctx, c.content, http.MethodGet, target, nil, nil)
			if err == nil && r.status == http.StatusOK {
				progress.Next = nil
				if err = graphDecode(r, &progress); err != nil {
					return nil, err
				}
				switch {
				case expects(progress.Next, sent):
				case expects(progress.Next, sent+n):
					sent += n
					upload.Chunks++
				default:
					return nil, ErrGraph
				}
				asking = false
				continue
			}
		} else {
			if _, err = file.ReadAt(buffer[:n], sent); err != nil {
				return nil, ErrGraph
			}
			r, err = c.send(ctx, c.content, http.MethodPut, target, buffer[:n], map[string]string{
				"Content-Range": "bytes " + strconv.FormatInt(sent, 10) + "-" + strconv.FormatInt(sent+n-1, 10) + "/" + strconv.FormatInt(c.size, 10)})
			if err == nil && r.status == http.StatusAccepted {
				progress.Next = nil
				if err = graphDecode(r, &progress); err != nil {
					return nil, err
				}
				sent += n
				upload.Chunks++
				// The service must expect exactly the next byte, or nothing
				// once all are in. With deferCommit the last chunk too is
				// only accepted (202): a 200/201 here would mean the file
				// became visible before the commit intent, which is refused
				// as a protocol failure.
				if !expects(progress.Next, sent) {
					return nil, ErrGraph
				}
				continue
			}
		}
		delay, err := c.interrupted(r, err, upload.Recovered)
		if err != nil {
			return nil, err
		}
		if upload.Recovered == graphMaxRecoveries {
			return nil, ErrGraphBusy
		}
		upload.Recovered++
		if err = c.wait(ctx, delay); err != nil {
			return nil, err
		}
		asking = true
	}
	if upload.Chunks != c.chunkCount() {
		return nil, ErrGraph
	}
	return upload, nil
}

// interrupted decides whether a failed session request can be resumed
// and how long to wait first. Cancellation, a failed authority check and
// refusals of authority end the attempt; a session that is gone (404)
// ends it too, as a plain protocol failure that is retried with a new
// session, never as a missing drive.
func (c *GraphDriveDeliveryClient) interrupted(r *graphResponse, err error, recovered int) (time.Duration, error) {
	fallback := graphBackoff(recovered)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, ErrGraph) {
			return 0, err
		}
		// A transport failure: the connection broke or its answer was lost.
		return fallback, nil
	}
	switch r.status {
	case http.StatusRequestedRangeNotSatisfiable, http.StatusRequestTimeout, http.StatusTooManyRequests,
		http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		delay, ok := graphRetryAfter(r.header, fallback, c.now())
		_ = graphFailure(r)
		if !ok {
			return 0, ErrGraphBusy
		}
		return delay, nil
	case http.StatusNotFound:
		_ = graphFailure(r)
		return 0, ErrGraph
	}
	return 0, graphFailure(r)
}

// Commit makes the file visible: the empty POST to the session (or the
// single PUT of an empty file), refused if the name exists. Every failure
// here is ambiguous to the caller.
func (c *GraphDriveDeliveryClient) Commit(ctx context.Context, upload *GraphUpload) (*GraphItem, error) {
	var r *graphResponse
	var err error
	if c.size == 0 {
		r, err = c.graphCall(ctx, http.MethodPut, c.itemPath()+":/content?@microsoft.graph.conflictBehavior=fail", []byte{})
	} else {
		if upload == nil || upload.session == "" {
			return nil, ErrGraph
		}
		r, err = c.send(ctx, c.content, http.MethodPost, upload.session, []byte{}, nil)
	}
	if err != nil {
		return nil, err
	}
	if r.status != http.StatusCreated && r.status != http.StatusOK {
		return nil, graphFailure(r)
	}
	var item graphResource
	if err = graphDecode(r, &item); err != nil {
		return nil, err
	}
	return c.ours(item)
}

// ours accepts the item only if Graph reports this path's name, the exact
// size and (when the file was hashed) the exact QuickXorHash.
func (c *GraphDriveDeliveryClient) ours(item graphResource) (*GraphItem, error) {
	name := c.path[strings.LastIndexByte(c.path, '/')+1:]
	if item.ID == "" || len(item.ID) > 256 || item.Name != name || item.Size == nil || *item.Size != c.size || item.File == nil ||
		(c.quickXor != "" && item.File.Hashes.QuickXor != c.quickXor) || len(item.ETag) > 256 {
		return nil, ErrGraph
	}
	return &GraphItem{ID: item.ID, ETag: item.ETag, QuickXor: item.File.Hashes.QuickXor, Size: *item.Size}, nil
}

// VerifyFinal reads the item's metadata from Graph and its full content
// from the drive's own host (the pre-authenticated download URL Graph
// gives, accepted only on that pinned host), and requires the exact size,
// QuickXorHash and SHA-256. It only reads.
func (c *GraphDriveDeliveryClient) VerifyFinal(ctx context.Context) (*GraphItem, error) {
	r, err := c.graphCall(ctx, http.MethodGet, c.itemPath(), nil)
	if err != nil {
		return nil, err
	}
	if r.status != http.StatusOK {
		return nil, graphFailure(r)
	}
	var item graphResource
	if err = graphDecode(r, &item); err != nil {
		return nil, err
	}
	observed, err := c.ours(item)
	if err != nil {
		return nil, err
	}
	target, err := c.session(item.Download)
	if err != nil {
		return nil, err
	}
	r, err = c.send(ctx, c.content, http.MethodGet, target, nil, nil)
	if err != nil {
		return nil, err
	}
	if r.status != http.StatusOK {
		return nil, graphFailure(r)
	}
	defer r.body.Close()
	q, s := NewQuickXorHash(), sha256.New()
	n, err := io.Copy(io.MultiWriter(q, s), io.LimitReader(r.body, c.size+1))
	if err != nil || n != c.size || hex.EncodeToString(s.Sum(nil)) != c.digest || QuickXorBase64(q) != observed.QuickXor {
		return nil, ErrGraph
	}
	return observed, nil
}

// GraphDriveReadClient reads files by name from one folder of one drive,
// for collection. It has no upload, commit, delete or listing capability:
// it can only ask Graph for one named file's metadata and then read that
// file's bytes from the drive's own pinned host.
type GraphDriveReadClient struct {
	c      *GraphDriveDeliveryClient
	folder string
}

// MaxGraphRead bounds one collected file.
const MaxGraphRead = 1 << 30

func NewGraphDriveReadClient(ctx context.Context, d GraphDriveDestination, folder string, check func() error) (*GraphDriveReadClient, error) {
	if !ValidGraphItemPath(folder) || len(folder) > 400 {
		return nil, ErrGraph
	}
	c, err := newGraphClient(ctx, d, check)
	if err != nil {
		return nil, err
	}
	return &GraphDriveReadClient{c: c, folder: folder}, nil
}

func (r *GraphDriveReadClient) Close() error { return r.c.Close() }

// Get reads the file at "/<folder>/<name>": Graph must report a file (not
// a folder) with this exact name, its size and QuickXorHash; the bytes come
// from the pinned content host, and the body fails at its end unless they
// hash to that QuickXorHash. The caller still checks the SHA-256 it was
// promised. A missing file in a visible folder is ErrGraphFileAbsent; a
// folder this application cannot see is ErrGraphNotFound.
func (r *GraphDriveReadClient) Get(ctx context.Context, fullPath string) (*HTTPSReadResponse, error) {
	name, ok := strings.CutPrefix(fullPath, "/"+r.folder+"/")
	if !ok || !s3Segment.MatchString(name) || name == "." || name == ".." {
		return nil, ErrGraph
	}
	c := r.c
	response, err := c.graphCall(ctx, http.MethodGet, c.drivePath()+"/root:/"+r.folder+"/"+name, nil)
	if err != nil {
		return nil, err
	}
	if response.status == http.StatusNotFound {
		_ = graphFailure(response) // drains and closes the 404 body
		if err = r.folderVisible(ctx); err != nil {
			return nil, err
		}
		return nil, ErrGraphFileAbsent
	}
	if response.status != http.StatusOK {
		return nil, graphFailure(response)
	}
	var item graphResource
	if err = graphDecode(response, &item); err != nil {
		return nil, err
	}
	if item.Name != name || item.Size == nil || *item.Size < 0 || *item.Size > MaxGraphRead || item.File == nil || len(item.File.Hashes.QuickXor) != 28 {
		return nil, ErrGraph
	}
	target, err := c.session(item.Download)
	if err != nil {
		return nil, err
	}
	content, err := c.send(ctx, c.content, http.MethodGet, target, nil, nil)
	if err != nil {
		return nil, err
	}
	if content.status != http.StatusOK || content.header.Get("Content-Range") != "" ||
		(content.header.Get("Content-Encoding") != "" && content.header.Get("Content-Encoding") != "identity") {
		return nil, graphFailure(content)
	}
	return &HTTPSReadResponse{StatusCode: http.StatusOK, ContentLength: *item.Size, Header: http.Header{},
		Body: &graphReadBody{body: content.body, left: *item.Size, hash: NewQuickXorHash(), want: item.File.Hashes.QuickXor}}, nil
}

// folderVisible tells "this file is not there yet" apart from "this
// application cannot see the folder at all". Graph answers 404 for both,
// so after a 404 for a file freightctl asks for the folder itself: it must
// come back as a folder of this drive. Anything else stays a refusal
// (ErrGraphNotFound, ErrGraphDenied, ...), which needs a person, not
// patience.
func (r *GraphDriveReadClient) folderVisible(ctx context.Context) error {
	c := r.c
	response, err := c.graphCall(ctx, http.MethodGet, c.drivePath()+"/root:/"+r.folder, nil)
	if err != nil {
		return err
	}
	if response.status != http.StatusOK {
		return graphFailure(response)
	}
	var folder graphResource
	if err = graphDecode(response, &folder); err != nil {
		return err
	}
	if folder.Folder == nil || folder.File != nil || folder.Name != r.folder[strings.LastIndex(r.folder, "/")+1:] {
		return ErrGraph
	}
	return nil
}

// graphReadBody yields exactly the reported size and checks the
// QuickXorHash when the last byte has been read.
type graphReadBody struct {
	body io.ReadCloser
	left int64
	hash interface {
		io.Writer
		Sum([]byte) []byte
	}
	want string
	done bool
}

func (b *graphReadBody) Read(p []byte) (int, error) {
	if b.left == 0 {
		if !b.done {
			b.done = true
			var extra [1]byte
			if n, _ := b.body.Read(extra[:]); n != 0 || base64.StdEncoding.EncodeToString(b.hash.Sum(nil)) != b.want {
				return 0, ErrGraph
			}
		}
		return 0, io.EOF
	}
	if int64(len(p)) > b.left {
		p = p[:b.left]
	}
	n, err := b.body.Read(p)
	b.hash.Write(p[:n])
	b.left -= int64(n)
	if err == io.EOF && b.left > 0 {
		return n, io.ErrUnexpectedEOF
	}
	if err == io.EOF {
		err = nil
	}
	return n, err
}

func (b *graphReadBody) Close() error { return b.body.Close() }
