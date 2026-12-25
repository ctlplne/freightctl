package crypto

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ctlplne/freightctl/internal/vpath"
)

var ErrDAVDelivery = errors.New("DAV delivery identity,authority or protocol acknowledgement failed")
var ErrDAVStageOccupied = errors.New("DAV staging path already exists")

// DAVDeliveryClient binds one exact source size/hash and two approved paths.
// It has no arbitrary method,header,recipient or overwrite capability,and it
// deletes nothing but its own staging file,at the exact revision that it read.
// This transport cannot authorize a send:the durable worker must commit its
// publishing intent and retain ambiguity before Publish,which makes the file
// visible under its final name.
type DAVDeliveryClient struct {
	read              *HTTPSReadClient
	stage, final      string
	size              int64
	digest            string
	mu                sync.Mutex
	stageAttempted    bool
	stageAcknowledged bool
	stageETag         string
	published         bool
	// attempt is the number of the delivery's attempt.
	attempt int64
}

// Attempt says which attempt of the delivery this client works for. Receivers
// remember operation keys,so a later attempt creates and deletes the staging
// file under keys of its own. The MOVE keeps one key for ever.
func (c *DAVDeliveryClient) Attempt(number int64) { c.attempt = number }

func NewDAVDeliveryClient(ctx context.Context, d HTTPSReadDestination, stage, final string, size int64, digest string, check func() error) (*DAVDeliveryClient, error) {
	for _, p := range []string{stage, final} {
		canonical, err := vpath.Canonical(p)
		if err != nil || canonical != p || p == "/" || vpath.ControlPath(p) {
			return nil, ErrDAVDelivery
		}
	}
	if vpath.Within(stage, final) || vpath.Within(final, stage) || size < 0 || !httpsReadDigest(digest) {
		return nil, ErrDAVDelivery
	}
	read, err := NewHTTPSReadClient(ctx, d, check)
	if err != nil {
		return nil, errors.Join(ErrDAVDelivery, err)
	}
	// The receiver's operation key records a receipt. Go's HTTP transport
	// also treats the key as permission to retry on a reused connection.
	// Use one HTTP/1 exchange per connection to keep writes one-shot.
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	read.transport.Protocols = protocols
	read.transport.DisableKeepAlives = true
	return &DAVDeliveryClient{read: read, stage: stage, final: final, size: size, digest: digest}, nil
}

// Close does not take the operation mutex:it must interrupt a blocked response.
func (c *DAVDeliveryClient) Close() error { return c.read.Close() }

type guardedDeliverySource struct {
	ctx    context.Context
	check  func() error
	source *io.SectionReader
	read   atomic.Int64
	mu     sync.Mutex
	closed atomic.Bool
	// every, when set, rechecks authority before the first byte, then
	// before any read that starts at least every bytes after the last check,
	// and after the read that releases the last bytes. Zero checks before
	// and after every read. A check is a database transaction, so a large
	// upload uses the same per-MiB cadence as the SMB writer.
	every   int64
	checked int64
}

func (s *guardedDeliverySource) Read(data []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed.Load() {
		return 0, io.ErrClosedPipe
	}
	if err := s.ctx.Err(); err != nil {
		return 0, err
	}
	done := s.read.Load()
	if s.every == 0 || done == 0 || done-s.checked >= s.every {
		if err := s.check(); err != nil {
			return 0, err
		}
		s.checked = done
	}
	n, err := s.source.Read(data[:min(len(data), 32<<10)])
	check := s.ctx.Err()
	if s.every == 0 || done+int64(n) >= s.source.Size() || err != nil {
		check = errors.Join(check, s.check())
	}
	if s.closed.Load() {
		check = errors.Join(check, io.ErrClosedPipe)
	}
	if check != nil {
		Clear(data[:n])
		return 0, check
	}
	s.read.Add(int64(n))
	return n, err
}

func (s *guardedDeliverySource) Close() error { s.closed.Store(true); return nil }

func davDeliveryHeaders() http.Header {
	return http.Header{"Cache-Control": {"no-cache, no-store"}, "Pragma": {"no-cache"}}
}

func (c *DAVDeliveryClient) mutationHeaders(method string) http.Header {
	headers := davDeliveryHeaders()
	meaning := strings.Join([]string{"freightctl-webdav-delivery-v1", c.stage, c.final, strconv.FormatInt(c.size, 10), c.digest}, "\x00")
	if c.attempt > 1 && method != "MOVE" {
		meaning += "\x00attempt " + strconv.FormatInt(c.attempt, 10)
	}
	headers.Set("Idempotency-Key", "dav-"+strings.ToLower(method)+"-"+Digest([]byte(meaning)))
	return headers
}

// ErrDAVOtherBytes is a file that was read to its end and is another one.
var ErrDAVOtherBytes = fmt.Errorf("%w: the receiver holds other bytes", ErrDAVDelivery)

// RequireVacantStage checks the approved staging path without reading bytes.
// The receiver still has to enforce the conditional PUT against concurrent writes.
func (c *DAVDeliveryClient) RequireVacantStage(ctx context.Context) error {
	response, err := c.read.request(ctx, http.MethodHead, c.stage, nil, 0, davDeliveryHeaders())
	if err != nil {
		return errors.Join(ErrDAVDelivery, err)
	}
	if err = response.Body.Close(); err != nil || !davDeliveryIdentity(response) {
		return errors.Join(ErrDAVDelivery, err)
	}
	switch response.StatusCode {
	case http.StatusNotFound:
		return nil
	case http.StatusOK:
		return ErrDAVStageOccupied
	default:
		return ErrDAVDelivery
	}
}

// FinalPresent asks, without reading bytes, whether the approved final
// path already exists. The path carries the delivery ID, so something there
// is either this delivery's earlier publication or someone else's file.
func (c *DAVDeliveryClient) FinalPresent(ctx context.Context) (bool, error) {
	response, err := c.read.request(ctx, http.MethodHead, c.final, nil, 0, davDeliveryHeaders())
	if err != nil {
		return false, errors.Join(ErrDAVDelivery, err)
	}
	if err = response.Body.Close(); err != nil || !davDeliveryIdentity(response) {
		return false, errors.Join(ErrDAVDelivery, err)
	}
	switch response.StatusCode {
	case http.StatusNotFound:
		return false, nil
	case http.StatusOK:
		return true, nil
	default:
		return false, ErrDAVDelivery
	}
}

// ResumeStage takes up what an earlier attempt of this delivery left under the
// staging name, which carries the delivery's ID. It says true if that is the
// whole file, byte for byte: then there is nothing left to send. Anything else
// it removes, but only the exact revision that it looked at, so that PutStage
// can create the file anew. A receiver that names no revision (a strong ETag)
// leaves it with ErrDAVStageOccupied.
func (c *DAVDeliveryClient) ResumeStage(ctx context.Context) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stageAttempted || c.published {
		return false, ErrDAVDelivery
	}
	response, err := c.read.request(ctx, http.MethodHead, c.stage, nil, 0, davDeliveryHeaders())
	if err != nil {
		return false, errors.Join(ErrDAVDelivery, err)
	}
	if err = response.Body.Close(); err != nil || !davDeliveryIdentity(response) {
		return false, errors.Join(ErrDAVDelivery, err)
	}
	if response.StatusCode == http.StatusNotFound {
		return false, nil
	}
	tag := davDeliveryStrongETag(response.Header.Values("Etag"))
	if response.StatusCode != http.StatusOK || tag == "" {
		return false, ErrDAVStageOccupied
	}
	seen, err := c.verify(ctx, c.stage, true)
	if err == nil && seen == tag {
		c.stageAttempted, c.stageAcknowledged, c.stageETag = true, true, tag
		return true, nil
	}
	if err != nil && !errors.Is(err, ErrDAVOtherBytes) {
		return false, err // nobody knows yet what is there
	}
	headers := c.mutationHeaders(http.MethodDelete)
	headers.Set("If-Match", tag)
	response, err = c.read.request(ctx, http.MethodDelete, c.stage, nil, 0, headers)
	if err != nil {
		return false, errors.Join(ErrDAVDelivery, err)
	}
	if err = response.Body.Close(); err != nil {
		return false, errors.Join(ErrDAVDelivery, err)
	}
	switch response.StatusCode {
	case http.StatusOK, http.StatusNoContent, http.StatusNotFound:
		return false, nil
	}
	return false, ErrDAVDelivery
}

// PutStage attempts exclusive creation once. A failure says nothing about
// whether the receiver retained bytes. No automatic resend or cleanup follows.
// Caller keeps ownership of the already verified immutable custody descriptor.
func (c *DAVDeliveryClient) PutStage(ctx context.Context, file *os.File) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stageAttempted || file == nil {
		return ErrDAVDelivery
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() != c.size {
		return ErrDAVDelivery
	}
	c.stageAttempted = true
	source := &guardedDeliverySource{ctx: ctx, check: c.read.check, source: io.NewSectionReader(file, 0, c.size)}
	headers := c.mutationHeaders(http.MethodPut)
	headers.Set("If-None-Match", "*")
	headers.Set("Content-Type", "application/octet-stream")
	headers.Set("X-Content-SHA256", c.digest)
	response, err := c.read.request(ctx, http.MethodPut, c.stage, source, c.size, headers)
	if err != nil {
		return errors.Join(ErrDAVDelivery, err)
	}
	if err = davDeliveryAcknowledgement(response); err != nil || source.read.Load() != c.size {
		return errors.Join(ErrDAVDelivery, err)
	}
	c.stageAcknowledged = true
	return nil
}

func davDeliveryIdentity(response *HTTPSReadResponse) bool {
	encoding := response.Header.Values("Content-Encoding")
	return len(response.Header.Values("Content-Range")) == 0 && (len(encoding) == 0 || len(encoding) == 1 && encoding[0] == "identity")
}

// A single-file exclusive create/MOVE must return201,not204(replaced) or a
// multi-status/redirect. Untrusted response bodies remain bounded and inert.
func davDeliveryAcknowledgement(response *HTTPSReadResponse) error {
	defer response.Body.Close()
	if response.StatusCode != http.StatusCreated || !davDeliveryIdentity(response) || response.ContentLength > 32<<10 {
		return ErrDAVDelivery
	}
	n, err := io.CopyN(io.Discard, response.Body, (32<<10)+1)
	if n > 32<<10 || err != io.EOF {
		return ErrDAVDelivery
	}
	if err = response.Body.Close(); err != nil {
		return errors.Join(ErrDAVDelivery, err)
	}
	return nil
}

func davDeliveryStrongETag(values []string) string {
	if len(values) != 1 {
		return ""
	}
	tag := values[0]
	if len(tag) < 2 || len(tag) > 1024 || tag[0] != '"' || tag[len(tag)-1] != '"' {
		return ""
	}
	for _, b := range []byte(tag[1 : len(tag)-1]) {
		if b < 0x21 || b > 0x7e || b == '"' {
			return ""
		}
	}
	return tag
}

func (c *DAVDeliveryClient) verify(ctx context.Context, path string, stage bool) (string, error) {
	response, err := c.read.request(ctx, http.MethodGet, path, nil, 0, davDeliveryHeaders())
	if err != nil {
		return "", errors.Join(ErrDAVDelivery, err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || !davDeliveryIdentity(response) {
		return "", ErrDAVDelivery
	}
	if response.ContentLength >= 0 && response.ContentLength != c.size {
		return "", ErrDAVOtherBytes
	}
	tag := davDeliveryStrongETag(response.Header.Values("Etag"))
	if stage && tag == "" {
		return "", ErrDAVDelivery
	}
	hash := NewDigest()
	buffer := make([]byte, 32<<10)
	defer Clear(buffer)
	for copied := int64(0); copied < c.size; {
		n, err := io.ReadFull(response.Body, buffer[:min(int64(len(buffer)), c.size-copied)])
		if err == io.EOF && response.ContentLength < 0 {
			return "", ErrDAVOtherBytes // it ends early, and nobody had said how long it is
		}
		if err != nil {
			return "", errors.Join(ErrDAVDelivery, err)
		}
		hash.Write(buffer[:n])
		copied += int64(n)
	}
	var extra [1]byte
	if n, err := response.Body.Read(extra[:]); n != 0 || err != io.EOF || fmt.Sprintf("%x", hash.Sum(nil)) != c.digest {
		return "", ErrDAVOtherBytes
	}
	if err = response.Body.Close(); err != nil {
		return "", errors.Join(ErrDAVDelivery, err)
	}
	return tag, nil
}

// The create acknowledgement must come from this client. Matching bytes could
// already be on the peer, even after it refused the exclusive PUT.
func (c *DAVDeliveryClient) VerifyStage(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.stageETag = ""
	if !c.stageAcknowledged || c.published {
		return ErrDAVDelivery
	}
	tag, err := c.verify(ctx, c.stage, true)
	if err == nil {
		c.stageETag = tag
	}
	return err
}

// Publish attempts one conditional MOVE of the exact verified stage revision.
// Destination always names the same approved TLS authority;no URI is supplied
// by a peer. A failed/absent acknowledgement remains ambiguous to the worker.
func (c *DAVDeliveryClient) Publish(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.published || c.stageETag == "" {
		return ErrDAVDelivery
	}
	c.published = true
	_, port, _ := net.SplitHostPort(c.read.dest.Address)
	destination := url.URL{Scheme: "https", Host: net.JoinHostPort(c.read.dest.ServerName, port), Path: c.final}
	headers := c.mutationHeaders("MOVE")
	headers.Set("Destination", destination.String())
	headers.Set("Overwrite", "F")
	headers.Set("If-Match", c.stageETag)
	response, err := c.read.request(ctx, "MOVE", c.stage, nil, 0, headers)
	if err != nil {
		return errors.Join(ErrDAVDelivery, err)
	}
	return davDeliveryAcknowledgement(response)
}

// VerifyFinal is read-only and may observe an original ambiguous publication.
// Matching bytes establish integrity at read time,not a business receipt/fsync.
func (c *DAVDeliveryClient) VerifyFinal(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, err := c.verify(ctx, c.final, false)
	return err
}

// PeerCertificateNotAfter is when the receiver's presented certificate stops
// being valid, from the most recent verified response; zero before any.
func (c *DAVDeliveryClient) PeerCertificateNotAfter() time.Time {
	return c.read.PeerCertificateNotAfter()
}
