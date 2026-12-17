package delivery

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"path"
	"strings"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/tracecontext"
	"github.com/ctlplne/freightctl/internal/vpath"
)

// DAVCollectionSource is read-only. It cannot be used as a delivery endpoint.
type DAVCollectionSource struct {
	Schema      int                         `json:"schema_version"`
	Destination secure.HTTPSReadDestination `json:"destination"`
}

func (d *DAVCollectionSource) Valid() bool {
	return d != nil && (d.Schema == 1 && d.Destination.Authentication == "" || d.Schema == 2 && d.Destination.Authentication == "basic") && secure.ValidateHTTPSReadDestination(d.Destination) == nil
}

type davCollectionReader interface {
	Get(context.Context, string) (*secure.HTTPSReadResponse, error)
	Close() error
}

type DAVCollectionPeer struct {
	client    davCollectionReader
	directory string
	trace     string // traceparent for every read of this collection attempt
	finish    func(failed bool)
	failed    bool
}

func OpenDAVCollectionPeer(ctx context.Context, definition *DAVCollectionSource, directory string, check func() error) (*DAVCollectionPeer, error) {
	canonical, err := vpath.Canonical(directory)
	if !definition.Valid() || check == nil || err != nil || canonical != directory || vpath.ControlPath(directory) {
		return nil, ErrInput
	}
	client, err := secure.NewHTTPSReadClient(ctx, definition.Destination, check)
	if err != nil {
		return nil, err
	}
	return newDAVCollectionPeer(ctx, client, directory), nil
}

// One opened collection is one outbound span: every read sends its
// traceparent, a child of the HTTPS work request when there is one.
func newDAVCollectionPeer(ctx context.Context, client davCollectionReader, directory string) *DAVCollectionPeer {
	_, span, finish := tracecontext.Outbound(ctx, tracecontext.CollectionRead)
	return &DAVCollectionPeer{client: client, directory: directory, trace: span.Header(), finish: finish}
}

// Close ends the collection's outbound span: failed if any read failed.
func (p *DAVCollectionPeer) Close() error {
	if p.finish != nil {
		p.finish(p.failed)
	}
	return p.client.Close()
}

// get reads one name. Only a ready manifest may be "not there yet": with
// manifest set, a plain 404 (or the Graph reader's absent-file answer)
// comes back as os.ErrNotExist, which a scheduled arrival treats as "keep
// waiting until the cutoff". A file the manifest already promised must
// exist, so for files a 404 stays an ordinary failure.
func (p *DAVCollectionPeer) get(ctx context.Context, name string, check func() error, manifest bool) (*secure.HTTPSReadResponse, error) {
	if check == nil || !collectionName.MatchString(name) {
		return nil, ErrInput
	}
	if err := collectionReadGuard(ctx, check); err != nil {
		return nil, err
	}
	response, err := p.client.Get(secure.WithTraceparent(ctx, p.trace), path.Join(p.directory, name))
	if err != nil {
		if manifest && errors.Is(err, os.ErrNotExist) {
			return nil, os.ErrNotExist
		}
		p.failed = true
		return nil, err
	}
	if response == nil || response.Body == nil {
		p.failed = true
		return nil, ErrInput
	}
	if manifest && response.StatusCode == http.StatusNotFound {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 32<<10))
		response.Body.Close()
		return nil, os.ErrNotExist
	}
	if response.StatusCode != http.StatusOK || response.Header.Get("Content-Range") != "" || (response.Header.Get("Content-Encoding") != "" && response.Header.Get("Content-Encoding") != "identity") {
		p.failed = true
		response.Body.Close()
		return nil, ErrInput
	}
	return response, nil
}

func (p *DAVCollectionPeer) ReadManifest(ctx context.Context, name string, check func() error) ([]byte, error) {
	response, err := p.get(ctx, name, check, true)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.ContentLength == 0 || response.ContentLength > 32<<10 {
		return nil, ErrInput
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, (32<<10)+1))
	if err != nil || len(data) < 1 || len(data) > 32<<10 || (response.ContentLength >= 0 && int64(len(data)) != response.ContentLength) {
		secure.Clear(data)
		return nil, ErrInput
	}
	if err = collectionReadGuard(ctx, check); err != nil {
		secure.Clear(data)
		return nil, err
	}
	if err = response.Body.Close(); err != nil {
		secure.Clear(data)
		return nil, err
	}
	return data, nil
}

// Output is private caller-owned staging. Only the ordinary workflow may commit
// exact custody,events and approved onward intents after every input verifies.
func (p *DAVCollectionPeer) CopyVerified(ctx context.Context, name string, size int64, digest string, output io.Writer, check func() error) error {
	if check == nil || output == nil || size < 0 || size > 1<<30 || len(digest) != 64 || strings.Trim(digest, "0123456789abcdef") != "" {
		return ErrInput
	}
	response, err := p.get(ctx, name, check, false)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.ContentLength >= 0 && response.ContentLength != size {
		return ErrInput
	}
	hash := secure.NewDigest()
	buffer := make([]byte, 32<<10)
	for copied := int64(0); copied < size; {
		if err = collectionReadGuard(ctx, check); err != nil {
			return err
		}
		n, err := io.ReadFull(response.Body, buffer[:min(int64(len(buffer)), size-copied)])
		if err != nil {
			return err
		}
		hash.Write(buffer[:n])
		written, err := (collectionCheckedWriter{ctx, check, output}).Write(buffer[:n])
		if err != nil {
			return err
		}
		if written != n {
			return io.ErrShortWrite
		}
		copied += int64(n)
	}
	var tail [1]byte
	if n, err := response.Body.Read(tail[:]); n != 0 || err != io.EOF || hex.EncodeToString(hash.Sum(nil)) != digest {
		return ErrInput
	}
	if err = collectionReadGuard(ctx, check); err != nil {
		return err
	}
	return response.Body.Close()
}
