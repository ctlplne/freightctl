package pesitrecv

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"path"
	"regexp"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/egress"
	"github.com/ctlplne/freightctl/internal/pesit"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/vpath"
)

// Reading a file from a partner's PeSIT server (pesit-pull): freightctl
// connects as requester inside TLS 1.3, asks for one file by name (SELECT),
// reads its records with checkpoints, keeps it in custody (file,
// publication or hold, and the PeSIT record in one transaction) and only
// then tells the server how many bytes and records it received
// (TRANS.END). The server's confirmation (ACK(TRANS.END) 0) is recorded in
// the result; the file is already kept either way.
//
// Like collecting a registered parcel at the partner's counter: it is
// signed for only once it is on freightctl's own shelf.

// PullConfig is one file freightctl reads from one partner's server. The
// password is read by reference at pull time (at most 8 characters, so no
// digest of it is stored).
type PullConfig struct {
	Schema            int                     `json:"schema_version"`
	Destination       secure.PeSITDestination `json:"destination"`
	RequesterID       string                  `json:"requester_id"`
	ServerID          string                  `json:"server_id"`
	PasswordReference string                  `json:"password_reference"`
	FileName          string                  `json:"file_name"`
	FileType          int                     `json:"file_type"`
	Directory         string                  `json:"directory"`
}

var pullFilePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*(/[A-Za-z0-9][A-Za-z0-9._-]*)*$`)

// Puller reads one partner file per call.
type Puller struct {
	custody   *custody.Service
	scope     store.Scope
	actor     string
	authority int64
	cfg       PullConfig
	Timeout   time.Duration
}

func NewPuller(ctx context.Context, service *custody.Service, scope store.Scope, cfg PullConfig) (*Puller, error) {
	directory, err := vpath.Canonical(cfg.Directory)
	if cfg.Schema != 1 || !cfg.Destination.Valid() || !idPattern.MatchString(cfg.RequesterID) || !idPattern.MatchString(cfg.ServerID) ||
		cfg.RequesterID == cfg.ServerID || !secure.ValidAS2CertificateReference(cfg.PasswordReference) || cfg.PasswordReference == cfg.Destination.CAFile ||
		len(cfg.FileName) > 76 || !pullFilePattern.MatchString(cfg.FileName) || cfg.FileType < 0 || cfg.FileType > 65535 ||
		err != nil || directory != cfg.Directory || directory == "/" || len(directory) > 768 || vpath.ControlPath(directory) ||
		service == nil || service.DB == nil || service.Disk == nil || service.MaxFile < 1 {
		return nil, ErrConfiguration
	}
	t, err := service.DB.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if t.Root != "/" || !t.Has("write") {
		return nil, store.ErrForbidden
	}
	if err = t.Tx.Commit(ctx); err != nil {
		return nil, err
	}
	return &Puller{custody: service, scope: scope, actor: t.Actor, authority: t.AuthorityRevision, cfg: cfg, Timeout: time.Minute}, nil
}

// PullResult is what one read came to.
//
//   - received: the file was kept and the server confirmed the counts;
//   - kept_unconfirmed: the file was kept but the server did not confirm
//     the end of transfer (it may offer the file again);
//   - refused: the server or freightctl refused the file before any data
//     (Diagnostic says why: for example 2 205, no such file, or 2 204, the
//     name is already taken here);
//   - failed: the read stopped before the file was kept; nothing was.
type PullResult struct {
	State      string `json:"state"`
	FileName   string `json:"file_name"`
	Diagnostic string `json:"diagnostic,omitempty"`
	FileID     string `json:"file_id,omitempty"`
	SizeBytes  uint64 `json:"size_bytes,omitempty"`
	Records    uint64 `json:"records,omitempty"`
	Replayed   bool   `json:"replayed,omitempty"`
	Error      string `json:"error,omitempty"`
}

// PullOnce reads the configured file once.
func (p *Puller) PullOnce(ctx context.Context) (*PullResult, error) {
	password, err := secure.ReadSecret(p.cfg.PasswordReference, 64)
	if err != nil {
		return nil, ErrConfiguration
	}
	defer password.Close()
	value := bytes.TrimRight(password.Bytes, "\r\n")
	if len(value) < 1 || len(value) > 8 {
		return nil, ErrConfiguration
	}
	conn, err := secure.DialPeSIT(egress.Configured(ctx), p.cfg.Destination)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	sink := &pullSink{p: p}
	cfg := pesit.InitiatorConfig{RequesterID: p.cfg.RequesterID, ServerID: p.cfg.ServerID, Password: value,
		SyncIntervalKB: 64, SyncWindow: 4, Timeout: p.Timeout}
	r, err := pesit.Read(ctx, conn, cfg, pesit.ReadRequest{FileName: p.cfg.FileName, FileType: uint16(p.cfg.FileType)}, sink)
	result := &PullResult{FileName: p.cfg.FileName}
	if r != nil {
		result.SizeBytes, result.Records = r.Bytes, r.Articles
		if r.Diagnostic != pesit.Success {
			result.Diagnostic = r.Diagnostic.String()
		}
	}
	switch {
	case sink.fileID != "" && r != nil && r.Confirmed:
		result.State = "received"
	case sink.fileID != "":
		result.State = "kept_unconfirmed"
	case r != nil && r.Refused:
		result.State = "refused"
	default:
		result.State = "failed"
	}
	result.FileID, result.Replayed = sink.fileID, sink.replayed
	if err != nil && result.State != "received" {
		result.Error = err.Error()
	}
	return result, nil
}

type pullSink struct {
	p        *Puller
	fileID   string
	replayed bool
}

func (s *pullSink) Begin(ctx context.Context, a pesit.Announcement) (pesit.Transfer, error) {
	p := s.p
	if a.DataCode != 2 {
		log.Printf("PeSIT pull refused %q from %s: data code %d", a.FileName, p.cfg.ServerID, a.DataCode)
		return nil, refuse(pesit.DiagFileCharacteristics)
	}
	if a.FileName != p.cfg.FileName {
		return nil, refuse(pesit.DiagBadParameter)
	}
	format := "variable"
	if a.ArticleFormat == 0 {
		format = "fixed"
	}
	b := store.PeSITInboundBinding{
		Profile: store.PeSITPullProfile, ServerID: p.cfg.ServerID, RequesterID: p.cfg.RequesterID, FileName: a.FileName,
		FileType: int(a.FileType), TransferID: int64(a.TransferID), Created: a.Created, DataCode: int(a.DataCode),
		ArticleFormat: format, ArticleLength: a.ArticleLength,
		Target: p.cfg.Directory + "/" + path.Base(a.FileName), StorageID: p.custody.Disk.Identity(), Authority: p.authority,
	}
	if _, err := p.custody.PeSITInboundSeen(ctx, p.scope, p.actor, b); err != nil {
		log.Printf("PeSIT pull refused %q from %s: %v", a.FileName, p.cfg.ServerID, err)
		if errors.Is(err, store.ErrConflict) {
			return nil, refuse(pesit.DiagFileExists)
		}
		return nil, refuse(pesit.DiagNoResources)
	}
	pr, pw := io.Pipe()
	t := &pullTransfer{s: s, b: b, pw: pw, done: make(chan staged, 1)}
	go func() {
		st, err := p.custody.StagePeSITFile(ctx, p.scope, p.actor, b, p.custody.MaxFile, pr)
		pr.CloseWithError(err)
		t.done <- staged{st, err}
	}()
	return t, nil
}

type pullTransfer struct {
	s    *pullSink
	b    store.PeSITInboundBinding
	pw   *io.PipeWriter
	done chan staged
	once bool
}

func (t *pullTransfer) Write(article []byte) error {
	if _, err := t.pw.Write(article); err != nil {
		return diagnostic(err)
	}
	return nil
}

// Sync acknowledges a checkpoint as flow control: a broken read starts
// again from the beginning.
func (t *pullTransfer) Sync(uint32, uint64) error { return nil }

func (t *pullTransfer) End(ctx context.Context, bytes, articles uint64) error {
	t.pw.Close()
	res := <-t.done
	t.once = true
	if res.err != nil {
		return diagnostic(res.err)
	}
	if uint64(res.st.Size) != bytes {
		return refuse(pesit.DiagCounts)
	}
	p := t.s.p
	b := t.b
	b.PayloadSHA256, b.Articles = res.st.SHA256, int64(articles)
	id, replayed, err := p.custody.AcceptPeSIT(ctx, p.scope, p.actor, b, res.st.Size)
	if err != nil {
		log.Printf("PeSIT pull could not keep %q from %s: %v", b.FileName, p.cfg.ServerID, err)
		if errors.Is(err, store.ErrConflict) {
			return refuse(pesit.DiagFileExists)
		}
		return refuse(pesit.DiagSystem)
	}
	t.s.fileID, t.s.replayed = id, replayed
	log.Printf("PeSIT pull kept %q from %s as file %s (%d bytes, %d records)", b.FileName, p.cfg.ServerID, id, res.st.Size, articles)
	return nil
}

func (t *pullTransfer) Abort() {
	if t.once {
		return
	}
	t.once = true
	t.pw.CloseWithError(errAbandoned)
	<-t.done
}
