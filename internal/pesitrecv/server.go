// Package pesitrecv receives files from trading partners' PeSIT requesters
// (P-PESIT-RECEIVE): PeSIT version E, "hors SIT" profile, inside TLS 1.3.
//
// It is the goods-in counter for PeSIT partners. A partner's requester
// calls in over TLS, names itself and its password (CONNECT), announces a
// file (CREATE) and writes it in records with numbered checkpoints. The
// records stream into custody; when the partner says it is done with its
// byte and record counts (TRANS.END), the counts are checked and the file
// is accepted durably (file, publication or hold, and the PeSIT record in
// one PostgreSQL transaction) before the partner hears diagnostic 0.
//
// Refusals use the protocol's own diagnostics: an unknown requester or a
// wrong password at connection (3 304), a file this server will not take
// before any byte travels (2 200 for its characteristics, 2 201 for a
// temporary shortage), wrong counts at the end (3 319). A problem that
// leaves the outcome unknown ends the connection (ABORT) without
// "received", so the partner sends the file again and the delivery note
// makes that safe.
package pesitrecv

import (
	"bufio"
	"context"
	"errors"
	"io"
	"log"
	"math/rand/v2"
	"net"
	"regexp"
	"strings"
	"time"

	"github.com/ctlplne/freightctl/internal/admission"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/pesit"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/vpath"
)

var ErrConfiguration = errors.New("invalid protected PeSIT receive configuration")

// Config is this server's identity and the partners allowed to call it.
// Passwords are pinned by SHA-256, never stored.
type Config struct {
	Schema   int       `json:"schema_version"`
	ServerID string    `json:"server_id"`
	Partners []Partner `json:"partners"`
	// SyncIntervalKB (4..65534, default 64) and SyncWindow (1..16, default
	// 4) are the largest checkpoint interval and window accepted.
	SyncIntervalKB int `json:"sync_interval_kb,omitempty"`
	SyncWindow     int `json:"sync_window,omitempty"`
	MaxConcurrent  int `json:"max_concurrent,omitempty"`
	// Restart receives every transfer into a durable partial, synced at
	// each checkpoint before it is acknowledged, so a restarted transfer
	// (CREATE with PI 15 = 1) resumes after the last checkpoint instead of
	// from the beginning. Partials untouched for three days are removed.
	Restart bool `json:"restart,omitempty"`
}

// Partner is one requester: its identifier (PI 3), the SHA-256 of its
// password (1 to 8 characters, PI 5) and the folder its files go to.
type Partner struct {
	RequesterID string `json:"requester_id"`
	Password    string `json:"password_sha256"`
	Directory   string `json:"directory"`
	// Outbox, when set, is the folder whose files this partner may read by
	// name (SELECT/READ); without it the partner's reads are refused.
	Outbox string `json:"outbox,omitempty"`
	// Messages accepts this partner's messages (MSG), such as end-to-end
	// acknowledgements of files freightctl sent it, recording each; without
	// it they are refused.
	Messages bool `json:"messages,omitempty"`
}

// MaxPartners bounds the partners one listener serves.
const MaxPartners = 32

var (
	pinPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
	idPattern  = regexp.MustCompile(`^[!-~]([ -~]{0,22}[!-~])?$`)
	namePatten = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,75}$`)
)

type Server struct {
	custody   *custody.Service
	scope     store.Scope
	actor     string
	authority int64
	cfg       Config
	door      *admission.Door // calls at once; a quarter at most from one address
	// Timeout bounds each wait inside a transfer; Idle the wait between
	// transfers.
	Timeout, Idle time.Duration
	// SignIn is how long a caller may take to say who it is and give its
	// password, so that a silent one does not keep a place for minutes.
	SignIn time.Duration
}

func New(ctx context.Context, service *custody.Service, scope store.Scope, cfg Config) (*Server, error) {
	if cfg.SyncIntervalKB == 0 {
		cfg.SyncIntervalKB = 64
	}
	if cfg.SyncWindow == 0 {
		cfg.SyncWindow = 4
	}
	if cfg.Schema != 1 || !idPattern.MatchString(cfg.ServerID) || len(cfg.Partners) < 1 || len(cfg.Partners) > MaxPartners ||
		cfg.SyncIntervalKB < 4 || cfg.SyncIntervalKB > 65534 || cfg.SyncWindow < 1 || cfg.SyncWindow > 16 ||
		cfg.MaxConcurrent < 0 || cfg.MaxConcurrent > 1024 || service == nil || service.DB == nil || service.Disk == nil || service.MaxFile < 1 {
		return nil, ErrConfiguration
	}
	ids, folders := map[string]bool{}, map[string]bool{}
	for _, p := range cfg.Partners {
		directory, err := vpath.Canonical(p.Directory)
		if err != nil || directory != p.Directory || directory == "/" || len(directory) > 768 || vpath.ControlPath(directory) ||
			!idPattern.MatchString(p.RequesterID) || p.RequesterID == cfg.ServerID || ids[p.RequesterID] || folders[directory] ||
			!pinPattern.MatchString(p.Password) {
			return nil, ErrConfiguration
		}
		for other := range folders {
			if strings.HasPrefix(directory+"/", other+"/") || strings.HasPrefix(other+"/", directory+"/") {
				return nil, ErrConfiguration
			}
		}
		ids[p.RequesterID], folders[directory] = true, true
		if p.Outbox != "" {
			outbox, err := vpath.Canonical(p.Outbox)
			if err != nil || outbox != p.Outbox || outbox == "/" || len(outbox) > 768 || vpath.ControlPath(outbox) ||
				strings.HasPrefix(outbox+"/", directory+"/") || strings.HasPrefix(directory+"/", outbox+"/") {
				return nil, ErrConfiguration
			}
		}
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
	if cfg.Restart {
		if n, err := service.SweepPeSITPartials(ctx, scope, 72*time.Hour); err != nil {
			return nil, err
		} else if n > 0 {
			log.Printf("PeSIT receive removed %d abandoned restart partials", n)
		}
	}
	places := cfg.MaxConcurrent
	if places == 0 {
		places = 32
	}
	return &Server{custody: service, scope: scope, actor: t.Actor, authority: t.AuthorityRevision, cfg: cfg,
		door: admission.NewDoor(places), Timeout: 2 * time.Minute, Idle: 5 * time.Minute, SignIn: 20 * time.Second}, nil
}

// Serve accepts connections until ctx ends. A connection beyond
// max_concurrent, or beyond its address's quarter of it, is closed at once,
// so the partner retries later.
func (s *Server) Serve(ctx context.Context, listener net.Listener) error {
	stop := context.AfterFunc(ctx, func() { listener.Close() })
	defer stop()
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		leave, _ := s.door.Enter(s.door.Peer(conn.RemoteAddr().String()))
		if leave == nil {
			conn.Close()
			continue
		}
		go func() {
			defer leave()
			defer conn.Close()
			if err := s.Session(ctx, conn); err != nil {
				log.Printf("PeSIT connection from %s ended: %v", conn.RemoteAddr(), err)
			}
		}()
	}
}

// Session runs one server connection.
func (s *Server) Session(ctx context.Context, conn net.Conn) error {
	signedIn := admission.SignIn(conn, s.SignIn)
	defer signedIn()
	cfg := pesit.ResponderConfig{
		ServerID: s.cfg.ServerID, MaxEntity: pesit.MaxFPDU, SyncIntervalKB: s.cfg.SyncIntervalKB, SyncWindow: s.cfg.SyncWindow,
		Timeout: s.Timeout, Idle: s.Idle, MaxArticles: uint64(s.custody.MaxFile), Restart: s.cfg.Restart,
		Partners: func(requester string) (*pesit.ResponderPartner, bool) {
			for i := range s.cfg.Partners {
				p := &s.cfg.Partners[i]
				if p.RequesterID == requester {
					rp := &pesit.ResponderPartner{
						Password: func(offered []byte) bool {
							ok := len(offered) >= 1 && secure.EqualDigest(secure.Digest(offered), p.Password)
							if ok {
								signedIn()
							}
							return ok
						},
						Receiver: &receiver{s: s, p: p},
					}
					if p.Outbox != "" {
						rp.Sender = &outbox{s: s, p: p}
					}
					if p.Messages {
						rp.Messages = &messages{s: s}
					}
					return rp, true
				}
			}
			return nil, false
		},
	}
	return pesit.Serve(ctx, conn, cfg)
}

type receiver struct {
	s *Server
	p *Partner
}

func refuse(d pesit.Diagnostic) error { return &pesit.Refusal{Diagnostic: d} }

// Create decides on an announced file before any byte travels.
func (r *receiver) Create(ctx context.Context, a pesit.Announcement) (pesit.Transfer, error) {
	// First profile: binary sequential files with a flat name.
	if a.DataCode != 2 || !namePatten.MatchString(a.FileName) {
		log.Printf("PeSIT receive refused file %q from %s: data code %d", a.FileName, a.Requester, a.DataCode)
		return nil, refuse(pesit.DiagFileCharacteristics)
	}
	format := "variable"
	if a.ArticleFormat == 0 {
		format = "fixed"
	}
	b := store.PeSITInboundBinding{
		Profile: store.PeSITReceiveProfile, ServerID: r.s.cfg.ServerID, RequesterID: a.Requester, FileName: a.FileName,
		FileType: int(a.FileType), TransferID: int64(a.TransferID), Created: a.Created, DataCode: int(a.DataCode),
		ArticleFormat: format, ArticleLength: a.ArticleLength,
		Target: r.p.Directory + "/" + a.FileName, StorageID: r.s.custody.Disk.Identity(), Authority: r.s.authority,
	}
	if _, err := r.s.custody.PeSITInboundSeen(ctx, r.s.scope, r.s.actor, b); err != nil {
		log.Printf("PeSIT receive refused file %q from %s: %v", a.FileName, a.Requester, err)
		if errors.Is(err, store.ErrConflict) {
			return nil, refuse(pesit.DiagFileExists)
		}
		if errors.Is(err, store.ErrUnauthorized) || errors.Is(err, store.ErrForbidden) {
			return nil, refuse(pesit.DiagRefused)
		}
		return nil, refuse(pesit.DiagNoResources)
	}
	if a.ReservationUnit == 0 && a.Reservation > 0 && a.Reservation <= 1<<40 {
		// The announced size, in whole KiB rounded up: a transfer that does
		// not fit now is refused before it sends a byte.
		if err := r.s.custody.PeSITRoom(r.s.scope, b, int64(a.Reservation-1)<<10+1); err != nil {
			log.Printf("PeSIT receive has no room for %q of %d KiB from %s: %v", a.FileName, a.Reservation, a.Requester, err)
			return nil, diagnostic(err)
		}
	}
	if r.s.cfg.Restart {
		p, err := r.s.custody.OpenPeSITPartial(ctx, r.s.scope, r.s.actor, b, a.Restarted)
		if err != nil {
			log.Printf("PeSIT receive could not open the partial for %q from %s: %v", a.FileName, a.Requester, err)
			if errors.Is(err, custody.ErrCapacity) {
				return nil, diagnostic(err)
			}
			return nil, refuse(pesit.DiagNoResources)
		}
		if a.Restarted && p.Point > 0 {
			log.Printf("PeSIT receive resumes %q from %s after checkpoint %d (%d bytes, %d records held)", a.FileName, a.Requester, p.Point, p.Bytes, p.Articles)
		}
		return &partialTransfer{r: r, b: b, p: p}, nil
	}
	pr, pw := io.Pipe()
	t := &transfer{r: r, b: b, pw: pw, done: make(chan staged, 1)}
	go func() {
		st, err := r.s.custody.StagePeSITFile(ctx, r.s.scope, r.s.actor, b, r.s.custody.MaxFile, pr)
		pr.CloseWithError(err)
		t.done <- staged{st, err}
	}()
	return t, nil
}

type staged struct {
	st  *custody.PeSITStaged
	err error
}

type transfer struct {
	r    *receiver
	b    store.PeSITInboundBinding
	pw   *io.PipeWriter
	done chan staged
	once bool
}

var errAbandoned = errors.New("PeSIT transfer abandoned")

func diagnostic(err error) error {
	switch {
	case errors.Is(err, custody.ErrCapacity):
		return refuse(pesit.DiagQuota)
	case errors.Is(err, custody.ErrStorageFull), store.IsDatabaseFull(err), store.IsDatabaseUnreachable(err):
		// Nothing is wrong with the file: it is welcome once there is space.
		return refuse(pesit.DiagNoResources)
	case errors.Is(err, custody.ErrIntegrity):
		// A resend that differs from the file already sealed.
		return refuse(pesit.DiagFileExists)
	}
	return refuse(pesit.DiagSystem)
}

func (t *transfer) Write(article []byte) error {
	if _, err := t.pw.Write(article); err != nil {
		return diagnostic(err)
	}
	return nil
}

// Sync acknowledges a checkpoint. This profile always restarts transfers
// from the beginning (restart point 0), so a checkpoint is a flow-control
// acknowledgement only: nothing is resumed from it.
func (t *transfer) Sync(uint32, uint64) error { return nil }

func (t *transfer) End(ctx context.Context, bytes, articles uint64) error {
	t.pw.Close()
	res := <-t.done
	t.once = true
	if res.err != nil {
		log.Printf("PeSIT receive could not stage %q from %s: %v", t.b.FileName, t.b.RequesterID, res.err)
		return diagnostic(res.err)
	}
	if uint64(res.st.Size) != bytes {
		return refuse(pesit.DiagCounts)
	}
	b := t.b
	b.PayloadSHA256, b.Articles = res.st.SHA256, int64(articles)
	id, replayed, err := t.r.s.custody.AcceptPeSIT(ctx, t.r.s.scope, t.r.s.actor, b, res.st.Size)
	if err != nil {
		log.Printf("PeSIT receive could not accept %q from %s: %v", b.FileName, b.RequesterID, err)
		if errors.Is(err, store.ErrConflict) {
			return refuse(pesit.DiagFileExists)
		}
		return diagnostic(err)
	}
	log.Printf("PeSIT receive accepted %q from %s as file %s (%d bytes, %d records, replayed %v)", b.FileName, b.RequesterID, id, res.st.Size, articles, replayed)
	return nil
}

func (t *transfer) Abort() {
	if t.once {
		return
	}
	t.once = true
	t.pw.CloseWithError(errAbandoned)
	<-t.done
}

// partialTransfer receives into the transfer's durable partial: each
// checkpoint is synced before it is acknowledged, and a broken connection
// keeps what the last checkpoint covered for a restarted transfer.
type partialTransfer struct {
	r    *receiver
	b    store.PeSITInboundBinding
	p    *custody.PeSITPartial
	done bool
}

func (t *partialTransfer) Resume() (uint32, uint64, uint64) {
	return t.p.Point, uint64(t.p.Bytes), uint64(t.p.Articles)
}

func (t *partialTransfer) Rewind() error {
	if err := t.p.Rewind(); err != nil {
		return refuse(pesit.Diagnostic{Type: 2, Reason: 218})
	}
	return nil
}

func (t *partialTransfer) Write(article []byte) error {
	if err := t.p.Write(article); err != nil {
		return diagnostic(err)
	}
	return nil
}

func (t *partialTransfer) Sync(point uint32, articles uint64) error {
	if err := t.p.Checkpoint(point, int64(articles)); err != nil {
		log.Printf("PeSIT receive could not keep checkpoint %d of %q: %v", point, t.b.FileName, err)
		return diagnostic(err)
	}
	return nil
}

func (t *partialTransfer) End(ctx context.Context, bytes, articles uint64) error {
	t.done = true
	st, err := t.p.Seal(ctx, t.r.s.scope, t.r.s.actor, t.b)
	if err != nil {
		t.p.Close()
		log.Printf("PeSIT receive could not seal %q from %s: %v", t.b.FileName, t.b.RequesterID, err)
		return diagnostic(err)
	}
	if uint64(st.Size) != bytes {
		return refuse(pesit.DiagCounts)
	}
	b := t.b
	b.PayloadSHA256, b.Articles = st.SHA256, int64(articles)
	id, replayed, err := t.r.s.custody.AcceptPeSIT(ctx, t.r.s.scope, t.r.s.actor, b, st.Size)
	if err != nil {
		log.Printf("PeSIT receive could not accept %q from %s: %v", b.FileName, b.RequesterID, err)
		if errors.Is(err, store.ErrConflict) {
			return refuse(pesit.DiagFileExists)
		}
		return diagnostic(err)
	}
	log.Printf("PeSIT receive accepted %q from %s as file %s (%d bytes, %d records, replayed %v)", b.FileName, b.RequesterID, id, st.Size, articles, replayed)
	return nil
}

// Abort keeps the partial for a restart; only what a checkpoint noted
// counts when the transfer resumes.
func (t *partialTransfer) Abort() {
	if !t.done {
		t.done = true
		t.p.Close()
	}
}

// outbox serves a partner's reads from its outbox folder: a flat file name
// selects <outbox>/<name>, read through custody with the server's read
// authority rechecked as it goes; the collection is recorded once the
// partner's counts match.
type outbox struct {
	s *Server
	p *Partner
}

func (o *outbox) Select(ctx context.Context, a pesit.Announcement) (*pesit.Outgoing, error) {
	if !namePatten.MatchString(a.FileName) {
		return nil, refuse(pesit.Diagnostic{Type: 2, Reason: 205})
	}
	path := o.p.Outbox + "/" + a.FileName
	file, reader, err := o.s.custody.OpenPathReader(ctx, o.s.scope, path)
	if err != nil {
		log.Printf("PeSIT read of %q by %s refused: %v", path, a.Requester, err)
		if errors.Is(err, store.ErrForbidden) || errors.Is(err, store.ErrUnauthorized) {
			return nil, refuse(pesit.DiagRefused)
		}
		return nil, refuse(pesit.Diagnostic{Type: 2, Reason: 205})
	}
	transfer := uint32(1 + rand.IntN(1<<24-1))
	created := time.Now().UTC().Format("060102150405")
	return &pesit.Outgoing{TransferID: transfer, Size: file.Size, Created: created, ArticleLength: 4096,
		Open: func(offset int64) io.Reader {
			return bufio.NewReaderSize(io.NewSectionReader(reader, offset, file.Size-offset), 256<<10)
		},
		Collected: func(ctx context.Context, bytes, articles uint64) error {
			if bytes != uint64(file.Size) {
				return pesit.ErrProtocol
			}
			err := o.s.custody.RecordPeSITCollection(ctx, o.s.scope, store.PeSITCollection{Profile: store.PeSITServeReadProfile,
				ServerID: o.s.cfg.ServerID, RequesterID: a.Requester, FileName: a.FileName, FileType: int(a.FileType),
				TransferID: int64(transfer), Created: created, Path: path, FileID: file.ID, SizeBytes: file.Size, SHA256: file.SHA256,
				Records: int64(articles), Authority: o.s.authority})
			if err != nil {
				log.Printf("PeSIT read of %q by %s could not be recorded: %v", path, a.Requester, err)
				return err
			}
			log.Printf("PeSIT read of %q by %s collected (%d bytes, %d records)", path, a.Requester, bytes, articles)
			return nil
		},
		Close: func() { reader.Close() }}, nil
}

// messages records a partner's messages. The text is untrusted partner
// data: its SHA-256, length and at most 2,048 printable characters are
// kept (anything else shown as '?').
type messages struct{ s *Server }

func (m *messages) Message(ctx context.Context, in pesit.InboundMessage) error {
	if len(in.FileName) > 76 {
		return refuse(pesit.DiagBadParameter)
	}
	shown := make([]byte, 0, min(len(in.Text), 2048))
	for _, c := range in.Text[:min(len(in.Text), 2048)] {
		if c < 0x20 || c > 0x7e {
			c = '?'
		}
		shown = append(shown, c)
	}
	name := []byte(in.FileName)
	for i, c := range name {
		if c < 0x20 || c > 0x7e {
			name[i] = '?'
		}
	}
	record := store.PeSITMessage{Profile: store.PeSITMessageProfile, RequesterID: in.Requester, ServerID: in.Server,
		FileName: string(name), FileType: int(in.FileType), TransferID: int64(in.TransferID), Created: in.Created,
		TextSHA256: secure.Digest(in.Text), TextBytes: len(in.Text), Text: string(shown), Truncated: len(in.Text) > 2048,
		Authority: m.s.authority}
	seen, err := m.s.custody.RecordPeSITMessage(ctx, m.s.scope, record)
	if err != nil {
		log.Printf("PeSIT message from %s could not be recorded: %v", in.Requester, err)
		return refuse(pesit.DiagSystem)
	}
	log.Printf("PeSIT message from %s about %q (transfer %d, type %d) recorded (already %v)", in.Requester, record.FileName, in.TransferID, in.FileType, seen)
	return nil
}
