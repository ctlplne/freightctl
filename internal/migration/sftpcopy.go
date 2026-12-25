package migration

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strings"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/egress"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/vpath"
	"github.com/pkg/sftp"
)

// An estate copy moves one source account's files, read-only, into
// freightctl custody under one target folder. Think of moving house with an
// inventory: every box is opened only to be weighed and fingerprinted, put
// in the same room of the new house, and written on the list; the old house
// is left exactly as it was. Running the move again only carries the boxes
// not yet on the list, and a later walk-through (Compare) shows which boxes
// changed, appeared or vanished in the old house since.

// SFTPSource is one account on the incumbent server, reached with a pinned
// host key and a key reference, and the folder to copy.
type SFTPSource struct {
	Destination secure.SSHDestination `json:"destination"`
	Root        string                `json:"root"`
}

// CopyOptions bound one copy wave.
type CopyOptions struct {
	Wave     string // UUID naming this wave; part of every acceptance key
	Target   string // virtual folder the source root maps to
	MaxFiles int
	MaxBytes int64
	// Progress, when set, hears before each source entry, and once at the
	// end, how many of all entries are done and how many bytes this run
	// has copied, for an operator watching a long wave.
	Progress func(done, total int, bytes int64)
}

// Item is one source entry and what the copy did with it.
type Item struct {
	Path     string    `json:"path"`
	Size     int64     `json:"size_bytes"`
	Modified time.Time `json:"modified"`
	SHA256   string    `json:"sha256,omitempty"`
	FileID   string    `json:"file_id,omitempty"`
	Target   string    `json:"target_path,omitempty"`
	Outcome  string    `json:"outcome"`
}

// Manifest is the inventory of one wave, bound to its source and target.
type Manifest struct {
	Schema   int       `json:"schema_version"`
	Wave     string    `json:"wave_id"`
	Address  string    `json:"source_address"`
	User     string    `json:"source_user"`
	HostPin  string    `json:"source_host_fingerprint"`
	Root     string    `json:"source_root"`
	Target   string    `json:"target"`
	Items    []Item    `json:"items"`
	Copied   int       `json:"copied"`
	Already  int       `json:"already_copied"`
	Refused  int       `json:"refused"`
	Bytes    int64     `json:"bytes_copied"`
	Finished time.Time `json:"finished"`
}

var ErrCopyInput = errors.New("estate copy needs a valid SFTP source, an absolute source root, a wave UUID, a target folder and bounds")

func (o CopyOptions) valid() bool {
	target, err := vpath.Canonical(o.Target)
	// "/" is the account's own root: an imported account copies its files
	// there with its own credential, so it owns them.
	return store.ValidID(o.Wave) && err == nil && target == o.Target && (target == "/" || !vpath.ControlPath(target)) &&
		o.MaxFiles >= 1 && o.MaxFiles <= 100000 && o.MaxBytes >= 1
}

func validRoot(root string) bool {
	return strings.HasPrefix(root, "/") && path.Clean(root) == root && len(root) <= 1024 && !strings.ContainsAny(root, "\x00\r\n")
}

type sftpPackets struct {
	io.ReadWriteCloser
	header    [4]byte
	pending   []byte
	remaining uint32
}

func (s *sftpPackets) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if len(s.pending) > 0 {
		n := copy(p, s.pending)
		s.pending = s.pending[n:]
		return n, nil
	}
	if s.remaining == 0 {
		if _, err := io.ReadFull(s.ReadWriteCloser, s.header[:]); err != nil {
			return 0, err
		}
		size := binary.BigEndian.Uint32(s.header[:])
		if size < 1 || size > 256<<10 {
			return 0, errors.New("source packet exceeds budget")
		}
		s.remaining = size
		s.pending = s.header[:]
		return s.Read(p)
	}
	if uint32(len(p)) > s.remaining {
		p = p[:s.remaining]
	}
	n, err := s.ReadWriteCloser.Read(p)
	s.remaining -= uint32(n)
	return n, err
}

// open starts one read-only SFTP session. Sessions are short (the pinned
// transport bounds each connection), so the copy opens one per file.
func (src SFTPSource) open(ctx context.Context) (*sftp.Client, io.Closer, error) {
	stream, err := secure.DialSFTP(egress.Configured(ctx), src.Destination)
	if err != nil {
		return nil, nil, err
	}
	client, err := sftp.NewClientPipe(&sftpPackets{ReadWriteCloser: stream}, stream, sftp.MaxPacket(32<<10), sftp.UseConcurrentReads(false), sftp.UseConcurrentWrites(false))
	if err != nil {
		stream.Close()
		return nil, nil, err
	}
	return client, stream, nil
}

type entry struct {
	rel      string
	size     int64
	modified time.Time
	kind     string // file, dir, symlink, special
}

// walk lists the source tree without following links, sorted by path.
func (src SFTPSource) walk(ctx context.Context, limit int) ([]entry, error) {
	client, stream, err := src.open(ctx)
	if err != nil {
		return nil, err
	}
	defer stream.Close()
	defer client.Close()
	root, err := client.Lstat(src.Root)
	if err != nil || !root.IsDir() {
		return nil, fmt.Errorf("source root %q is not a directory", src.Root)
	}
	var out []entry
	w := client.Walk(src.Root)
	for w.Step() {
		if err := w.Err(); err != nil {
			return nil, err
		}
		if w.Path() == src.Root {
			continue
		}
		rel := strings.TrimPrefix(w.Path(), strings.TrimSuffix(src.Root, "/")+"/")
		st := w.Stat()
		e := entry{rel: rel, size: st.Size(), modified: st.ModTime().UTC()}
		switch mode := st.Mode(); {
		case mode&os.ModeSymlink != 0:
			e.kind = "symlink"
		case mode.IsDir():
			e.kind = "dir"
		case mode.IsRegular():
			e.kind = "file"
		default:
			e.kind = "special"
		}
		out = append(out, e)
		if len(out) > limit {
			return nil, fmt.Errorf("the source holds more than %d entries; copy it in smaller waves", limit)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].rel < out[j].rel })
	return out, nil
}

// fetch reads one source file into a private temporary file while hashing
// it, and checks it did not change size while being read.
func (src SFTPSource) fetch(ctx context.Context, e entry) (*os.File, string, error) {
	client, stream, err := src.open(ctx)
	if err != nil {
		return nil, "", err
	}
	defer stream.Close()
	defer client.Close()
	name := path.Join(src.Root, e.rel)
	f, err := client.Open(name)
	if err != nil {
		return nil, "", err
	}
	defer f.Close()
	tmp, err := os.CreateTemp("", "freightctl-migration-*")
	if err != nil {
		return nil, "", err
	}
	os.Remove(tmp.Name())
	h := secure.NewDigest()
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(f, e.size+1))
	if err == nil && n != e.size {
		err = fmt.Errorf("%s changed size while it was read", e.rel)
	}
	if err == nil {
		var st os.FileInfo
		if st, err = client.Lstat(name); err == nil && (st.Size() != e.size || !st.ModTime().UTC().Equal(e.modified)) {
			err = fmt.Errorf("%s changed while it was read", e.rel)
		}
	}
	if err == nil {
		_, err = tmp.Seek(0, io.SeekStart)
	}
	if err != nil {
		tmp.Close()
		return nil, "", err
	}
	return tmp, fmt.Sprintf("%x", h.Sum(nil)), nil
}

func acceptKey(wave, rel string, size int64, modified time.Time) string {
	return "migrate:" + secure.Digest([]byte(wave+"\n"+rel+"\n"+fmt.Sprint(size)+"\n"+modified.UTC().Format(time.RFC3339Nano)))
}

// Copy runs one wave. Directories are created, regular files are accepted
// at the same relative path with their modification time, and anything
// else (links, devices, files over the limit) is listed as refused. A
// second run with the same wave accepts nothing twice: each file's
// acceptance key is derived from the wave, its path, size and time.
func Copy(ctx context.Context, svc *custody.Service, scope store.Scope, src SFTPSource, o CopyOptions) (*Manifest, error) {
	if !o.valid() || !validRoot(src.Root) || secure.ValidateSSHDestinationPublic(src.Destination) != nil || svc == nil {
		return nil, ErrCopyInput
	}
	entries, err := src.walk(ctx, o.MaxFiles)
	if err != nil {
		return nil, err
	}
	m := &Manifest{Schema: 1, Wave: o.Wave, Address: src.Destination.Address, User: src.Destination.User, HostPin: src.Destination.Host.Fingerprint,
		Root: src.Root, Target: o.Target, Items: []Item{}}
	// The target and any missing folders above it (none for the root).
	for i, folder := 1, ""; o.Target != "/" && i <= len(strings.Split(strings.TrimPrefix(o.Target, "/"), "/")); i++ {
		folder = "/" + strings.Join(strings.Split(strings.TrimPrefix(o.Target, "/"), "/")[:i], "/")
		if _, err = svc.MakeDirectoryIfAbsent(ctx, scope, "migrate-dir:"+secure.Digest([]byte(o.Wave+"\n"+folder)), folder); err != nil && !errors.Is(err, store.ErrExists) {
			return nil, err
		}
	}
	for i, e := range entries {
		if o.Progress != nil && i > 0 {
			o.Progress(i, len(entries), m.Bytes)
		}
		target, terr := vpath.Resolve(o.Target, "/"+e.rel)
		item := Item{Path: e.rel, Size: e.size, Modified: e.modified, Target: target}
		switch {
		case terr != nil || vpath.ControlPath(target):
			item.Outcome, item.Target = "refused_name", ""
		case e.kind == "dir":
			if _, err = svc.MakeDirectoryIfAbsent(ctx, scope, "migrate-dir:"+secure.Digest([]byte(o.Wave+"\n"+e.rel)), target); err != nil && !errors.Is(err, store.ErrExists) {
				return m, err
			}
			continue
		case e.kind == "symlink":
			item.Outcome = "refused_symlink"
		case e.kind != "file":
			item.Outcome = "refused_special"
		case e.size > svc.MaxFile:
			item.Outcome = "refused_too_large"
		case m.Bytes+e.size > o.MaxBytes:
			item.Outcome = "deferred_wave_byte_limit"
		default:
			tmp, digest, err := src.fetch(ctx, e)
			if err != nil {
				return m, err
			}
			// A file already at the target is this copy only if it holds
			// exactly the source's bytes; anything else is never replaced.
			if kept, f, err := svc.DownloadPath(ctx, scope, target); err == nil {
				f.Close()
				tmp.Close()
				item.Outcome = "refused_target_occupied"
				if kept.SHA256 == digest && kept.Size == e.size {
					item.Outcome, item.SHA256, item.FileID = "already_copied", kept.SHA256, kept.ID
				}
				break
			} else if !errors.Is(err, store.ErrNotFound) {
				tmp.Close()
				return m, err
			}
			modified := e.modified
			file, replay, err := svc.AcceptAt(ctx, scope, acceptKey(o.Wave, e.rel, e.size, e.modified), e.size, digest, tmp,
				custody.UploadTarget{Path: target, Modified: &modified, RequireAbsent: true})
			tmp.Close()
			switch {
			case errors.Is(err, store.ErrExists):
				item.Outcome = "refused_target_occupied"
			case err != nil:
				return m, err
			default:
				item.SHA256, item.FileID = file.SHA256, file.ID
				item.Outcome = "copied"
				if replay {
					item.Outcome = "already_copied"
				} else {
					m.Bytes += e.size
				}
			}
		}
		switch item.Outcome {
		case "copied":
			m.Copied++
		case "already_copied":
			m.Already++
		default:
			m.Refused++
		}
		m.Items = append(m.Items, item)
	}
	if o.Progress != nil {
		o.Progress(len(entries), len(entries), m.Bytes)
	}
	m.Finished = time.Now().UTC()
	return m, nil
}

// Difference is one line of a comparison.
type Difference struct {
	Path   string `json:"path"`
	Status string `json:"status"`
	Source string `json:"source_sha256,omitempty"`
	Copied string `json:"copied_sha256,omitempty"`
}

// Comparison is the walk-through after a copy: what is identical in both
// places and what is not, so a cut-over decision rests on evidence.
type Comparison struct {
	Schema      int          `json:"schema_version"`
	Wave        string       `json:"wave_id"`
	Identical   int          `json:"identical"`
	Differences []Difference `json:"differences"`
	Checked     time.Time    `json:"checked"`
}

// Compare re-reads every regular source file and the target folder:
//   - identical: the source still has the copied bytes and the target path
//     still holds that copy;
//   - source_changed: the source now has other bytes (copy again);
//   - target_changed: the target path holds other bytes or nothing;
//   - new_at_source: a file the manifest does not list;
//   - gone_from_source: a copied file the source no longer has;
//   - not_copied: listed but refused or deferred in the manifest.
func Compare(ctx context.Context, svc *custody.Service, scope store.Scope, src SFTPSource, m *Manifest) (*Comparison, error) {
	if m == nil || m.Schema != 1 || !store.ValidID(m.Wave) || m.Address != src.Destination.Address || m.User != src.Destination.User ||
		m.Root != src.Root || m.HostPin != src.Destination.Host.Fingerprint {
		return nil, ErrCopyInput
	}
	entries, err := src.walk(ctx, len(m.Items)+100000)
	if err != nil {
		return nil, err
	}
	listed := map[string]Item{}
	for _, it := range m.Items {
		listed[it.Path] = it
	}
	c := &Comparison{Schema: 1, Wave: m.Wave, Differences: []Difference{}}
	seen := map[string]bool{}
	for _, e := range entries {
		if e.kind != "file" {
			continue
		}
		seen[e.rel] = true
		it, ok := listed[e.rel]
		if !ok {
			c.Differences = append(c.Differences, Difference{Path: e.rel, Status: "new_at_source"})
			continue
		}
		if it.SHA256 == "" {
			c.Differences = append(c.Differences, Difference{Path: e.rel, Status: "not_copied"})
			continue
		}
		tmp, digest, err := src.fetch(ctx, e)
		if err != nil {
			return nil, err
		}
		tmp.Close()
		if digest != it.SHA256 {
			c.Differences = append(c.Differences, Difference{Path: e.rel, Status: "source_changed", Source: digest, Copied: it.SHA256})
			continue
		}
		// File revisions are immutable: the target still holding the copied
		// file ID means it still holds exactly the copied bytes.
		at, err := svc.StatPath(ctx, scope, it.Target)
		if err != nil || at.Deleted || at.FileID != it.FileID {
			c.Differences = append(c.Differences, Difference{Path: e.rel, Status: "target_changed", Copied: it.SHA256})
			continue
		}
		c.Identical++
	}
	for _, it := range m.Items {
		if it.SHA256 != "" && !seen[it.Path] {
			c.Differences = append(c.Differences, Difference{Path: it.Path, Status: "gone_from_source", Copied: it.SHA256})
		}
	}
	sort.Slice(c.Differences, func(i, j int) bool { return c.Differences[i].Path < c.Differences[j].Path })
	c.Checked = time.Now().UTC()
	return c, nil
}
