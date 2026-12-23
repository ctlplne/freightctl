package custody

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/protectedfs"
)

// Every upload needs to know how full the store is. Adding up every object
// each time made uploads slower with every file kept, and only a ceiling of
// 10,000 objects on the whole server kept that bearable.
//
// So the store keeps a tally, like the counter at a car park's gate: one
// line in a small private file beside the objects, and one for each tenant
// and each partner (tally_tenants.go). Whoever makes, resizes, renames or
// removes a file there does it together with its lines in the tally, under
// a file lock that every freightctl process takes for just that moment. Asking whether something fits costs the same for ten objects
// and for a million.
//
// Room is counted before a file is made and given back after one is gone,
// so a process that dies in between leaves the tally too high, not too low.
// A recount puts that right, and also finds what a machine that lost power
// forgot: when a server starts, now and then while it runs, and before
// anything is refused for lack of room. It reads the whole directory but
// stops nobody: what happens meanwhile is noted apart and added at the end.
// Something seen and noted counts twice, so a recount on a busy store can
// end a little high, and the next one corrects it.
const UsageName = ".freightctl-usage"

// DefaultObjectLimit is how many objects a store takes unless the operator
// says otherwise (serve --max-stored-objects). They all live in one
// directory, which common filesystems keep quick up to a few million names.
const (
	DefaultObjectLimit = 1_000_000
	MaxObjectLimit     = 5_000_000
	// unlockedObjectLimit applies where the storage has no file locks: there
	// is no tally then, and every upload adds the objects up again.
	unlockedObjectLimit = 10_000
)

var objectLimit int64 = DefaultObjectLimit

// SetObjectLimit chooses the object ceiling for every store this process
// opens. It is called once, before any is.
func SetObjectLimit(n int64) error {
	if n < 1 || n > MaxObjectLimit {
		return fmt.Errorf("the object ceiling must be between 1 and %d", MaxObjectLimit)
	}
	objectLimit = n
	return nil
}

// ErrTallyBusy says another process kept the tally locked for far longer
// than any change to the store takes.
var ErrTallyBusy = errors.New("the custody store's usage record stayed locked by another process")

var errNoTally = errors.New("custody storage has no file locks")

const (
	tallyLine = 256
	tallyWait = 60 * time.Second
	// An unfinished recount that began this long ago died with its process.
	recountPatience = 15 * time.Minute
	// A server recounts at most and at least this often.
	recountOften, recountSeldom = 10 * time.Minute, 24 * time.Hour
)

type tally struct {
	bytes, objects int64
	counted        time.Time // when the last recount ended
	// A recount in progress, and what was added or renamed since it began.
	pass                   string
	began                  time.Time
	passBytes, passObjects int64
}

func (t *tally) add(bytes, objects int64) {
	t.bytes, t.objects = t.bytes+bytes, t.objects+objects
	t.noted(bytes, objects)
}

func (t *tally) subtract(bytes, objects int64) {
	t.bytes, t.objects = max(0, t.bytes-bytes), max(0, t.objects-objects)
}

// noted is for something a recount in progress may miss: a new file, or one
// it can find under neither of its names while it is renamed.
func (t *tally) noted(bytes, objects int64) {
	if t.pass != "" {
		t.passBytes, t.passObjects = t.passBytes+bytes, t.passObjects+objects
	}
}

func unixMilli(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixMilli()
}

func fromMilli(n int64) time.Time {
	if n == 0 {
		return time.Time{}
	}
	return time.UnixMilli(n)
}

func (t *tally) encode() []byte {
	pass := t.pass
	if pass == "" {
		pass = "-"
	}
	line := fmt.Sprintf("freightctl-usage-v1 bytes %d objects %d counted %d recount %s began %d added %d %d",
		t.bytes, t.objects, unixMilli(t.counted), pass, unixMilli(t.began), t.passBytes, t.passObjects)
	return sealLine(line)
}

// decodeTally reads the line back, or says it is not one: new, cut short,
// or left behind by a machine that lost power while it was written.
func decodeTally(b []byte) (*tally, bool) {
	line, ok := openLine(b)
	if !ok {
		return nil, false
	}
	t := &tally{}
	var counted, began int64
	if n, err := fmt.Sscanf(line, "freightctl-usage-v1 bytes %d objects %d counted %d recount %s began %d added %d %d",
		&t.bytes, &t.objects, &counted, &t.pass, &began, &t.passBytes, &t.passObjects); err != nil || n != 7 ||
		t.bytes < 0 || t.objects < 0 || t.passBytes < 0 || t.passObjects < 0 {
		return nil, false
	}
	if t.pass == "-" {
		t.pass = ""
	}
	t.counted, t.began = fromMilli(counted), fromMilli(began)
	return t, true
}

// uncounted says a name is freightctl's own bookkeeping, not somebody's
// bytes: the store's identity, the tally, the tenants' limits, and the short
// notes beside a transfer that waits to be restarted.
func uncounted(name string) bool {
	return name == StorageIdentityName || name == UsageName || name == LimitsName || name == newLimitsName || strings.HasPrefix(name, pendingIdentityPrefix) ||
		strings.HasSuffix(name, oftpSyncedSuffix) || strings.HasSuffix(name, pesitSyncedSuffix)
}

// tallyHandle is this process's open tally file of one store directory.
type tallyHandle struct {
	mu   sync.Mutex
	file *os.File
	root *os.Root
	hold func(*os.File) error // holdFile, except in a test
	// Where this process saw each tenant's line.
	tenants tenantIndex
	limits  limitsSeen
}

func (h *tallyHandle) close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.drop()
}

func (h *tallyHandle) drop() {
	if h.file != nil {
		_ = h.file.Close()
		h.file, h.root, h.tenants, h.limits = nil, nil, tenantIndex{}, limitsSeen{}
	}
}

// open finds the tally file of the directory root holds, making it if there
// is none yet.
func (h *tallyHandle) open(root *os.Root) (*os.File, error) {
	if h.file != nil && h.root == root {
		return h.file, nil
	}
	h.drop()
	for range 3 {
		f, err := root.OpenFile(UsageName, os.O_RDWR, 0)
		if errors.Is(err, fs.ErrNotExist) {
			if f, err = protectedfs.CreateSharedAt(root, UsageName); errors.Is(err, fs.ErrExist) {
				continue // another process was faster
			}
		} else if err == nil {
			err = protectedfs.ValidateFile(f)
		}
		if err != nil {
			if f != nil {
				_ = f.Close()
			}
			return nil, err
		}
		h.file, h.root = f, root
		return f, nil
	}
	return nil, fs.ErrExist
}

// lock takes the tally for this process alone. The file must still be the
// one the directory names, since a restore can replace both.
func (h *tallyHandle) lock(root *os.Root) (*os.File, error) {
	deadline, pause := time.Now().Add(tallyWait), 50*time.Microsecond
	for {
		f, err := h.open(root)
		if err != nil {
			return nil, err
		}
		if h.hold != nil {
			err = h.hold(f)
		} else {
			err = holdFile(f)
		}
		if err == nil {
			held, statErr := f.Stat()
			named, nameErr := root.Lstat(UsageName)
			if statErr == nil && nameErr == nil && os.SameFile(held, named) {
				return f, nil
			}
			h.drop() // which also ends the hold
			if nameErr != nil && !errors.Is(nameErr, fs.ErrNotExist) {
				return nil, nameErr
			}
			if statErr != nil {
				return nil, statErr
			}
		} else if !heldElsewhere(err) {
			if noFileLocks(err) {
				return nil, errNoTally
			}
			h.drop()
			return nil, err
		}
		if time.Now().After(deadline) {
			return nil, ErrTallyBusy
		}
		time.Sleep(pause/2 + rand.N(pause))
		pause = min(2*pause, 5*time.Millisecond)
	}
}

// ledger is the tally in the hands of one change.
type ledger struct {
	tally
	saved tally
	file  *os.File // nil where the storage has no file locks
	limit int64
	// The tenants' and partners' lines: which part a tenant may hold, who has
	// a limit of its own, whether a recount has added them up, and those this
	// change has looked at.
	percent  int64
	own      func() (map[string]TenantLimit, error)
	known    bool
	partners bool
	damaged  bool
	failed   error
	index    *tenantIndex
	used     map[string]*tenantUse
	savedUse map[string]tenantUse
}

func (l *ledger) save() error {
	if l.file != nil && l.tally != l.saved {
		if _, err := l.file.WriteAt(l.encode(), 0); err != nil {
			return err
		}
		l.saved = l.tally
	}
	return l.saveTenants()
}

// Tallied says whether this storage has file locks, and so a tally that lets
// any number of uploads claim room at once.
func (d *Disk) Tallied() bool {
	if !d.locks.Load() {
		_ = d.tallied(false, func(l *ledger) error {
			d.locks.Store(l.file != nil)
			return nil
		})
	}
	return d.locks.Load()
}

// tallied runs one change to the store's directory together with its line
// in the tally, alone. fresh says that the change needs true numbers, which
// only a full count gives where the storage has no file locks.
func (d *Disk) tallied(fresh bool, change func(l *ledger) error) error {
	d.tally.mu.Lock()
	defer d.tally.mu.Unlock()
	root := d.root()
	own := func() (map[string]TenantLimit, error) { return d.tally.ownLimits(root) }
	file, err := d.tally.lock(root)
	if errors.Is(err, errNoTally) {
		l := &ledger{limit: min(d.objectLimit(), unlockedObjectLimit), percent: d.tenantPercent(), own: own}
		if fresh {
			// The caller holds the database's custody lock, so no receiver
			// is just starting.
			seen, err := d.addUp(context.Background(), func(st fs.FileInfo) bool {
				return d.abandoned(st, time.Now()) && d.root().Remove(st.Name()) == nil
			})
			if err != nil {
				return err
			}
			l.bytes, l.objects = seen.bytes, seen.objects
			l.known, l.partners, l.used, l.savedUse = true, true, seen.tenants, map[string]tenantUse{}
		}
		return change(l)
	}
	if err != nil {
		return err
	}
	defer func() {
		if releaseHold(file) != nil {
			d.tally.drop()
		}
	}()
	line := make([]byte, tenantRows)
	n, err := file.ReadAt(line, 0)
	if err != nil && err != io.EOF {
		return err
	}
	l := &ledger{file: file, limit: d.objectLimit(), percent: d.tenantPercent(), own: own}
	if t, ok := decodeTally(line[:min(n, tallyLine)]); ok {
		l.tally, l.saved = *t, *t
		if err = l.loadTenants(&d.tally, line[min(n, tallyLine):n]); err != nil {
			return err
		}
	} else {
		// A new store, one from before the tally, or a line that did not
		// survive. Nothing changes while the lock is held, so this is exact.
		seen, err := d.addUp(context.Background(), nil)
		if err != nil {
			return err
		}
		if err = l.newTenants(&d.tally, seen.tenants, true); err != nil {
			return err
		}
		l.bytes, l.objects, l.counted = seen.bytes, seen.objects, time.Now()
		if err = l.save(); err != nil {
			return err
		}
	}
	err = change(l)
	if failed := l.save(); err == nil {
		err = failed
	}
	return err
}

func (d *Disk) objectLimit() int64 {
	if d.objects > 0 {
		return d.objects
	}
	return objectLimit
}

// tallySum is what a full reading of the directory finds.
type tallySum struct {
	bytes, objects int64
	tenants        map[string]*tenantUse
}

// addUp reads the whole directory. An abandoned incoming file is handed to
// clear, if there is one, and not counted when that removed it.
func (d *Disk) addUp(ctx context.Context, clear func(fs.FileInfo) bool) (seen *tallySum, err error) {
	f, err := d.root().Open(".")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	seen = &tallySum{tenants: map[string]*tenantUse{}}
	for {
		if err = ctx.Err(); err != nil {
			return nil, err
		}
		entries, readErr := f.ReadDir(256)
		for _, e := range entries {
			if uncounted(e.Name()) {
				continue
			}
			st, err := e.Info()
			if errors.Is(err, fs.ErrNotExist) {
				continue // it went while this looked
			}
			if err != nil {
				return nil, err
			}
			if !st.Mode().IsRegular() {
				return nil, errors.New("unexpected non-file in custody root")
			}
			if clear != nil && strings.HasPrefix(st.Name(), incomingPrefix) && clear(st) {
				continue
			}
			seen.bytes, seen.objects = seen.bytes+st.Size(), seen.objects+1
			tenant, partner := holdersOf(st.Name())
			for _, holder := range []string{tenant, partner} {
				if holder == "" {
					continue
				}
				u := seen.tenants[holder]
				if u == nil {
					u = &tenantUse{}
					seen.tenants[holder] = u
				}
				u.bytes, u.objects = u.bytes+st.Size(), u.objects+1
			}
		}
		if readErr == io.EOF {
			return seen, nil
		}
		if readErr != nil {
			return nil, readErr
		}
	}
}

// ErrRecounting says another process is adding the store up right now.
var ErrRecounting = errors.New("the custody store is being recounted already")

// Recount adds the store up again while everybody else goes on, removes what
// dead receivers left, and says how many incoming files are still too fresh
// to judge, or that it has to look again for another reason.
func (d *Disk) Recount(ctx context.Context) (undecided int, err error) {
	defer d.heal(&err)
	pass, now, busy := secure.NewID(), time.Now(), false
	if err = d.tallied(false, func(l *ledger) error {
		if l.file == nil {
			return errNoTally
		}
		if busy = l.pass != "" && now.Sub(l.began) < recountPatience && l.began.Sub(now) < time.Minute; !busy {
			l.pass, l.began, l.passBytes, l.passObjects = pass, now, 0, 0
		}
		return nil
	}); errors.Is(err, errNoTally) {
		return 0, nil // without file locks every upload counts for itself
	}
	if err != nil {
		return 0, err
	}
	if busy {
		return 0, ErrRecounting
	}
	seen, err := d.addUp(ctx, func(st fs.FileInfo) bool {
		if gone := d.clearAbandoned(st); gone {
			return true
		}
		if !d.receivingNow(st) {
			undecided++
		}
		return false
	})
	finish := d.tallied(false, func(l *ledger) error {
		if l.pass != pass {
			return nil // it took so long that another process began anew
		}
		if err == nil {
			complete, failed := l.settleTenants(&d.tally, seen.tenants, pass)
			if failed != nil {
				return failed
			}
			if !complete {
				undecided++ // a damaged line: soon again
			}
			l.bytes, l.objects, l.counted = seen.bytes+l.passBytes, seen.objects+l.passObjects, time.Now()
		}
		l.pass, l.began, l.passBytes, l.passObjects = "", time.Time{}, 0, 0
		return nil
	})
	return undecided, errors.Join(err, finish)
}

// Tend keeps the tally true for as long as a server runs. It recounts now,
// a few minutes later if something was left undecided, and then again and
// again: a small store often, a large one so seldom that recounting takes a
// thousandth of the time, but every store once a day.
func (d *Disk) Tend(ctx context.Context, trouble func(error)) {
	for wait := time.Duration(0); ; {
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		began := time.Now()
		undecided, err := d.Recount(ctx)
		switch {
		case errors.Is(err, ErrRecounting):
			wait = recountPatience // it may have died half way
		case err != nil && ctx.Err() == nil:
			trouble(err)
			wait = recountOften
		case undecided > 0:
			wait = staleIncoming + time.Minute
		default:
			wait = min(max(recountOften, 1000*time.Since(began)), recountSeldom)
		}
		wait += rand.N(wait / 10) // several servers need not all do it at once
	}
}

// roomFor makes a change that needs room. Before it is refused for lack of
// it, the store is counted again, at most once a minute: the tally may be
// too high, or a dead receiver's file may still take up space.
func (d *Disk) roomFor(change func(l *ledger) error) error {
	var counted time.Time
	seen := func(l *ledger) error {
		counted = l.counted
		return change(l)
	}
	err := d.tallied(true, seen)
	patience := time.Minute
	if errors.Is(err, ErrTenantCapacity) || errors.Is(err, ErrPartnerCapacity) {
		patience = recountOften // whoever is full must not keep the store busy
	}
	if !errors.Is(err, ErrCapacity) || time.Since(counted) < patience {
		return err
	}
	if _, failed := d.Recount(context.Background()); failed != nil {
		return err
	}
	return d.tallied(true, seen)
}

// Capacity says whether incoming more bytes fit under the name of an object,
// without taking them. Retained orphans count as well.
func (d *Disk) Capacity(name string, incoming, maximum int64) (err error) {
	defer d.heal(&err)
	if err = d.CheckIdentity(); err != nil {
		return err
	}
	return d.roomFor(func(l *ledger) error { return l.room(name, incoming, 0, maximum) })
}

// Usage reports stored bytes and objects as the quota sees them, room that
// is reserved but not filled yet included.
func (d *Disk) Usage() (bytes, objects int64, err error) {
	defer d.heal(&err)
	if err = d.CheckIdentity(); err != nil {
		return 0, 0, err
	}
	err = d.tallied(true, func(l *ledger) error {
		bytes, objects = l.bytes, l.objects
		return nil
	})
	return bytes, objects, err
}

// ObjectLimit is how many objects this store takes.
func (d *Disk) ObjectLimit() int64 { return d.objectLimit() }

// create makes one private file, at its full size from the start so that a
// recount sees what the tally says. then runs before anybody else can look
// at it; if that fails, the file goes again.
func (d *Disk) create(name string, size, maximum int64, then func(*os.File) error) (f *os.File, err error) {
	err = d.roomFor(func(l *ledger) error {
		if err := l.room(name, size, 1, maximum); err != nil {
			return err
		}
		l.add(name, size, 1)
		if err := l.save(); err != nil {
			return err
		}
		create := protectedfs.CreateAt
		if then != nil {
			create = protectedfs.CreateSharedAt // then opens it a second time
		}
		made, err := create(d.root(), name)
		if err != nil {
			l.subtract(name, size, 1)
			return err
		}
		if size > 0 {
			err = made.Truncate(size)
		}
		if err == nil && then != nil {
			err = then(made)
		}
		if err != nil {
			_ = made.Close()
			if d.root().Remove(name) == nil {
				l.subtract(name, size, 1)
			}
			return err
		}
		f = made
		return nil
	})
	return f, err
}

// unlimited is for changes that only give room back, or that a check made
// before them covers.
const unlimited = math.MaxInt64

// resize gives an open file of the store another length.
func (d *Disk) resize(f *os.File, size, maximum int64) error {
	name := filepath.Base(f.Name())
	change := func(l *ledger) error {
		st, err := f.Stat()
		if err != nil {
			return err
		}
		more := size - st.Size()
		if more > 0 {
			if err = l.space(name, more, maximum); err != nil {
				return err
			}
			l.add(name, more, 0)
			if err = l.save(); err != nil {
				return err
			}
		}
		if err = f.Truncate(size); err != nil {
			l.subtract(name, max(0, more), 0)
			return err
		}
		l.subtract(name, max(0, -more), 0)
		return nil
	}
	if maximum == unlimited {
		return d.tallied(false, change)
	}
	return d.roomFor(change)
}

// grew counts what was appended to f since it had *counted bytes.
func (d *Disk) grew(f *os.File, counted *int64) error {
	name := filepath.Base(f.Name())
	return d.tallied(false, func(l *ledger) error {
		st, err := f.Stat()
		if err != nil {
			return err
		}
		if more := st.Size() - *counted; more >= 0 {
			l.add(name, more, 0)
		} else {
			l.subtract(name, -more, 0)
		}
		*counted = st.Size()
		return nil
	})
}

// unlink removes files of the store and gives their room back. One that is
// gone already is fine.
func (d *Disk) unlink(names ...string) error { return d.unlinkAfter(nil, names...) }

// unlinkAfter does something first that belongs to the same change.
func (d *Disk) unlinkAfter(first func(), names ...string) error {
	return d.tallied(false, func(l *ledger) error {
		if first != nil {
			first()
		}
		var failed error
		for _, name := range names {
			st, err := d.root().Lstat(name)
			if err == nil {
				err = d.root().Remove(name)
			}
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil {
				failed = errors.Join(failed, err)
				continue
			}
			if !uncounted(name) {
				l.subtract(name, st.Size(), 1)
			}
		}
		return failed
	})
}

// clearAbandoned removes an incoming file whose receiver is gone. A receiver
// makes its file and marks it as in use in one change, so none is between
// the two now.
func (d *Disk) clearAbandoned(st fs.FileInfo) (gone bool) {
	if time.Since(st.ModTime()) < staleIncoming {
		return false
	}
	_ = d.tallied(false, func(l *ledger) error {
		now, err := d.root().Lstat(st.Name())
		if err != nil || !os.SameFile(st, now) || !d.abandoned(now, time.Now()) {
			return nil
		}
		if d.root().Remove(st.Name()) == nil {
			l.subtract(st.Name(), now.Size(), 1)
			gone = true
		}
		return nil
	})
	return gone
}
