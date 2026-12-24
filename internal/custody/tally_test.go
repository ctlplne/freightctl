package custody

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/protectedfs"
)

func tallyStore(t *testing.T) (*Disk, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "custody")
	d, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d, path
}

// truth adds the directory up by itself, from the outside.
func truth(t *testing.T, path string) (bytes, objects int64) {
	t.Helper()
	entries, err := os.ReadDir(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".") || strings.HasSuffix(e.Name(), "-synced") {
			continue
		}
		st, err := e.Info()
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		bytes, objects = bytes+st.Size(), objects+1
	}
	return bytes, objects
}

func exact(t *testing.T, d *Disk, path, after string) {
	t.Helper()
	bytes, objects, err := d.Usage()
	if err != nil {
		t.Fatal(after, err)
	}
	if b, o := truth(t, path); bytes != b || objects != o {
		t.Fatalf("after %s the tally says %d bytes in %d objects, the directory has %d in %d", after, bytes, objects, b, o)
	}
	list, err := d.Tenants()
	if err != nil {
		t.Fatal(after, err)
	}
	held := tenantTruth(t, path)
	for _, u := range list {
		if held[u.Tenant] != u {
			t.Fatalf("after %s the tally says %+v, the directory has %+v", after, u, held[u.Tenant])
		}
		delete(held, u.Tenant)
	}
	if len(held) != 0 {
		t.Fatalf("after %s the tally knows nothing of %v", after, held)
	}
	partners := holderTruth(t, path, 2)
	if err = d.tallied(true, func(l *ledger) error {
		lines := l.used
		if l.file != nil {
			if lines, err = l.allTenants(); err != nil {
				return err
			}
		}
		for name, u := range lines {
			if len(name) == 36 || u.bytes == 0 && u.objects == 0 {
				continue
			}
			if says := (TenantUse{Tenant: name, Bytes: u.bytes, Objects: u.objects}); partners[name] != says {
				t.Errorf("after %s the tally says partner %+v, the directory has %+v", after, says, partners[name])
			}
			delete(partners, name)
		}
		return nil
	}); err != nil || len(partners) != 0 {
		t.Fatalf("after %s the tally knows nothing of the partners %v %v", after, partners, err)
	}
}

// tenantTruth adds the directory up for each tenant.
func tenantTruth(t *testing.T, path string) map[string]TenantUse { return holderTruth(t, path, 1) }

// holderTruth does so for the first parts of the names TENANT_PARTNER_FILE:
// with one for each tenant, with two for each of its partners.
func holderTruth(t *testing.T, path string, first int) map[string]TenantUse {
	t.Helper()
	entries, err := os.ReadDir(path)
	if err != nil {
		t.Fatal(err)
	}
	held := map[string]TenantUse{}
	for _, e := range entries {
		parts := strings.SplitN(strings.TrimPrefix(e.Name(), "recv_"), "_", 3)
		if len(parts) != 3 || strings.HasPrefix(e.Name(), ".") || strings.HasSuffix(e.Name(), "-synced") {
			continue
		}
		st, err := e.Info()
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		tenant := strings.Join(parts[:first], "_")
		held[tenant] = TenantUse{Tenant: tenant, Bytes: held[tenant].Bytes + st.Size(), Objects: held[tenant].Objects + 1}
	}
	return held
}

func sample(n int) (io.Reader, int64, string) {
	text := strings.Repeat("s", n)
	return strings.NewReader(text), int64(n), secure.Digest([]byte(text))
}

func object() string { return Name(secure.NewID(), secure.NewID(), secure.NewID()) }

// TestTheTallyFollowsEveryChange makes each kind of change to a store, also
// the ones that fail, and compares the tally with the directory every time.
func TestTheTallyFollowsEveryChange(t *testing.T) {
	d, path := tallyStore(t)
	const plenty = 1 << 40
	exact(t, d, path, "opening")

	kept := object()
	body, size, sum := sample(1000)
	if err := d.Stage(kept, body, size, sum, 1<<40); err != nil {
		t.Fatal(err)
	}
	exact(t, d, path, "an object")
	for name, broken := range map[string]io.Reader{
		"an object cut short":            strings.NewReader("too short"),
		"an object with a byte too many": strings.NewReader(strings.Repeat("s", 1001)),
		"an object with other bytes":     strings.NewReader(strings.Repeat("x", 1000)),
	} {
		if err := d.Stage(object(), broken, size, sum, 1<<40); !errors.Is(err, ErrIntegrity) {
			t.Fatal(name, err)
		}
		exact(t, d, path, name)
	}
	if err := d.Stage(kept, strings.NewReader("again"), 5, secure.Digest([]byte("again")), 1<<40); !errors.Is(err, fs.ErrExist) {
		t.Fatal(err)
	}
	exact(t, d, path, "an object that exists already")
	failure := errors.New("the reader broke")
	if err := d.stage(object(), io.MultiReader(strings.NewReader("half"), failingSource{failure}), size, sum, 1<<40, true); !errors.Is(err, failure) {
		t.Fatal(err)
	}
	exact(t, d, path, "an interrupted object that is kept")

	in, err := d.reserve(object(), 5000, plenty)
	if err != nil {
		t.Fatal(err)
	}
	exact(t, d, path, "a reservation")
	if err = in.grow(9000, plenty); err != nil {
		t.Fatal(err)
	}
	exact(t, d, path, "more room")
	if err = in.grow(20000, 10000); !errors.Is(err, ErrCapacity) {
		t.Fatal(err)
	}
	exact(t, d, path, "more room than there is")
	body, size, sum = sample(700)
	if err = in.receive(body, size, sum); err != nil {
		t.Fatal(err)
	}
	exact(t, d, path, "fewer bytes than reserved")
	if err = in.publish(size, sum); err != nil {
		t.Fatal(err)
	}
	in.keep()
	in.discard()
	exact(t, d, path, "a published object")
	published := in.name
	if in, err = d.reserve(object(), 3000, plenty); err != nil {
		t.Fatal(err)
	}
	in.discard()
	in.discard()
	exact(t, d, path, "a reservation given back")
	if _, err = d.reserve(object(), plenty, 100); !errors.Is(err, ErrCapacity) {
		t.Fatal(err)
	}
	if _, err = d.reserve(published, 10, plenty); !errors.Is(err, fs.ErrExist) {
		t.Fatal(err)
	}
	exact(t, d, path, "refused reservations")

	generated := object()
	if _, _, err = d.StageGenerated(t.Context(), generated, 4096, 1<<40, func(w io.Writer) error {
		if _, err := w.Write([]byte("short")); err != nil {
			return err
		}
		exact(t, d, path, "half of something generated")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	exact(t, d, path, "something generated")
	if _, _, err = d.StageGenerated(t.Context(), object(), 4096, 1<<40, func(io.Writer) error { return failure }); !errors.Is(err, failure) {
		t.Fatal(err)
	}
	exact(t, d, path, "something that could not be generated")

	// A partner's transfer that waits to be restarted: it grows, is cut back
	// to what is certain, and goes.
	partial := object()
	f, err := d.openPrivate(partial+oftpPartialSuffix, true)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	w := &syncingWriter{s: &Service{Disk: d, MaxStored: unlimited}, name: partial, f: f}
	if _, err = w.Write(make([]byte, oftpSyncEvery+10)); err != nil {
		t.Fatal(err)
	}
	exact(t, d, path, "a restartable transfer")
	if err = f.Truncate(1024); err != nil {
		t.Fatal(err)
	}
	if err = d.grew(f, &w.counted); err != nil {
		t.Fatal(err)
	}
	exact(t, d, path, "a restartable transfer cut back")
	d.removePartial(partial)
	exact(t, d, path, "a restartable transfer given up")

	for _, name := range []string{kept, published, generated} {
		if err = d.remove(name); err != nil {
			t.Fatal(err)
		}
		if err = d.remove(name); err != nil {
			t.Fatal("removing twice", err)
		}
		exact(t, d, path, "a removal")
	}
}

type failingSource struct{ err error }

func (r failingSource) Read([]byte) (int, error) { return 0, r.err }

// TestAskingForRoomReadsNoDirectory: once there is a tally, neither the
// quota nor a reservation looks at what the store holds.
func TestAskingForRoomReadsNoDirectory(t *testing.T) {
	d, path := tallyStore(t)
	if err := d.Capacity("", 1, 100); err != nil {
		t.Fatal(err)
	}
	// Anything that adds the directory up refuses this entry.
	if err := os.Mkdir(filepath.Join(path, "foreign"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := d.Capacity("", 1, 100); err != nil {
		t.Fatal("asking for room read the whole store", err)
	}
	in, err := d.reserve(object(), 10, 100)
	if err != nil {
		t.Fatal("a reservation read the whole store", err)
	}
	in.discard()
	if _, err = d.Recount(t.Context()); err == nil {
		t.Fatal("a recount accepted something that is not a file")
	}
	if err = d.Capacity("", 1, 100); err != nil {
		t.Fatal("a failed recount spoiled the tally", err)
	}
}

func TestTheStoreRefusesWhatDoesNotFit(t *testing.T) {
	d, path := tallyStore(t)
	d.objects = 3
	for i := range 3 {
		body, size, sum := sample(100)
		if err := d.Capacity("", size, 1000); err != nil {
			t.Fatal(i, err)
		}
		if err := d.Stage(object(), body, size, sum, 1<<40); err != nil {
			t.Fatal(i, err)
		}
	}
	if err := d.Capacity("", 0, 1000); !errors.Is(err, ErrCapacity) {
		t.Fatal("a fourth object found room among three", err)
	}
	if _, err := d.reserve(object(), 1, 1000); !errors.Is(err, ErrCapacity) {
		t.Fatal("a fourth object was reserved among three", err)
	}
	d.objects = 0
	if d.ObjectLimit() != DefaultObjectLimit {
		t.Fatal(d.ObjectLimit())
	}
	if err := d.Capacity("", 700, 1000); err != nil {
		t.Fatal(err)
	}
	if err := d.Capacity("", 701, 1000); !errors.Is(err, ErrCapacity) {
		t.Fatal("one byte too many found room", err)
	}
	if _, err := d.reserve(object(), 701, 1000); !errors.Is(err, ErrCapacity) {
		t.Fatal(err)
	}
	if err := d.Capacity("", 0, 299); !errors.Is(err, ErrCapacity) {
		t.Fatal("a store over a lowered quota accepts more", err)
	}
	exact(t, d, path, "refusals")
	for _, n := range []int64{0, -1, MaxObjectLimit + 1} {
		if SetObjectLimit(n) == nil {
			t.Fatal("accepted an object ceiling of", n)
		}
	}
}

// set overwrites the tally the way a crash or a careless hand would.
func set(t *testing.T, d *Disk, change func(*tally)) {
	t.Helper()
	if err := d.tallied(false, func(l *ledger) error { change(&l.tally); return nil }); err != nil {
		t.Fatal(err)
	}
}

// TestARefusalCountsAgainFirst: a tally that a crash left too high costs at
// most a minute of refusals, and nobody is refused without a second look.
func TestARefusalCountsAgainFirst(t *testing.T) {
	d, path := tallyStore(t)
	set(t, d, func(l *tally) { l.bytes, l.objects, l.counted = 1<<40, 5, time.Now().Add(-time.Hour) })
	in, err := d.reserve(object(), 10, 1000)
	if err != nil {
		t.Fatal("refused for room that nothing takes", err)
	}
	exact(t, d, path, "a second look")
	in.discard()
	set(t, d, func(l *tally) { l.bytes = 1 << 40 }) // counted a moment ago
	if err = d.Capacity("", 10, 1000); !errors.Is(err, ErrCapacity) {
		t.Fatal("every refusal reads the whole store", err)
	}
}

// TestADeadReceiversFileGoesWithARecount: a receiver that died leaves its
// reserved file. A recount removes it once it has been quiet for a while,
// says when it cannot tell yet, and never touches one that is in use.
func TestADeadReceiversFileGoesWithARecount(t *testing.T) {
	d, path := tallyStore(t)
	die := func(age time.Duration) string {
		t.Helper()
		in, err := d.reserve(object(), 4096, 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		in.data.Close()
		in.hold.Close() // what the end of a process does
		file := filepath.Join(path, incomingPrefix+in.name)
		if err = os.Chtimes(file, time.Time{}, time.Now().Add(-age)); err != nil {
			t.Fatal(err)
		}
		return file
	}
	alive, err := d.reserve(object(), 4096, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer alive.discard()
	if err = os.Chtimes(filepath.Join(path, incomingPrefix+alive.name), time.Time{}, time.Now().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	old, fresh := die(staleIncoming+time.Minute), die(0)
	undecided, err := d.Recount(t.Context())
	if err != nil || undecided != 1 {
		t.Fatal("undecided", undecided, err)
	}
	for file, want := range map[string]bool{old: false, fresh: true, filepath.Join(path, incomingPrefix+alive.name): true} {
		if _, err = os.Lstat(file); (err == nil) != want {
			t.Fatal(filepath.Base(file), "kept:", err == nil)
		}
	}
	exact(t, d, path, "a recount")
}

// TestAReceiverIsAliveUntilItsFileIsNamedOrGone: whoever looks between two
// changes finds a receiver's file marked as in use, or not at all. So the
// mark ends only in the change that names or removes the file, and whether
// the receiver is gone is asked only between two changes.
func TestAReceiverIsAliveUntilItsFileIsNamedOrGone(t *testing.T) {
	d, path := tallyStore(t)
	other, err := OpenExisting(path)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	arrived := func() *incoming {
		t.Helper()
		in, err := d.reserve(object(), 5, 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		if err = in.receive(strings.NewReader("bytes"), 5, secure.Digest([]byte("bytes"))); err != nil {
			t.Fatal(err)
		}
		return in
	}
	for how, end := range map[string]func(*incoming) error{
		"named":   func(in *incoming) error { return in.publish(5, secure.Digest([]byte("bytes"))) },
		"removed": func(in *incoming) error { in.discard(); return nil },
	} {
		in, ended := arrived(), make(chan error, 1)
		if err = other.tallied(false, func(*ledger) error {
			go func() { ended <- end(in) }()
			for range 20 {
				time.Sleep(10 * time.Millisecond)
				info, err := other.root().Lstat(incomingPrefix + in.name)
				if err != nil {
					return err
				}
				if !other.receivingNow(info) {
					return errors.New("its file was there without a receiver")
				}
			}
			return nil
		}); err != nil {
			t.Error("about to be", how, err)
		}
		if err = <-ended; err != nil {
			t.Error(how, err)
		}
		if _, err = other.root().Lstat(incomingPrefix + in.name); !errors.Is(err, os.ErrNotExist) {
			t.Error(how, "and still there", err)
		}
	}
	in := arrived()
	info, err := other.root().Lstat(incomingPrefix + in.name)
	if err != nil {
		t.Fatal(err)
	}
	answer := make(chan bool, 1)
	if err = d.unlinkAfter(func() {
		in.release()
		go func() {
			lost, err := other.lost(info)
			answer <- lost || err != nil
		}()
		time.Sleep(200 * time.Millisecond)
	}, incomingPrefix+in.name); err != nil {
		t.Fatal(err)
	}
	if <-answer {
		t.Error("a receiver that was just finishing counted as gone")
	}
	exact(t, d, path, "all three")
}

// TestTheTallySurvivesDamage: whatever happens to its file, the next change
// counts the store once and goes on, and a process that starts later shares
// the same tally with those that were there before.
func TestTheTallySurvivesDamage(t *testing.T) {
	d, path := tallyStore(t)
	add := func(after string) {
		t.Helper()
		other, err := OpenExisting(path)
		if err != nil {
			t.Fatal(after, err)
		}
		defer other.Close()
		for _, disk := range []*Disk{d, other, d} {
			body, size, sum := sample(rand.IntN(100))
			if err := disk.Stage(object(), body, size, sum, 1<<40); err != nil {
				t.Fatal(after, err)
			}
			exact(t, d, path, after)
			exact(t, other, path, after)
		}
	}
	add("the first object")
	file := filepath.Join(path, UsageName)
	line, err := os.ReadFile(file)
	if err != nil || len(line) != tenantRows+(3+3)*tallyLine { // three tenants with a partner each
		t.Fatal(len(line), err)
	}
	line = line[:tallyLine] // as a program from before the tenants' lines leaves it
	for name, damage := range map[string][]byte{
		"an empty file": {}, "zeros": make([]byte, tallyLine), "half a line": line[:100],
		"another number": []byte(strings.Replace(string(line), "bytes ", "bytes 9", 1)[:tallyLine-1] + "\n"),
	} {
		if err = os.WriteFile(file, damage, 0o600); err != nil {
			t.Fatal(err)
		}
		add(name)
	}
	if err = os.Remove(file); err != nil {
		t.Fatal(err)
	}
	add("the file was removed")
	// A restore puts another file at its place, with old numbers in it.
	restored, err := protectedfs.CreateAt(d.root(), UsageName+"-restored")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = restored.Write(line); err != nil {
		t.Fatal(err)
	}
	if err = restored.Close(); err != nil {
		t.Fatal(err)
	}
	// Through the root, since os.Rename cannot replace an open file on Windows.
	if err = d.root().Rename(UsageName+"-restored", UsageName); err != nil {
		t.Fatal(err)
	}
	if _, err = d.Recount(t.Context()); err != nil {
		t.Fatal(err)
	}
	add("a restore and a recount")
	// Only this account may read or write it. Windows says so in the file's
	// access list, which ValidateFile reads, and not in the mode bits.
	left, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer left.Close()
	if err = protectedfs.ValidateFile(left); err != nil {
		t.Fatal(err)
	}
	if st, err := left.Stat(); err != nil || runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Fatal(st.Mode(), err)
	}
}

func TestATallyLineReadsBackOnlyWhole(t *testing.T) {
	for _, want := range []tally{
		{},
		{bytes: 1 << 62, objects: 5_000_000, counted: time.UnixMilli(1797939200123)},
		{bytes: 7, objects: 1, pass: secure.NewID(), began: time.UnixMilli(1797939200123), passBytes: 1 << 62, passObjects: 5_000_000},
	} {
		line := want.encode()
		got, ok := decodeTally(line)
		if !ok || len(line) != tallyLine || got.bytes != want.bytes || got.objects != want.objects || !got.counted.Equal(want.counted) || got.pass != want.pass ||
			!got.began.Equal(want.began) || got.passBytes != want.passBytes || got.passObjects != want.passObjects {
			t.Fatalf("%+v became %+v from %q", want, got, line)
		}
		for i := range line {
			changed := append([]byte(nil), line...)
			changed[i] ^= 1
			if back, ok := decodeTally(changed); ok && *back != *got {
				t.Fatalf("byte %d changed and nobody noticed", i)
			}
		}
	}
}

// TestARecountStopsNobodyAndNeverEndsLow changes the store through two
// handles while it is recounted. Whatever the timing, the tally must not end
// below the truth, and a recount in peace must hit it exactly.
func TestARecountStopsNobodyAndNeverEndsLow(t *testing.T) {
	d, path := tallyStore(t)
	other, err := OpenExisting(path)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	for range 300 {
		body, size, sum := sample(rand.IntN(50))
		if err = d.Stage(object(), body, size, sum, 1<<40); err != nil {
			t.Fatal(err)
		}
	}
	for round := range 8 {
		stop, started := make(chan struct{}), make(chan struct{}, 4)
		var workers sync.WaitGroup
		for w := range 4 {
			disk := []*Disk{d, other}[w%2]
			workers.Go(func() {
				var mine []string
				begun := sync.OnceFunc(func() { started <- struct{}{} })
				defer begun() // also if it fails before, or nobody would notice
				for i := 0; ; i++ {
					if i == 1 {
						begun()
					}
					select {
					case <-stop:
						return
					default:
					}
					switch in, err := disk.reserve(object(), int64(100+rand.IntN(100)), 1<<40); {
					case err != nil:
						t.Error(err)
						return
					case i%3 == 0:
						in.discard()
					default:
						body, size, sum := sample(rand.IntN(100))
						if err := errors.Join(in.receive(body, size, sum), in.publish(size, sum)); err != nil {
							t.Error(err)
							return
						}
						in.keep()
						mine = append(mine, in.name)
					}
					if len(mine) > 5 {
						if err := disk.remove(mine[0]); err != nil {
							t.Error(err)
							return
						}
						mine = mine[1:]
					}
				}
			})
		}
		for range 4 {
			<-started
		}
		_, err = d.Recount(t.Context())
		close(stop)
		workers.Wait()
		if err != nil || t.Failed() {
			t.Fatal(round, err)
		}
		bytes, objects, err := other.Usage()
		if err != nil {
			t.Fatal(err)
		}
		if b, o := truth(t, path); bytes < b || objects < o {
			t.Fatalf("round %d ended low: %d bytes in %d objects, really %d in %d", round, bytes, objects, b, o)
		}
		list, err := other.Tenants()
		if err != nil {
			t.Fatal(err)
		}
		low := tenantTruth(t, path)
		for _, u := range list {
			if held := low[u.Tenant]; u.Bytes >= held.Bytes && u.Objects >= held.Objects {
				delete(low, u.Tenant)
			}
		}
		if len(low) != 0 {
			t.Fatalf("round %d ended low for %d tenants", round, len(low))
		}
		if _, err = other.Recount(t.Context()); err != nil {
			t.Fatal(err)
		}
		exact(t, d, path, "a recount in peace")
	}
}

func TestOnlyOneRecountAtATime(t *testing.T) {
	d, path := tallyStore(t)
	set(t, d, func(l *tally) { l.pass, l.began, l.bytes = secure.NewID(), time.Now(), 77 })
	if _, err := d.Recount(t.Context()); !errors.Is(err, ErrRecounting) {
		t.Fatal(err)
	}
	// One that died with its process does not block the next for ever.
	set(t, d, func(l *tally) { l.began = time.Now().Add(-recountPatience - time.Second) })
	if _, err := d.Recount(t.Context()); err != nil {
		t.Fatal(err)
	}
	exact(t, d, path, "a recount after a dead one")
	gone, cancel := context.WithCancel(t.Context())
	cancel()
	set(t, d, func(l *tally) { l.bytes = 77 })
	if _, err := d.Recount(gone); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if bytes, _, err := d.Usage(); err != nil || bytes != 77 {
		t.Fatal("a recount that was stopped changed the tally", bytes, err)
	}
	if _, err := d.Recount(t.Context()); err != nil {
		t.Fatal("a recount that was stopped blocks the next", err)
	}
}

// TestStorageWithoutFileLocksCountsEveryTime: no tally is kept there, so the
// old small ceiling holds and dead receivers' files still go.
func TestStorageWithoutFileLocksCountsEveryTime(t *testing.T) {
	d, path := tallyStore(t)
	refused := errors.New("this storage locks nothing")
	d.tally.hold = func(*os.File) error { return errNoLocksHere }
	body, size, sum := sample(100)
	if err := d.Stage(object(), body, size, sum, 1<<40); err != nil {
		t.Fatal(err)
	}
	exact(t, d, path, "an object on storage without locks")
	if err := os.WriteFile(filepath.Join(path, object()), make([]byte, 50), 0o600); err != nil {
		t.Fatal(err)
	}
	exact(t, d, path, "a file from elsewhere") // it really counts each time
	if err := d.Capacity("", 851, 1000); !errors.Is(err, ErrCapacity) {
		t.Fatal(err)
	}
	if _, err := d.Recount(t.Context()); err != nil {
		t.Fatal(err)
	}
	if line, err := os.ReadFile(filepath.Join(path, UsageName)); err != nil || len(line) != 0 {
		t.Fatal("a tally was kept without locks", len(line), err)
	}
	d.tally.hold = func(*os.File) error { return refused }
	if err := d.Capacity("", 1, 1000); !errors.Is(err, refused) {
		t.Fatal("trouble with the storage was taken for missing locks", err)
	}
}

// Several processes share one store in every deployment. One of them, here,
// is stopped the hard way in the middle of its work.
func TestProcessesShareOneTally(t *testing.T) {
	if store := os.Getenv("FREIGHTCTL_TALLY_STORE"); store != "" {
		d, err := OpenExisting(store)
		if err != nil {
			t.Fatal(err)
		}
		n, _ := strconv.Atoi(os.Getenv("FREIGHTCTL_TALLY_CHANGES"))
		fmt.Println("ready")
		for i := 0; n == 0 || i < n; i++ {
			in, err := d.reserve(object(), 200, 1<<40)
			if err != nil {
				t.Fatal(err)
			}
			if i%4 == 0 {
				in.discard()
				continue
			}
			body, size, sum := sample(rand.IntN(200))
			if err = errors.Join(in.receive(body, size, sum), in.publish(size, sum)); err != nil {
				t.Fatal(err)
			}
			in.keep()
			if i%2 == 0 {
				if err = d.remove(in.name); err != nil {
					t.Fatal(err)
				}
			}
		}
		return
	}
	d, path := tallyStore(t)
	start := func(changes int) *exec.Cmd {
		t.Helper()
		c := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestProcessesShareOneTally$")
		c.Env = append(os.Environ(), "FREIGHTCTL_TALLY_STORE="+path, "FREIGHTCTL_TALLY_CHANGES="+strconv.Itoa(changes))
		out, err := c.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err = c.Start(); err != nil {
			t.Fatal(err)
		}
		if line, _ := bufio.NewReader(out).ReadString('\n'); line != "ready\n" {
			t.Fatal("the other process did not start:", line)
		}
		return c
	}
	done := []*exec.Cmd{start(150), start(150), start(150)}
	doomed := start(0)
	for _, c := range done {
		if err := c.Wait(); err != nil {
			t.Fatal(err)
		}
	}
	if err := doomed.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = doomed.Wait()
	bytes, objects, err := d.Usage()
	if err != nil {
		t.Fatal("a killed process left the tally locked", err)
	}
	b, o := truth(t, path)
	if bytes < b || objects < o || bytes > b+400 || objects > o+1 {
		t.Fatalf("the tally says %d bytes in %d objects, the directory has %d in %d; one killed process can leave at most one change apart", bytes, objects, b, o)
	}
	if _, err = d.Recount(t.Context()); err != nil {
		t.Fatal(err)
	}
	exact(t, d, path, "a recount")
}
