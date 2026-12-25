package delivery

import (
	"bytes"
	"errors"
	"io"
	"testing"
	"testing/iotest"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

// A small file has a minute and a half, as before. A large one has the time
// that it needs three times over at a quarter of a megabit.
func TestALargeFileHasMoreTime(t *testing.T) {
	for size, want := range map[int64]time.Duration{0: 90 * time.Second, 10 << 10: 90 * time.Second, 64 << 20: 90*time.Second + 6144*time.Second, 1 << 30: 90*time.Second + 98304*time.Second} {
		if got := AttemptLimit(size); got != want {
			t.Errorf("%d bytes have %s", size, got)
		}
	}
	if (&Service{}).limit(1<<20) != AttemptLimit(1<<20) || (&Service{Limit: func(int64) time.Duration { return time.Second }}).limit(1<<20) != time.Second {
		t.Error("a service's own limit")
	}
}

func TestWhatGoesOutIsTheFileAndNothingElse(t *testing.T) {
	data := bytes.Repeat([]byte("0123456789"), 10000)
	fine := func() error { return nil }
	out := &outgoing{from: iotest.HalfReader(bytes.NewReader(data)), left: int64(len(data)), hash: secure.NewDigest(), glance: fine}
	got, err := io.ReadAll(out)
	if err != nil || !bytes.Equal(got, data) || out.refused != nil || out.broken != nil || out.left != 0 {
		t.Fatal(len(got), err, out.refused, out.broken)
	}
	// Longer than was approved: the rest is never read.
	out = &outgoing{from: bytes.NewReader(append(bytes.Clone(data), "more"...)), left: int64(len(data)), hash: secure.NewDigest(), glance: fine}
	if got, err = io.ReadAll(out); err != nil || !bytes.Equal(got, data) {
		t.Fatal("a source that grew", len(got), err)
	}
	// Shorter: that is this side's fault, not the partner's.
	out = &outgoing{from: bytes.NewReader(data[:500]), left: int64(len(data)), hash: secure.NewDigest(), glance: fine}
	if _, err = io.ReadAll(out); !errors.Is(err, io.ErrUnexpectedEOF) || !errors.Is(out.broken, io.ErrUnexpectedEOF) {
		t.Fatal("a source that shrank", err)
	}
	gone := errors.New("the lease is gone")
	out = &outgoing{from: bytes.NewReader(data), left: int64(len(data)), hash: secure.NewDigest(), glance: func() error { return gone }}
	if n, err := out.Read(make([]byte, 10)); n != 0 || err != gone || out.refused != gone || out.broken != nil {
		t.Fatal("after a refusal", n, err)
	}
}

func TestWhatComesInIsNoByteTooMany(t *testing.T) {
	var kept bytes.Buffer
	in := &incoming{to: &kept, left: 5, hash: secure.NewDigest(), glance: func() error { return nil }}
	if n, err := in.Write([]byte("abc")); n != 3 || err != nil {
		t.Fatal(n, err)
	}
	if n, err := in.Write([]byte("def")); n != 0 || err != ErrRemoteGrew || kept.String() != "abc" || in.left != 2 {
		t.Fatal("one byte too many", n, err, kept.String())
	}
	full := errors.New("no room")
	in = &incoming{to: iotest.TruncateWriter(&kept, 0), left: 5, hash: secure.NewDigest(), glance: func() error { return full }}
	if _, err := in.Write([]byte("abc")); err != full {
		t.Fatal(err)
	}
	hungUp := 0
	if err := orHangUp(func() error { return full }, func() { hungUp++ })(); err != full || hungUp != 1 || orHangUp(func() error { return nil }, func() { hungUp++ })() != nil || hungUp != 1 {
		t.Fatal("whether it hangs up", err, hungUp)
	}
}
