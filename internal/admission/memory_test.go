package admission

import (
	"bytes"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// A message holds what has arrived of it and nothing more; what does not fit
// is sent away at once and leaves its part to the others.
func TestAMessageHoldsWhatHasArrived(t *testing.T) {
	m := NewMemory(100)
	slow, quick := m.Hold(), m.Hold()
	if slow.Take(10) != nil || quick.Take(80) != nil {
		t.Fatal("there was room for both")
	}
	if err := slow.Take(11); !errors.Is(err, ErrMemory) {
		t.Fatal("more memory than there is:", err)
	}
	if slow.Take(10) != nil || m.free != 0 {
		t.Fatal("a refusal took something:", m.free)
	}
	quick.Release()
	quick.Release()
	if m.free != 80 {
		t.Fatal("given back once:", m.free)
	}
	data := bytes.Repeat([]byte("x"), 80)
	third := m.Hold()
	if got, err := io.ReadAll(third.Reader(bytes.NewReader(data))); err != nil || !bytes.Equal(got, data) || m.free != 0 {
		t.Fatal("a message read whole:", len(got), err, m.free)
	}
	if _, err := io.ReadAll(m.Hold().Reader(bytes.NewReader(data[:1]))); !errors.Is(err, ErrMemory) {
		t.Fatal("a message without room was read:", err)
	}
	var free *Held
	if free.Take(1<<30) != nil {
		t.Fatal("a message without a limit was refused")
	}
	free.Release()
	slow.Release()
	third.Release()
	if m.free != 100 {
		t.Fatal("left behind:", m.free)
	}
}

func TestManyMessagesShareTheMemory(t *testing.T) {
	m := NewMemory(1000)
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			h := m.Hold()
			defer h.Release()
			for range 40 {
				if h.Take(3) != nil {
					return
				}
			}
		})
	}
	wg.Wait()
	if m.free != 1000 {
		t.Fatal("left behind:", m.free)
	}
}

// Whoever has not said who they are in time is gone; whoever has, stays.
func TestSignInHasItsTime(t *testing.T) {
	stranger, theirs := net.Pipe()
	defer theirs.Close()
	SignIn(stranger, 20*time.Millisecond)
	_ = theirs.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := theirs.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatal("a stranger stayed:", err)
	}
	known, theirs := net.Pipe()
	defer theirs.Close()
	SignIn(known, 20*time.Millisecond)()
	time.Sleep(60 * time.Millisecond)
	go func() { _, _ = known.Write([]byte("x")) }()
	if _, err := theirs.Read(make([]byte, 1)); err != nil {
		t.Fatal("somebody who signed in was sent away:", err)
	}
	known.Close()
}
