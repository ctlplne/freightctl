package as2recv

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/admission"
)

// A message holds the memory of the bytes that have arrived and waits for
// its turn to be checked; what does not fit is told to come back, and
// everything is given back at the end.
func TestMessagesArriveBesideEachOther(t *testing.T) {
	a := newArrivals(100)
	receive := func(body io.Reader, length int64) (func(), error) {
		r := httptest.NewRequest(http.MethodPost, "/as2", body)
		r.ContentLength = length
		got, done, err := a.receive(httptest.NewRecorder(), r, 80)
		if err == nil && int64(len(got)) != length {
			t.Fatal("received", len(got))
		}
		return done, err
	}
	// A slow message, announced as large, has sent little so far.
	reader, writer := io.Pipe()
	type outcome struct {
		done func()
		err  error
	}
	slow := make(chan outcome, 1)
	go func() {
		done, err := receive(reader, 60)
		slow <- outcome{done, err}
	}()
	if _, err := writer.Write(make([]byte, 10)); err != nil {
		t.Fatal(err)
	}
	quick, err := receive(bytes.NewReader(make([]byte, 70)), 70)
	if err != nil {
		t.Fatal("a message beside a slow one:", err)
	}
	if _, err := receive(bytes.NewReader(make([]byte, 70)), 70); !errors.Is(err, errBusy) {
		t.Fatal("more messages than fit in the memory:", err)
	}
	if _, err := receive(bytes.NewReader(make([]byte, 81)), 81); err == nil {
		t.Fatal("a message beyond the limit was received")
	}
	quick()
	if _, err := writer.Write(make([]byte, 50)); err != nil {
		t.Fatal(err)
	}
	writer.Close()
	x := <-slow
	if x.err != nil {
		t.Fatal("the slow message, once complete:", x.err)
	}
	x.done()

	// Only a few are checked at once; the next waits for its turn.
	var done []func()
	for range messagesAtWork {
		d, err := receive(bytes.NewReader(make([]byte, 5)), 5)
		if err != nil {
			t.Fatal(err)
		}
		done = append(done, d)
	}
	next := make(chan error, 1)
	go func() {
		d, err := receive(bytes.NewReader(make([]byte, 5)), 5)
		if err == nil {
			d()
		}
		next <- err
	}()
	select {
	case err := <-next:
		t.Fatal("one more was checked at the same time:", err)
	case <-time.After(100 * time.Millisecond):
	}
	for _, d := range done {
		d()
	}
	if err := <-next; err != nil {
		t.Fatal("the one that waited:", err)
	}
	if a.door.Inside() != 0 || len(a.work) != 0 || a.memory.Hold().Take(100) != nil {
		t.Fatal("something was not given back:", a.door.Inside(), len(a.work))
	}
	for _, busy := range []error{errBusy, admission.ErrMemory} {
		w := httptest.NewRecorder()
		refuseBody(w, busy, "busy", "too large", "incomplete")
		if errors.Is(busy, errBusy) != (w.Code == http.StatusServiceUnavailable && w.Header().Get("Retry-After") != "") {
			t.Fatal(busy, w.Code)
		}
	}
}
