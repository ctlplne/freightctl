package sftpd

import (
	"context"
	"encoding/binary"
	"io"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pkg/sftp"
)

// lateStream is an SSH channel whose writes take a while, so that a session
// can end in the middle of one. It counts the writes that go on, or begin,
// after the session said it was over: by then the SSH side closes the
// channel, and nothing may use it any more.
type lateStream struct {
	requests       io.Reader
	started        chan struct{}
	writing, begun atomic.Int32
}

func (s *lateStream) Read(p []byte) (int, error) { return s.requests.Read(p) }
func (s *lateStream) Close() error               { return nil }
func (s *lateStream) Write(p []byte) (int, error) {
	s.begun.Add(1)
	s.writing.Add(1)
	defer s.writing.Add(-1)
	select {
	case s.started <- struct{}{}:
	default:
	}
	time.Sleep(200 * time.Millisecond)
	return len(p), nil
}

// cutOff ends the session from inside a request, as a withdrawn right does.
type cutOff struct{ frames *frameStream }

func (c cutOff) cut() error {
	_ = c.frames.Close()
	return os.ErrPermission
}
func (c cutOff) Fileread(*sftp.Request) (io.ReaderAt, error)   { return nil, c.cut() }
func (c cutOff) Filewrite(*sftp.Request) (io.WriterAt, error)  { return nil, c.cut() }
func (c cutOff) Filecmd(*sftp.Request) error                   { return c.cut() }
func (c cutOff) Filelist(*sftp.Request) (sftp.ListerAt, error) { return nil, c.cut() }

// TestNothingIsWrittenAfterTheSessionEnds: a request ends the session, and
// the reply to it is still on its way out when the library is done serving.
// Whether that reply begins before or after is up to the scheduler, so the
// test also sends one itself that certainly comes too late.
func TestNothingIsWrittenAfterTheSessionEnds(t *testing.T) {
	stat := []byte{0, 0, 0, 0, 17, 0, 0, 0, 1, 0, 0, 0, 2, '/', 'a'}
	binary.BigEndian.PutUint32(stat, uint32(len(stat)-4))
	stream := &lateStream{requests: &oneRequest{bytes: stat}, started: make(chan struct{}, 1)}
	view := &borrowedStream{ReadWriteCloser: stream}
	framed := newFrameStream(context.Background(), view)
	done := make(chan error, 1)
	go func() { done <- serveFrames(framed, view, cutOff{framed}) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the session did not end")
	}
	writing, begun := stream.writing.Load(), stream.begun.Load()
	time.Sleep(300 * time.Millisecond)
	if later := stream.begun.Load(); writing != 0 || later != begun {
		t.Fatalf("%d writes went on and %d began after the session had ended", writing, later-begun)
	}
	if n, err := framed.Write([]byte{0, 0, 0, 1, 101}); n != 0 || err == nil || stream.begun.Load() != begun {
		t.Fatal("a session that has ended still takes a reply", n, err)
	}
}

// oneRequest is a client that asks once and then waits for its answer.
type oneRequest struct{ bytes []byte }

func (r *oneRequest) Read(p []byte) (int, error) {
	if len(r.bytes) == 0 {
		select {}
	}
	n := copy(p, r.bytes)
	r.bytes = r.bytes[n:]
	return n, nil
}
