package delivery

import (
	"errors"
	"hash"
	"io"
	"time"
)

// slowestLine is the slowest line, in bytes a second, over which a large file
// still gets through: a quarter of a megabit.
const slowestLine = 32 << 10

// AttemptLimit is how long one attempt may last. A file crosses the line up to
// three times: it is sent, and read back under its temporary and its final
// name. So a large file has the time that a slow line needs for it, and a
// partner whose server only trickles cannot keep a sending place for good. One
// that says nothing at all is given up much sooner.
func AttemptLimit(size int64) time.Duration {
	return 90*time.Second + time.Duration(3*size/slowestLine)*time.Second
}

func (s *Service) limit(size int64) time.Duration {
	if s.Limit != nil {
		return s.Limit(size)
	}
	return AttemptLimit(size)
}

// orHangUp ends the connection when check refuses, so that nobody waits for
// the pieces that are still under way.
func orHangUp(check func() error, hangUp func()) func() error {
	return func() error {
		err := check()
		if err != nil {
			hangUp()
		}
		return err
	}
}

// outgoing gives out the file that is sent and keeps the digest of what it
// gave out. It remembers what went wrong on this side; the SFTP library would
// report it as an error of its own.
type outgoing struct {
	from    io.Reader
	left    int64
	hash    hash.Hash
	glance  func() error
	refused error // the lease or an authority is gone
	broken  error // the source could not be read to its end
}

func (o *outgoing) Read(p []byte) (int, error) {
	if o.left == 0 {
		return 0, io.EOF
	}
	if o.refused = o.glance(); o.refused != nil {
		return 0, o.refused
	}
	n, err := o.from.Read(p[:min(int64(len(p)), o.left)])
	o.hash.Write(p[:n])
	o.left -= int64(n)
	if err == io.EOF {
		err = nil
		if n == 0 {
			err = io.ErrUnexpectedEOF
		}
	}
	o.broken = err
	return n, err
}

// incoming takes a file that a partner's server hands out: no byte more than
// was agreed, and with its digest. to, if set, gets the bytes.
type incoming struct {
	to     io.Writer
	left   int64
	hash   hash.Hash
	glance func() error
}

// ErrRemoteGrew says that a partner's file is longer than was agreed.
var ErrRemoteGrew = errors.New("remote file extended")

func (i *incoming) Write(p []byte) (int, error) {
	if err := i.glance(); err != nil {
		return 0, err
	}
	if int64(len(p)) > i.left {
		return 0, ErrRemoteGrew
	}
	if i.to != nil {
		n, err := i.to.Write(p)
		if err == nil && n != len(p) {
			err = io.ErrShortWrite
		}
		if err != nil {
			return n, err
		}
	}
	i.hash.Write(p)
	i.left -= int64(len(p))
	return len(p), nil
}
