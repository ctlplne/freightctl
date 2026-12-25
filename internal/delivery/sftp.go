package delivery

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/pkg/sftp"
)

// underWay is how many pieces of 32 KiB may be on their way at once, sent and
// asked for in the order of the file, as the stock sftp program does. Waiting
// for the answer to each piece would make the distance to a partner the limit:
// at a tenth of a second there and back, 320 KiB a second on any line. It also
// bounds the memory that answers can take.
const underWay = 64

// packetStream bounds server-controlled packet lengths before the SFTP library
// allocates its packet.
type packetStream struct {
	io.ReadWriteCloser
	header    [4]byte
	pending   []byte
	remaining uint32
}

func (s *packetStream) Read(p []byte) (int, error) {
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
			return 0, errors.New("receiver packet exceeds budget")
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

// OpenSFTP opens a session on a partner's server with the pinned host key and
// the one approved client key. It ends with ctx.
func OpenSFTP(ctx context.Context, d secure.SSHDestination) (*sftp.Client, io.Closer, error) {
	stream, err := secure.DialSFTP(ctx, d)
	if err != nil {
		return nil, nil, err
	}
	client, err := sftp.NewClientPipe(&packetStream{ReadWriteCloser: stream}, stream, sftp.MaxPacket(32<<10), sftp.MaxConcurrentRequestsPerFile(underWay), sftp.UseConcurrentReads(true), sftp.UseConcurrentWrites(true), sftp.UseFstat(true))
	if err != nil {
		stream.Close()
		return nil, nil, err
	}
	return client, stream, nil
}

// ReadExactly reads a remote file that has to have this size, and returns its
// SHA-256. to, if not nil, gets the bytes in their order, none too many. check
// may refuse before each piece; then the session is over.
func ReadExactly(session io.Closer, f *sftp.File, size int64, to io.Writer, check func() error) (string, error) {
	got := &incoming{to: to, left: size, hash: secure.NewDigest(), glance: orHangUp(check, func() { session.Close() })}
	if _, err := f.WriteTo(got); err != nil {
		return "", err
	}
	if got.left != 0 {
		return "", io.ErrUnexpectedEOF
	}
	return fmt.Sprintf("%x", got.hash.Sum(nil)), nil
}
