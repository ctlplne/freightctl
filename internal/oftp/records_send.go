package oftp

import (
	"bufio"
	"errors"
	"fmt"
	"io"
)

// recordStream turns a record file as freightctl keeps it into DATA
// buffers whose subrecords end each record with the end-of-record flag
// (RFC 5024 §6.5): fixed records (F) stored back to back, all of the
// announced length; variable records (V) each stored behind a 2-octet
// big-endian length, at most the announced maximum. Like reading a ledger
// out line by line and saying "next line" after each.
type recordStream struct {
	r        *bufio.Reader
	format   byte
	length   int64 // F: every record's length; V: the longest allowed
	left     int64 // octets left in the current record
	open     bool  // inside a record
	done     bool
	records  int64
	units    int64 // record data octets sent (lengths not counted)
	maxUnits int64
}

var errRecords = errors.New("the record file does not match its announced format")

func newRecordStream(r io.Reader, format byte, length, maxUnits int64) *recordStream {
	return &recordStream{r: bufio.NewReaderSize(r, 64<<10), format: format, length: length, maxUnits: maxUnits}
}

// next starts the next record; done at a clean end of file.
func (s *recordStream) next() error {
	switch s.format {
	case 'F':
		if _, err := s.r.Peek(1); errors.Is(err, io.EOF) {
			s.done = true
			return nil
		} else if err != nil {
			return err
		}
		s.left = s.length
	case 'V':
		var h [2]byte
		n, err := io.ReadFull(s.r, h[:])
		if n == 0 && errors.Is(err, io.EOF) {
			s.done = true
			return nil
		}
		if err != nil {
			return errRecords // a cut length
		}
		s.left = int64(h[0])<<8 | int64(h[1])
		if s.left > s.length {
			return errRecords
		}
	}
	s.open = true
	s.records++
	return nil
}

// buffer fills one DATA buffer of at most size octets; a buffer of just
// the command octet means the file has ended.
func (s *recordStream) buffer(size int) ([]byte, error) {
	b := []byte{CmdDATA}
	for !s.done && len(b) < size {
		if !s.open {
			if err := s.next(); err != nil {
				return nil, err
			}
			if s.done {
				break
			}
		}
		n := min(63, s.left, int64(size-len(b)-1))
		if n == 0 && s.left > 0 {
			break // no room left in this buffer
		}
		h := byte(n)
		chunk := make([]byte, n)
		if _, err := io.ReadFull(s.r, chunk); err != nil {
			return nil, errRecords // the last record is cut short
		}
		if s.left -= n; s.left == 0 {
			h |= 0x80
			s.open = false
		}
		if s.units += n; s.units > s.maxUnits {
			return nil, fmt.Errorf("%w: more record octets than announced", errRecords)
		}
		b = append(append(b, h), chunk...)
	}
	return b, nil
}

// MeasureRecords reads a record file as freightctl keeps it and returns
// its records and record data octets, or an error when it does not match
// the format: F must be whole records of length, V a sequence of lengths
// and records none longer than length. When data is set it receives the
// record data alone (no lengths): the transmitted virtual file whose hash
// a signed EERP carries.
func MeasureRecords(r io.Reader, format byte, length int64, data io.Writer) (records, units int64, err error) {
	if format != 'F' && format != 'V' || length < 1 || length > 65535 {
		return 0, 0, errRecords
	}
	s := newRecordStream(r, format, length, 1<<62)
	for {
		b, err := s.buffer(MaxExchangeBuffer)
		if err != nil {
			return 0, 0, err
		}
		if len(b) == 1 {
			return s.records, s.units, nil
		}
		if data != nil {
			for rest := b[1:]; len(rest) > 0; {
				n := int(rest[0] & 0x3f)
				data.Write(rest[1 : 1+n])
				rest = rest[1+n:]
			}
		}
	}
}
