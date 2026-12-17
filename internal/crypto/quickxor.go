package crypto

import (
	"encoding/base64"
	"encoding/binary"
	"hash"
)

// QuickXorHash is the checksum OneDrive for Business and SharePoint keep
// for every file (Microsoft Graph's file.hashes.quickXorHash). It is not a
// cryptographic hash: anyone can make two files with one value. freightctl
// uses it only to recognise the bytes it sent in Microsoft's own terms;
// the SHA-256 of a full read-back is what proves them.
//
// Like a ring of 160 light switches: byte n is flipped onto the ring at
// bit 11*n (mod 160), and at the end the byte count is flipped onto its
// last 8 bytes.
type quickXor struct {
	cells  [3]uint64 // 64 + 64 + 32 bits
	shift  int       // bit position of the next byte, 0..159
	length int64
}

const (
	quickXorWidth = 160
	quickXorShift = 11
	quickXorLast  = 32 // bits used in the last cell
)

// NewQuickXorHash returns a QuickXorHash; Sum gives its 20 raw bytes.
func NewQuickXorHash() hash.Hash { return &quickXor{} }

func (q *quickXor) Write(p []byte) (int, error) {
	for _, b := range p {
		index, offset := q.shift/64, q.shift%64
		bits := 64
		if index == len(q.cells)-1 {
			bits = quickXorLast
		}
		q.cells[index] ^= uint64(b) << offset
		if offset > bits-8 {
			// The byte straddles the end of this cell; its high bits wrap
			// into the next one (the last cell wraps to the first).
			next := (index + 1) % len(q.cells)
			q.cells[next] ^= uint64(b) >> (bits - offset)
			if index == len(q.cells)-1 {
				q.cells[index] &= 1<<quickXorLast - 1
			}
		}
		q.shift = (q.shift + quickXorShift) % quickXorWidth
	}
	q.length += int64(len(p))
	return len(p), nil
}

func (q *quickXor) Sum(in []byte) []byte {
	var out [20]byte
	binary.LittleEndian.PutUint64(out[0:], q.cells[0])
	binary.LittleEndian.PutUint64(out[8:], q.cells[1])
	binary.LittleEndian.PutUint32(out[16:], uint32(q.cells[2]))
	var length [8]byte
	binary.LittleEndian.PutUint64(length[:], uint64(q.length))
	for i, b := range length {
		out[12+i] ^= b
	}
	return append(in, out[:]...)
}

func (q *quickXor) Reset()         { *q = quickXor{} }
func (q *quickXor) Size() int      { return 20 }
func (q *quickXor) BlockSize() int { return 64 }

// QuickXorBase64 is the form Microsoft Graph reports.
func QuickXorBase64(h hash.Hash) string { return base64.StdEncoding.EncodeToString(h.Sum(nil)) }
