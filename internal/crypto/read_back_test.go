package crypto

import (
	"bytes"
	"errors"
	"io"
	"testing"
	"testing/iotest"
)

func TestReadBackTakesTheExactFileOnly(t *testing.T) {
	data := bytes.Repeat([]byte("0123456789"), 10000)
	digest, failed, gone := Digest(data), errors.New("another file"), errors.New("the lease is gone")
	fine := func() error { return nil }
	if err := readBack(iotest.HalfReader(bytes.NewReader(data)), int64(len(data)), digest, fine, failed); err != nil {
		t.Fatal(err)
	}
	if err := readBack(bytes.NewReader(nil), 0, Digest(nil), fine, failed); err != nil {
		t.Fatal("an empty file", err)
	}
	for name, body := range map[string][]byte{"shorter": data[:len(data)-1], "longer": append(bytes.Clone(data), 'x'), "other bytes": append([]byte("x"), data[1:]...), "nothing": nil} {
		if err := readBack(bytes.NewReader(body), int64(len(data)), digest, fine, failed); !errors.Is(err, failed) {
			t.Error(name, err)
		}
	}
	if err := readBack(io.MultiReader(bytes.NewReader(data[:50]), iotest.ErrReader(io.ErrClosedPipe)), int64(len(data)), digest, fine, failed); !errors.Is(err, failed) || !errors.Is(err, io.ErrClosedPipe) {
		t.Error("a line that breaks", err)
	}
	// The first answer is no, and the last one is, too.
	if err := readBack(bytes.NewReader(data), int64(len(data)), digest, func() error { return gone }, failed); err != gone {
		t.Error("refused while it reads", err)
	}
	asked := 0
	last := func() error {
		if asked++; asked > 1 {
			return gone
		}
		return nil
	}
	if err := readBack(bytes.NewReader(data[:10]), 10, Digest(data[:10]), last, failed); err != gone || asked != 2 {
		t.Error("refused when it has everything", err, asked)
	}
}
