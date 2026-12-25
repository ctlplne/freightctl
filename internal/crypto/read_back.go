package crypto

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"

	"github.com/ctlplne/freightctl/internal/pace"
)

// readBack reads what an object store hands out for a delivered file, and says
// nil only if it is exactly the file: this size, this SHA-256 and not one byte
// more. Anything else is failed. It asks check sparingly while it reads, and
// once more when it has everything.
func readBack(body io.Reader, size int64, digest string, check func() error, failed error) error {
	hash, glance := sha256.New(), pace.Sparingly(check)
	buffer := make([]byte, 32<<10)
	for copied := int64(0); copied < size; {
		n, err := io.ReadFull(body, buffer[:min(int64(len(buffer)), size-copied)])
		if err != nil {
			return errors.Join(failed, err)
		}
		hash.Write(buffer[:n])
		copied += int64(n)
		if err = glance(); err != nil {
			return err
		}
	}
	var extra [1]byte
	if n, err := body.Read(extra[:]); n != 0 || err != io.EOF || hex.EncodeToString(hash.Sum(nil)) != digest {
		return failed
	}
	return check()
}
