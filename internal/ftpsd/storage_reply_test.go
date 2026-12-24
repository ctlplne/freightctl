package ftpsd

import (
	"errors"
	"fmt"
	"testing"

	"github.com/ctlplne/freightctl/internal/custody"
)

// A partner's FTP client sees RFC 959's storage replies: 452 when the
// server's disk is full (it may retry once space is freed) and 552 when
// freightctl's configured quota is used up. Wrapped errors keep their reply.
func TestStorageRefusalsAnswerTheRFC959Replies(t *testing.T) {
	type coded interface{ FTPReplyCode() int }
	for name, c := range map[string]struct {
		err  error
		code int
	}{
		"full disk":          {fmt.Errorf("%w (write object: no space left on device)", custody.ErrStorageFull), 452},
		"configured quota":   {custody.ErrCapacity, 552},
		"one file too large": {custody.ErrFileLimit, 552},
		"wrapped full disk":  {fmt.Errorf("stage: %w", fmt.Errorf("%w (x)", custody.ErrStorageFull)), 452},
	} {
		var reply coded
		if err := publicError(c.err); !errors.As(err, &reply) || reply.FTPReplyCode() != c.code {
			t.Fatalf("%s: %v", name, err)
		}
	}
	var reply coded
	if errors.As(publicError(errors.New("other")), &reply) {
		t.Fatal("an unrelated failure chose a storage reply")
	}
}
