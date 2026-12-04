//go:build integration && (as1peer || as3peer)

package api

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net"
	"strings"
	"sync"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

// Helpers shared by the AS1 and AS3 sending journeys, whose partner systems
// are stock OpenSSL.

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

type lockedWriter struct {
	b  *bytes.Buffer
	mu *sync.Mutex
}

func (w lockedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.Write(p)
}

func sha256Base64(b []byte) string {
	sum, _ := hex.DecodeString(secure.Digest(b))
	return base64.StdEncoding.EncodeToString(sum)
}

// decodeEntity returns the file inside our signed MIME entity.
func decodeEntity(t *testing.T, entity []byte) []byte {
	t.Helper()
	r := bufio.NewReader(bytes.NewReader(entity))
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			t.Fatal("entity without a body")
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}
	rest, _ := io.ReadAll(r)
	out, err := base64.StdEncoding.DecodeString(strings.NewReplacer("\r", "", "\n", "").Replace(string(rest)))
	if err != nil {
		t.Fatal(err)
	}
	return out
}
