//go:build integration && sharebrowser && (linux || darwin)

package api

import (
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

// Cut the first attachment after 1 MiB on the real HTTPS connection.
// The browser still sees the full Content-Length. Its download manager
// must request the rest itself, without help from the test or page.
type cutGuestBody struct {
	http.ResponseWriter
	left int
}

func (w *cutGuestBody) Write(data []byte) (int, error) {
	if len(data) > w.left {
		data = data[:w.left]
	}
	n, err := w.ResponseWriter.Write(data)
	w.left -= n
	if w.left == 0 && err == nil {
		err = io.ErrClosedPipe
	}
	return n, err
}

func cutFirstGuestDownload(t *testing.T, next http.Handler) http.Handler {
	var cut atomic.Bool
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" && strings.HasPrefix(r.URL.Path, "/v1/shared/") && strings.Contains(r.URL.Path, "/retrievals/") {
			t.Logf("browser GET Range %q, If-Range present %t, cookies %d", r.Header.Get("Range"), r.Header.Get("If-Range") != "", len(r.Cookies()))
			if cut.CompareAndSwap(false, true) {
				w = &cutGuestBody{ResponseWriter: w, left: 1 << 20}
			}
		}
		next.ServeHTTP(w, r)
	})
}
