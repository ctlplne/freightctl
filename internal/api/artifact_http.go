package api

import (
	"io"
	"net/http"
	"time"

	"github.com/ctlplne/freightctl/internal/store"
)

type privateArtifactResponse struct{ http.ResponseWriter }

// ServeContent removes caching metadata from some errors. These responses
// still concern private artifact state,so keep no-store at the actual write.
func (w privateArtifactResponse) WriteHeader(code int) {
	w.Header().Set("Cache-Control", "no-store")
	w.ResponseWriter.WriteHeader(code)
}
func (w privateArtifactResponse) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// artifactReadWindow is the largest read a revision reader admits. Each read
// is its own authority transaction (about a dozen PostgreSQL round trips), so
// the copy size sets how often a download pays for one.
const artifactReadWindow = 256 << 10

// ReadFrom is where http.ServeContent hands over the body copy. Without it the
// copy uses io.Copy's 32 KiB buffer: eight full authority checks for every
// 256 KiB sent. Copying in the reader's own 256 KiB window keeps one check per
// window, which is also the documented revocation bound: access withdrawn
// mid-stream stops the transfer at its next 256 KiB read.
func (w privateArtifactResponse) ReadFrom(src io.Reader) (int64, error) {
	return io.CopyBuffer(struct{ io.Writer }{w.ResponseWriter}, src, make([]byte, artifactReadWindow))
}

func artifactRevisionETag(file *store.File) string {
	return `"freightctl-` + file.ID + `-` + file.SHA256 + `"`
}

// Call only after ordinary authorization,intake and immutable storage checks.
// The ReaderAt rechecks live authority on each bounded read.
func serveArtifactRevision(w http.ResponseWriter, r *http.Request, file *store.File, data io.ReaderAt, disposition string) {
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", disposition)
	w.Header().Set("X-Content-SHA256", file.SHA256)
	w.Header().Set("X-File-Revision-ID", file.ID)
	w.Header().Set("ETag", artifactRevisionETag(file))
	w.Header().Set("Cache-Control", "no-store")
	data = turnReader{ReaderAt: data, ctx: r.Context(), turn: turnOf(r)}
	http.ServeContent(privateArtifactResponse{w}, r, file.ID, time.Time{}, io.NewSectionReader(data, 0, file.Size))
}
