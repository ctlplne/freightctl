//go:build integration

package api

import (
	"os"
	"os/exec"
	"testing"
	"time"
)

// cutCurl starts a download and cuts its line once this many bytes are in
// the file. It counts bytes, not seconds, so a busy or a fast machine cuts at
// the same place. The server has sent more by then: what was on its way.
func cutCurl(t *testing.T, cmd *exec.Cmd, output string, received int64) {
	t.Helper()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	ended := make(chan error, 1)
	go func() { ended <- cmd.Wait() }()
	for deadline := time.Now().Add(80 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if st, err := os.Stat(output); err == nil && st.Size() >= received {
			break
		}
		select {
		case err := <-ended:
			t.Fatal("the download ended before it was cut:", err)
		default:
		}
		if time.Now().After(deadline) {
			_ = cmd.Process.Kill()
			t.Fatal("too few bytes arrived to cut the download")
		}
	}
	_ = cmd.Process.Kill()
	<-ended
}
