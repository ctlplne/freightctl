//go:build integration && (darwin || (linux && smalldisk))

package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
)

// smallDisk is a real filesystem of 24 MiB that the test creates, mounts and
// removes: HFS+ through stock hdiutil on a Mac, ext4 through a loop device on
// Linux. Mounting needs root there, so the Linux form of these tests has a
// build tag of its own (smalldisk) and asks sudo unless it already is root.
func smallDisk(t *testing.T) (mount string) {
	t.Helper()
	base, err := filepath.Abs(filepath.Join("..", "..", ".private"))
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(base, "freightctl-full-disk-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if !t.Failed() {
			os.RemoveAll(dir)
		}
	})
	mount = filepath.Join(dir, "volume")
	run := func(name string, args ...string) {
		t.Helper()
		if output, err := exec.Command(name, args...).CombinedOutput(); err != nil {
			t.Fatalf("%s %v: %v %.300s", name, args[0], err, output)
		}
	}
	if runtime.GOOS == "darwin" {
		image := filepath.Join(dir, "full.dmg")
		run("hdiutil", "create", "-size", "24m", "-fs", "HFS+", "-volname", "freightctl-full", "-layout", "NONE", image)
		run("hdiutil", "attach", "-nobrowse", "-noverify", "-noautoopen", "-mountpoint", mount, image)
		t.Cleanup(func() { _ = exec.Command("hdiutil", "detach", mount, "-force").Run() })
	} else {
		asRoot := func(args ...string) []string {
			if os.Getuid() == 0 {
				return args
			}
			return append([]string{"sudo", "-n"}, args...)
		}
		image := filepath.Join(dir, "full.ext4")
		if err = os.Mkdir(mount, 0o700); err != nil {
			t.Fatal(err)
		}
		// No block is set aside for root, so what statfs calls free is free
		// for freightctl; the top folder belongs to whoever runs the test.
		run("mkfs.ext4", "-q", "-m", "0", "-E", fmt.Sprintf("root_owner=%d:%d", os.Getuid(), os.Getgid()), image, "24m")
		attach := asRoot("mount", "-t", "ext4", "-o", "loop,nosuid,nodev,noexec", image, mount)
		run(attach[0], attach[1:]...)
		detach := asRoot("umount", mount)
		t.Cleanup(func() {
			// The folder is kept if the disk would not leave it.
			if output, err := exec.Command(detach[0], detach[1:]...).CombinedOutput(); err != nil {
				t.Errorf("unmount the small disk: %v %.300s", err, output)
			}
		})
	}
	return mount
}

// fill leaves about 3 MiB of the disk free. Think of a warehouse with almost
// no empty shelf. Removing the filler gives the space back.
func fill(t *testing.T, mount string) (filler string) {
	t.Helper()
	var fsStat syscall.Statfs_t
	if err := syscall.Statfs(mount, &fsStat); err != nil {
		t.Fatal(err)
	}
	free := int64(fsStat.Bavail) * int64(fsStat.Bsize)
	filler = filepath.Join(mount, "filler.bin")
	if err := os.WriteFile(filler, make([]byte, free-3<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	return filler
}

// TestFullCustodyDiskRefusesHonestlyAndResumesAfterSpaceReturns puts custody
// storage on a small disk that is almost full.
//
//  1. A resumable HTTPS upload of 6 MiB in 1 MiB chunks confirms what fits,
//     then meets the full disk: 507 storage_full. The upload keeps its
//     confirmed position, and nothing is published.
//  2. A single-request upload of 4 MiB is refused the same way, and nothing
//     is published.
//  3. After an administrator frees space (the filler is removed), the same
//     upload resumes from its confirmed position and completes, and the
//     published file is exactly the original bytes.
func TestFullCustodyDiskRefusesHonestlyAndResumesAfterSpaceReturns(t *testing.T) {
	service, scope, credential, server := browserAPI(t, time.Minute)
	mount := smallDisk(t)
	disk, err := custody.Open(filepath.Join(mount, "custody"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { disk.Close() })
	service.Disk, service.MaxFile, service.MaxStored = disk, 32<<20, 256<<20

	filler := fill(t, mount)

	prefix := server.URL + "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	call := func(method, target, key string, body []byte, header map[string]string) (int, []byte) {
		t.Helper()
		r, _ := http.NewRequest(method, target, bytes.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+string(credential.Bytes))
		if key != "" {
			r.Header.Set("Idempotency-Key", key)
		}
		for k, v := range header {
			r.Header.Set(k, v)
		}
		resp, err := server.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
		return resp.StatusCode, b
	}
	code := func(b []byte) string {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(b, &e)
		return e.Error
	}
	type upload struct {
		ID        string `json:"id"`
		State     string `json:"state"`
		Committed int64  `json:"committed_offset"`
	}
	decode := func(b []byte) upload {
		t.Helper()
		// Commands answer {"upload": ...}; the status read answers the
		// upload itself.
		var r struct {
			Upload *upload `json:"upload"`
		}
		var direct upload
		if err := json.Unmarshal(b, &r); err != nil || json.Unmarshal(b, &direct) != nil {
			t.Fatalf("upload result: %v %.200s", err, b)
		}
		if r.Upload != nil {
			return *r.Upload
		}
		return direct
	}
	published := func(path string) int {
		t.Helper()
		status, _ := call(http.MethodGet, prefix+"/namespace/stat?path="+url.QueryEscape(path), "", nil, nil)
		return status
	}

	// 1. A resumable upload meets the full disk.
	data := make([]byte, 6<<20)
	secure.FillRandom(data)
	raw, _ := json.Marshal(map[string]any{"path": "/settlement.bin", "expected_size": len(data), "expected_sha256": secure.Digest(data)})
	status, b := call(http.MethodPost, prefix+"/uploads", "full-create", raw, map[string]string{"Content-Type": "application/json"})
	if status/100 != 2 {
		t.Fatalf("create upload: %d %.200s", status, b)
	}
	u := decode(b)
	const chunk = 1 << 20
	sendFrom := func(label string, u upload) (upload, int, []byte) {
		t.Helper()
		for u.Committed < int64(len(data)) {
			end := min(u.Committed+chunk, int64(len(data)))
			piece := data[u.Committed:end]
			status, b := call(http.MethodPatch, prefix+"/uploads/"+u.ID, label+"-"+strconv.FormatInt(u.Committed, 10), piece, map[string]string{
				"Upload-Offset": strconv.FormatInt(u.Committed, 10), "X-File-Size": strconv.Itoa(len(piece)), "X-Content-SHA256": secure.Digest(piece)})
			if status/100 != 2 {
				return u, status, b
			}
			u = decode(b)
		}
		return u, 200, nil
	}
	u, status, b = sendFrom("full", u)
	if status != http.StatusInsufficientStorage || code(b) != "storage_full" {
		t.Fatalf("a chunk on the full disk: %d %q, want 507 storage_full", status, code(b))
	}
	if u.Committed < chunk || u.Committed >= int64(len(data)) {
		t.Fatalf("confirmed %d bytes before the disk filled", u.Committed)
	}
	status, b = call(http.MethodGet, prefix+"/uploads/"+u.ID, "", nil, nil)
	if after := decode(b); status != 200 || after.State != "open" || after.Committed != u.Committed {
		t.Fatalf("after the full disk the upload is %d %+v, want open at %d", status, after, u.Committed)
	}
	if published("/settlement.bin") != http.StatusNotFound {
		t.Fatal("a partial upload was published")
	}

	// 2. A single-request upload is refused the same way.
	whole := make([]byte, 4<<20)
	secure.FillRandom(whole)
	status, b = call(http.MethodPut, prefix+"/namespace/file?path="+url.QueryEscape("/whole.bin"), "full-whole", whole, map[string]string{
		"X-File-Size": strconv.Itoa(len(whole)), "X-Content-SHA256": secure.Digest(whole), "Content-Type": "application/octet-stream"})
	if status != http.StatusInsufficientStorage || code(b) != "storage_full" {
		t.Fatalf("a whole file on the full disk: %d %q, want 507 storage_full", status, code(b))
	}
	if published("/whole.bin") != http.StatusNotFound {
		t.Fatal("a refused whole file was published")
	}

	// 3. Space returns; the same upload resumes from its confirmed position.
	if err = os.Remove(filler); err != nil {
		t.Fatal(err)
	}
	resumedFrom := u.Committed
	u, status, b = sendFrom("after-space", u)
	if status != 200 {
		t.Fatalf("resume after space returned: %d %.200s", status, b)
	}
	status, b = call(http.MethodPost, prefix+"/uploads/"+u.ID+"/complete", "full-complete", nil, nil)
	if done := decode(b); status/100 != 2 || done.State != "completed" {
		t.Fatalf("complete: %d %+v", status, done)
	}
	status, got := call(http.MethodGet, prefix+"/namespace/file?path="+url.QueryEscape("/settlement.bin"), "", nil, nil)
	if status != 200 || !bytes.Equal(got, data) {
		t.Fatalf("the published file after resuming: %d, %d bytes", status, len(got))
	}
	var events int
	tx, err := service.DB.Begin(t.Context(), scope)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Tx.Rollback(t.Context())
	if err = tx.Tx.QueryRow(t.Context(), `SELECT count(*) FROM events WHERE resource_id=$1 AND kind='UploadCheckpointed'`, u.ID).Scan(&events); err != nil {
		t.Fatal(err)
	}
	if want := (len(data) + chunk - 1) / chunk; events != want {
		t.Fatalf("%d checkpoints, want %d (no chunk repeated or lost)", events, want)
	}
	t.Logf("full disk at %d of %d bytes; 507 storage_full for a chunk and a whole file; resumed from %d after space returned; %d checkpoints", resumedFrom, len(data), resumedFrom, events)
}
