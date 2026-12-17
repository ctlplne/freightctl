package custody

import (
	"bufio"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// ErrSoftMount refuses custody storage on an NFS soft mount. A soft mount
// gives up on a slow server and reports an I/O error, and Linux may then
// drop the unwritten pages: a later fsync on another descriptor can report
// success for bytes the server never stored. freightctl only acknowledges
// bytes it has synced, so the storage must be mounted hard (the default).
var ErrSoftMount = errors.New("custody storage is on an NFS soft mount; remount it hard (the default) so a slow server delays writes instead of losing them")

// ErrNFSv3Mount refuses custody storage on NFSv3. Over NFSv3 a server can
// keep a replaced or emptied directory alive behind the handle freightctl
// holds and go on answering reads from it (observed with NFS-Ganesha 6.5,
// F767): freightctl would not notice that its storage was replaced until it
// next writes. NFSv4 reports the stale handle.
var ErrNFSv3Mount = errors.New("custody storage is on an NFSv3 mount, where a replaced storage directory can go unnoticed; mount it with NFSv4 (vers=4.0 or later)")

const mountInfo = "/proc/self/mountinfo"

func checkMount(path string) error {
	data, err := os.ReadFile(mountInfo)
	if err != nil {
		return errors.Join(errors.New("cannot read the mount table to check custody storage"), err)
	}
	resolved, err := filepath.Abs(path)
	if err == nil {
		resolved, err = filepath.EvalSymlinks(resolved)
	}
	if err != nil {
		return err
	}
	return checkMountInfo(string(data), resolved)
}

// checkMountInfo finds the mount that holds path (the longest mount point
// that contains it) and refuses an NFS mount with soft or softerr, or of
// NFS version 3.
func checkMountInfo(table, path string) error {
	best, fstype, options := -1, "", ""
	lines := bufio.NewScanner(strings.NewReader(table))
	lines.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for lines.Scan() {
		before, after, ok := strings.Cut(lines.Text(), " - ")
		fields, tail := strings.Fields(before), strings.Fields(after)
		if !ok || len(fields) < 6 || len(tail) < 3 {
			continue
		}
		point := unescapeMount(fields[4])
		if !(path == point || point == "/" || strings.HasPrefix(path, point+"/")) || len(point) <= best {
			continue
		}
		best, fstype, options = len(point), tail[0], fields[5]+","+tail[2]
	}
	if err := lines.Err(); err != nil {
		return err
	}
	if fstype != "nfs" && fstype != "nfs4" {
		return nil
	}
	v3 := false
	for _, option := range strings.Split(options, ",") {
		if option == "soft" || option == "softerr" {
			return ErrSoftMount
		}
		if option == "vers=3" || option == "nfsvers=3" {
			v3 = true
		}
	}
	if v3 && fstype == "nfs" {
		return ErrNFSv3Mount
	}
	return nil
}

// unescapeMount decodes the octal escapes (\040 for a space) the kernel
// uses for mount points.
func unescapeMount(value string) string {
	var b strings.Builder
	for i := 0; i < len(value); i++ {
		if value[i] == '\\' && i+3 < len(value) {
			if n, err := strconv.ParseUint(value[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(value[i])
	}
	return b.String()
}
