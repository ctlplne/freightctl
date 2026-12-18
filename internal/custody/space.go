package custody

import "errors"

// ErrSpaceUnknown means this platform cannot report the custody
// filesystem's free space; the metrics then omit those gauges rather than
// guess.
var ErrSpaceUnknown = errors.New("custody filesystem space is not reported on this platform")

// FilesystemSpace reports the bytes the custody filesystem still gives this
// service (after the filesystem's reserved blocks and any quota) and its
// total size. It is the warning light before ErrStorageFull: an operator's
// alarm watches the free bytes fall, instead of learning from refused
// uploads. It reads filesystem metadata only.
func (d *Disk) FilesystemSpace() (free, size int64, err error) {
	if d.path == "" {
		return 0, 0, ErrSpaceUnknown
	}
	return filesystemSpace(d.path)
}
