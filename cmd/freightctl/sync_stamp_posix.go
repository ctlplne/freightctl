//go:build linux || darwin

package main

import "golang.org/x/sys/unix"

// statStamp asks the kernel about a regular file without reading its
// bytes: its size, modification and change times, inode and device. The
// change time moves on every write, and also when a tool sets the
// modification time back, so a file whose stamp is unchanged has not been
// written since.
func statStamp(p string) (syncStamp, bool) {
	var st unix.Stat_t
	if err := unix.Lstat(p, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG {
		return syncStamp{}, false
	}
	return syncStamp{Size: st.Size, Mtime: st.Mtim.Nano(), Ctime: st.Ctim.Nano(), Inode: uint64(st.Ino), Device: uint64(st.Dev)}, true
}
