//go:build darwin || linux || freebsd || netbsd || openbsd

package custody

import "syscall"

func filesystemSpace(path string) (free, size int64, err error) {
	var st syscall.Statfs_t
	if err = syscall.Statfs(path, &st); err != nil {
		return 0, 0, err
	}
	block := int64(st.Bsize)
	return int64(st.Bavail) * block, int64(st.Blocks) * block, nil
}
