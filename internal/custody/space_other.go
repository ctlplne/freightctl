//go:build !(darwin || linux || freebsd || netbsd || openbsd)

package custody

func filesystemSpace(string) (free, size int64, err error) { return 0, 0, ErrSpaceUnknown }
