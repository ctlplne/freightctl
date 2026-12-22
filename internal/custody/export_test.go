package custody

import "os"

// ForgetFileLocks makes this store behave like one on storage that has no
// file locks.
func (d *Disk) ForgetFileLocks() {
	d.tally.mu.Lock()
	defer d.tally.mu.Unlock()
	d.tally.hold = func(*os.File) error { return errNoLocksHere }
	d.locks.Store(false)
}
