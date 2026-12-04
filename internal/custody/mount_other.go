//go:build !linux

package custody

// Only Linux mount options are checked; elsewhere the operator guide's
// mounted-storage requirements apply.
func checkMount(string) error { return nil }
