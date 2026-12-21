//go:build !linux && !darwin

package main

// statStamp has no change time to read here, so sync reads every local
// file on every run on these systems.
func statStamp(string) (syncStamp, bool) { return syncStamp{}, false }
