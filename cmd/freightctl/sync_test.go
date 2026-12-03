package main

import "testing"

func TestSyncConflictCopiesAreNamedBeforeTheExtensionAndStayLocal(t *testing.T) {
	for rel, want := range map[string]string{
		"/report.csv":         "/report (freightctl r7).csv",
		"/sub/archive.tar.gz": "/sub/archive.tar (freightctl r7).gz",
		"/README":             "/README (freightctl r7)",
		"/sub/.env":           "/sub/.env (freightctl r7)",
	} {
		got := conflictCopyName(rel, 7)
		if got != want {
			t.Fatalf("%s: %s, want %s", rel, got, want)
		}
		if !conflictCopy.MatchString(got[len("/"):]) || conflictCopy.MatchString(rel) {
			t.Fatalf("%s: conflict-copy pattern does not separate %s", rel, got)
		}
	}
	for _, ordinary := range []string{"notes (freightctl r0).txt", "a (freightctl rx).txt", "a (freightctl r7) old.txt", "a (other r7).txt"} {
		if conflictCopy.MatchString(ordinary) {
			t.Fatalf("%q would be hidden from sync", ordinary)
		}
	}
}
