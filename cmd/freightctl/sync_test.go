package main

import (
	"strings"
	"testing"
)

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

// Names a case-insensitive disk would treat as one, through the file's own
// name or any of its folders, are all reported; others are not.
func TestSyncCaseClashesIncludeFoldersAndUnicodeFolding(t *testing.T) {
	for _, c := range []struct {
		paths []string
		want  string
	}{
		{[]string{"/Report.csv", "/plain.txt", "/report.csv"}, "/Report.csv,/report.csv"},
		{[]string{"/Dir/a.txt", "/dir/b.txt", "/other/c.txt"}, "/Dir/a.txt,/dir/b.txt"},
		{[]string{"/a/b.txt", "/a/c.txt", "/ab.txt"}, ""},
		{[]string{"/Été.txt", "/été.txt"}, "/Été.txt,/été.txt"},
		{[]string{"/STRASSE.txt", "/Straße.txt"}, "/STRASSE.txt,/Straße.txt"},
		{[]string{"/same.txt"}, ""},
	} {
		clash := caseClashes(c.paths)
		var got []string
		for _, p := range c.paths {
			if clash[p] {
				got = append(got, p)
			}
		}
		if strings.Join(got, ",") != c.want {
			t.Errorf("%v: clashes %v, want %s", c.paths, got, c.want)
		}
	}
}
