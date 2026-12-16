package migration

import (
	"strings"
	"testing"
)

func TestSFTPGoPermissionsMapToTheirFreightctlEquivalentsOnly(t *testing.T) {
	for _, tc := range []struct {
		in    []string
		out   string
		notes int
	}{
		{[]string{"*"}, "list,read,write,manage_paths", 0},
		{[]string{"list", "download"}, "list,read", 0},
		{[]string{"upload"}, "write", 0},
		{[]string{"list", "create_dirs", "rename", "delete"}, "list,manage_paths", 0},
		{[]string{"list", "chmod", "chown", "create_symlinks"}, "list", 3},
		{nil, "", 0},
	} {
		got, notes := mapPermissions(tc.in)
		if strings.Join(got, ",") != tc.out || len(notes) != tc.notes {
			t.Errorf("%v: %v %v", tc.in, got, notes)
		}
	}
}
