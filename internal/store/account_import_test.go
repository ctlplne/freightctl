package store

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

type importFixture struct {
	Cases []struct {
		Name        string      `json:"name"`
		HomeFolders bool        `json:"home_folders"`
		Root        string      `json:"root"`
		Text        string      `json:"text"`
		Rows        []ImportRow `json:"rows"`
		Problems    []string    `json:"problems"`
	} `json:"cases"`
	Derivations []struct {
		Tenant, Partner, Template, Label string
		AccountID                        string `json:"account_id"`
		Key                              string `json:"key"`
	} `json:"derivations"`
}

// The browser's reader (web/tests/account-import.test.mjs) must reproduce
// this same fixture, so both read a list, number its rows and derive IDs
// and keys identically.
func TestPlanAccountImportMatchesTheSharedFixture(t *testing.T) {
	raw, err := os.ReadFile("testdata/account-import.json")
	if err != nil {
		t.Fatal(err)
	}
	var f importFixture
	if err = json.Unmarshal(raw, &f); err != nil || len(f.Cases) < 10 || len(f.Derivations) < 3 {
		t.Fatal("fixture", err)
	}
	for _, c := range f.Cases {
		rows, problems := PlanAccountImport([]byte(c.Text), AccountTemplate{Root: c.Root, HomeFolders: c.HomeFolders}, MaxImportRows)
		if rows == nil {
			rows = []ImportRow{}
		}
		if problems == nil {
			problems = []string{}
		}
		if c.Rows == nil {
			c.Rows = []ImportRow{}
		}
		if !reflect.DeepEqual(rows, c.Rows) || !reflect.DeepEqual(problems, c.Problems) {
			t.Errorf("%s:\n rows %+v\n want %+v\n problems %q\n want %q", c.Name, rows, c.Rows, problems, c.Problems)
		}
	}
	for _, d := range f.Derivations {
		if id := ImportAccountID(d.Tenant, d.Partner, d.Template, d.Label); id != d.AccountID || !ValidID(id) {
			t.Errorf("%s: account %s, want %s", d.Label, id, d.AccountID)
		}
		if key := ImportRequestKey(d.Template, d.Label); key != d.Key || !ValidBrowserOperationKey(key) {
			t.Errorf("%s: key %s, want %s", d.Label, key, d.Key)
		}
	}
	if _, problems := PlanAccountImport([]byte("a\nb\nc\n"), AccountTemplate{Root: "/"}, 2); len(problems) != 1 || !strings.Contains(problems[0], "has 3 names") {
		t.Errorf("limit: %q", problems)
	}
	if _, problems := PlanAccountImport([]byte(strings.Repeat("a\n", MaxImportBytes)), AccountTemplate{Root: "/"}, MaxImportRows); len(problems) != 1 || !strings.Contains(problems[0], "64 KiB") {
		t.Errorf("size: %q", problems)
	}
}
