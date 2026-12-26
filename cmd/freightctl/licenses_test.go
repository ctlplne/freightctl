package main

import (
	"bytes"
	"debug/buildinfo"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Every copy of the program carries its license, and names every library that Go
// built into it.
func TestTheProgramCarriesItsLicenses(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "freightctl.exe")
	build := exec.Command("go", "build", "-o", binary, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	command := exec.Command(binary, "licenses")
	command.Dir, command.Env = t.TempDir(), []string{"SystemRoot=" + os.Getenv("SystemRoot")}
	text, err := command.Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Business Source License 1.1", "Mozilla Public License Version 2.0", "Go standard library and runtime go", "react-dom"} {
		if !bytes.Contains(text, []byte(want)) {
			t.Error("the program does not carry", want)
		}
	}
	info, err := buildinfo.ReadFile(binary)
	if err != nil {
		t.Fatal(err)
	}
	if len(info.Deps) < 20 {
		t.Fatal("the program says that it has", len(info.Deps), "libraries")
	}
	for _, library := range info.Deps {
		if !strings.Contains(string(text), "\n"+library.Path+" "+library.Version+" (") {
			t.Errorf("no license of %s %s: run python3 scripts/third_party_notices.py", library.Path, library.Version)
		}
	}
	if err = runLicenses([]string{"please"}, io.Discard); err == nil {
		t.Error("licenses takes a word")
	}
}
