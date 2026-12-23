package main

import (
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestEveryServerListensThroughOneDoor: a server that opened its port by
// itself would ignore --proxy-from and count everybody behind the gateway as
// one machine. serve-ftps also needs the list for its data connections, so
// it reads the header itself.
func TestEveryServerListensThroughOneDoor(t *testing.T) {
	sources, err := filepath.Glob("*.go")
	if err != nil || len(sources) < 20 {
		t.Fatal(len(sources), err)
	}
	for _, name := range sources {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		want := map[string]int{"listen.go": 1, "main.go": 1}[name]
		if n := strings.Count(string(raw), "net.Listen(") + strings.Count(string(raw), "ListenAndServe"); n != want {
			t.Errorf("%s opens %d ports itself, want %d", name, n, want)
		}
	}
}

func TestForwardersAreNamedExactly(t *testing.T) {
	for value, want := range map[string]int{"10.0.0.5/32": 1, "10.0.0.5/32, fd00::1/128": 2, "": 0, "10.0.0.5": -1, "0.0.0.0/0": -1, "::/0": -1, "gateway": -1} {
		for _, name := range []string{"-proxy-from", "-ftps-proxy-from"} {
			f := flag.NewFlagSet("serve", flag.ContinueOnError)
			f.SetOutput(io.Discard)
			l := proxyFrom(f)
			f.Var(l, "ftps-proxy-from", "")
			if err := f.Parse([]string{name, value}); (err == nil) != (want >= 0) || err == nil && len(*l) != want {
				t.Errorf("%s %q: %d %v", name, value, len(*l), err)
			}
		}
	}
}
