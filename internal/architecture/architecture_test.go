package architecture

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestCoreImportBoundaries(t *testing.T) {
	root := filepath.Join("..", "..")
	for _, directory := range []string{"internal", "cmd"} {
		err := filepath.WalkDir(filepath.Join(root, directory), func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() || !strings.HasSuffix(path, ".go") {
				return nil
			}
			file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			for _, imported := range file.Imports {
				name, err := strconv.Unquote(imported.Path.Value)
				if err != nil {
					return err
				}
				if strings.HasPrefix(rel, "internal/namespaceprops/") && !strings.HasSuffix(rel, "_test.go") && (name == "os" || strings.HasPrefix(name, "os/") || name == "net" || strings.HasPrefix(name, "net/") && name != "net/url" || name == "path/filepath") {
					t.Errorf("%s may validate supplied XML and inert URI references,not access host files,processes or networks", rel)
				}
				if strings.HasPrefix(rel, "internal/checks/") && !strings.HasSuffix(rel, "_test.go") && (name == "os/exec" || name == "net" || strings.HasPrefix(name, "net/")) {
					t.Errorf("%s may not execute processes or contact a network while parsing payloads", rel)
				}
				if strings.HasPrefix(rel, "internal/zipcontainer/") && !strings.HasSuffix(rel, "_test.go") && (name == "os" || strings.HasPrefix(name, "os/") || name == "net" || strings.HasPrefix(name, "net/") || name == "path/filepath") {
					t.Errorf("%s may only read supplied document streams,not host files,processes or networks", rel)
				}
				// Only the isolated runner starts processes, and only for an
				// operator-approved script by digest. Importers, migration plans,
				// AI assistance and every other package cannot execute what they
				// read.
				if name == "os/exec" && !strings.HasSuffix(rel, "_test.go") && !strings.HasPrefix(rel, "internal/isolation/") {
					t.Errorf("%s may not start processes; approved scripts run only through internal/isolation", rel)
				}
				if strings.HasPrefix(rel, "internal/assistance/") && !strings.HasSuffix(rel, "_test.go") && name == "os/exec" {
					t.Errorf("%s may not launch model runtimes or shell tools", rel)
				}
				if strings.HasPrefix(rel, "internal/scanner/") && !strings.HasSuffix(rel, "_test.go") && name == "os/exec" {
					t.Errorf("%s may not launch scanner engines, update definitions or shell tools", rel)
				}
				if (name == "crypto" || strings.HasPrefix(name, "crypto/") || strings.HasPrefix(name, "golang.org/x/crypto") || strings.HasPrefix(name, "github.com/ProtonMail/go-crypto") || strings.HasPrefix(name, "github.com/cloudflare/circl") || strings.HasPrefix(name, "github.com/digitorus/pkcs7") || strings.HasPrefix(name, "github.com/russellhaering/goxmldsig") || strings.HasPrefix(name, "github.com/beevik/etree") || strings.HasPrefix(name, "github.com/cloudsoda/go-smb2")) && !strings.HasPrefix(rel, "internal/crypto/") {
					t.Errorf("%s imports cryptography outside custody boundary: %s", rel, name)
				}
				if strings.HasPrefix(name, "github.com/ctlplne/freightctl/ee/") || strings.Contains(strings.ToLower(name), "sqlite") || strings.Contains(strings.ToLower(name), "redis") {
					t.Errorf("%s imports forbidden core dependency: %s", rel, name)
				}
				if strings.HasPrefix(name, "golang.org/x/crypto/openpgp") {
					t.Errorf("%s imports unmaintained OpenPGP (GO-2026-5932): %s", rel, name)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

// Process creation that does not go through os/exec is refused outright in
// product code, so the os/exec boundary above cannot be sidestepped.
func TestNoOtherProcessCreation(t *testing.T) {
	root := filepath.Join("..", "..")
	for _, directory := range []string{"internal", "cmd"} {
		err := filepath.WalkDir(filepath.Join(root, directory), func(path string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			src, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			for _, call := range []string{"os.StartProcess(", "syscall.ForkExec(", "syscall.Exec(", "unix.Exec(", "syscall.StartProcess("} {
				if strings.Contains(string(src), call) {
					t.Errorf("%s creates a process with %s", path, call)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
