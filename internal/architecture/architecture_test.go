package architecture

import (
	"bytes"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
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

// A test that opens such a connection itself has to say under which rules, or
// it fails wherever it runs. Those with stock servers run on GitHub only, where
// nobody sees it before the push.
func TestTestsSayUnderWhichNetworkRulesTheyConnect(t *testing.T) {
	opener := regexp.MustCompile(`\b(secure\.(Dial(SFTP|ICAPS|PeSIT|OFTP)|New(S3|AzureBlob|GCS|GraphDrive|SMB|DAV)DeliveryClient|NewHTTPSReadClient)|ftpsclient\.New|jetstream\.Dial|mailsend\.Dial)\(`)
	const none = `(t\.Context\(\)|context\.Background\(\))`
	within := map[string]*regexp.Regexp{"ftpsclient": regexp.MustCompile(`[^.\w]New\(`), "jetstream": regexp.MustCompile(`[^.\w]Dial\(`)}
	root := filepath.Join("..", "..")
	for _, directory := range []string{"internal", "cmd"} {
		err := filepath.WalkDir(filepath.Join(root, directory), func(path string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() || !strings.HasSuffix(path, "_test.go") {
				return err
			}
			src, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			opener := opener
			if own := within[filepath.Base(filepath.Dir(path))]; own != nil {
				opener = own
			}
			if call := regexp.MustCompile(opener.String() + none).Find(src); call != nil {
				t.Errorf("%s: %s has no network rules (egresstest.Here)", path, call)
			} else if call = opener.Find(src); call != nil && !bytes.Contains(src, []byte("egress")) && !bytes.Contains(src, []byte("Connecting(")) {
				t.Errorf("%s: %s…) and no network rules in sight (egresstest.Here)", path, call)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

// Connections to servers that tenants name are opened by internal/egress
// alone, which asks the operator's network rules first. Everybody else who
// opens one is listed here with the reason why no tenant chose where it goes.
func TestOnlyTheNetworkRulesOpenConnections(t *testing.T) {
	own := map[string]string{
		"internal/egress/dial.go":                      "opens them for everybody else",
		"internal/accel/sender.go":                     "runs on the user's machine and goes to their freightctl",
		"cmd/freightctl/canary.go":                     "tests the freightctl its operator names",
		"cmd/freightctl/support_metrics.go":            "reads the metrics of this freightctl",
		"cmd/freightctl/main.go":                       "sends traces where the operator's flag says",
		"internal/admission/admissiontest/listener.go": "is part of tests",
		"internal/crypto/gateway.go":                   "joins the operator's own gateway",
		"internal/crypto/ldaps.go":                     "asks the directory in the operator's file",
		"internal/crypto/native_proof_tls.go":          "reaches a test listener on this machine only",
		"internal/ftpsd/server.go":                     "opens a client's own data connection, to the client",
		"internal/gateway/edge.go":                     "opens a client's own data connection, to the client",
		"internal/gateway/link.go":                     "reaches the internal services in the operator's file",
		"internal/oidc/provider.go":                    "asks the identity provider in the operator's file",
		"internal/otlp/otlp.go":                        "sends traces where the operator's flag says",
		"internal/scanner/clamd.go":                    "uses a socket file on this machine",
		"internal/store/database_unreachable.go":       "reaches the operator's database",
	}
	opens := func(src string) string {
		for _, call := range []string{"net.Dial", "tls.Dial", "http.DefaultTransport", "http.DefaultClient", "http.Get(", "http.Post(", "http.PostForm(", "http.Head("} {
			if strings.Contains(src, call) {
				return call
			}
		}
		// A transport dials for itself unless it is told how, and so does a
		// client without a transport.
		if strings.Contains(src, "http.Transport{") && !strings.Contains(src, "egress.Dial(") {
			return "http.Transport"
		}
		for _, client := range strings.Split(src, "http.Client{")[1:] {
			if !strings.Contains(client[:min(len(client), 200)], "Transport:") {
				return "http.Client"
			}
		}
		return ""
	}
	seen := map[string]bool{}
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
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			if call := opens(string(src)); call != "" {
				if seen[rel] = true; own[rel] == "" {
					t.Errorf("%s opens a connection with %s; a server that a tenant names is reached through internal/egress", rel, call)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for rel := range own {
		if !seen[rel] {
			t.Errorf("%s no longer opens a connection; take it off the list", rel)
		}
	}
}
