//go:build integration && (darwin || linux)

package api

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
)

func TestStockCurlWebDAVCollectionOverwriteReplacesWholeTarget(t *testing.T) {
	if _, err := exec.LookPath("curl"); err != nil {
		t.Fatal("stock curl is required for collection overwrite proof", err)
	}
	for _, profile := range []struct {
		name, method, depth string
		changed             int
	}{
		{"full-copy", "COPY", "infinity", 6},
		{"shallow-copy", "COPY", "0", 3},
		{"move", "MOVE", "infinity", 6},
	} {
		t.Run(profile.name, func(t *testing.T) {
			service, scope, admin, server := browserAPI(t, time.Minute)
			cookie, csrf := loginBrowser(t, server, scope, admin)
			prefix := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
			operator, _ := exchangeAPIParticipant(t, server, prefix, cookie, csrf,
				[]string{"read", "write", "list", "manage_paths"})
			noManage, _ := exchangeAPIParticipant(t, server, prefix, cookie, csrf,
				[]string{"read", "write", "list"})
			apply := func(key string, command store.PathCommand) *store.PathResult {
				t.Helper()
				result, err := service.PathCommand(t.Context(), scope, key, command)
				if err != nil {
					t.Fatal(err)
				}
				return result
			}
			stat := func(path string) store.PathEntry {
				t.Helper()
				entry, err := service.StatPath(t.Context(), scope, path)
				if err != nil {
					t.Fatal(err)
				}
				return *entry
			}
			apply("curl-source-root", store.PathCommand{Operation: "mkdir", Path: "/source"})
			apply("curl-source-nested", store.PathCommand{Operation: "mkdir", Path: "/source/nested"})
			sharedDir, sharedFile := uint32(0770), uint32(0660)
			apply("curl-target-root", store.PathCommand{Operation: "mkdir", Path: "/target", Mode: &sharedDir})
			sourceBytes, oldBytes := []byte("stock source exact bytes\n"), []byte("retained old target bytes\n")
			var sourceFile, oldFile *store.File
			for index, path := range []string{"/source/current.dat", "/source/nested/child.dat", "/target/obsolete.dat"} {
				body := sourceBytes
				if strings.HasPrefix(path, "/target/") {
					body = oldBytes
				}
				selection := custody.UploadTarget{Path: path}
				if index == 2 {
					selection.Mode = &sharedFile
				}
				file, _, err := service.AcceptAt(t.Context(), scope, "curl-fixture-"+strconv.Itoa(index),
					int64(len(body)), secure.Digest(body), bytes.NewReader(body), selection)
				if err != nil {
					t.Fatal(err)
				}
				if index == 0 {
					sourceFile = file
				} else if index == 2 {
					oldFile = file
				}
			}
			source, target := stat("/source"), stat("/target")
			private := t.TempDir()
			ca, err := secure.NativeProofCertificatePEM(server.Certificate().Raw)
			if err != nil {
				t.Fatal(err)
			}
			caPath := filepath.Join(private, "server-ca.pem")
			if err = os.WriteFile(caPath, ca, 0600); err != nil {
				t.Fatal(err)
			}
			credential := func(name string, token *secure.Secret) string {
				t.Helper()
				path := filepath.Join(private, name+".headers")
				if err := os.WriteFile(path, append(append([]byte("Authorization: Bearer "), token.Bytes...), '\n'), 0600); err != nil {
					t.Fatal(err)
				}
				return path
			}
			adminHeader := credential("administrator", admin)
			operatorHeader := credential("operator", operator)
			noManageHeader := credential("without-management", noManage)
			requestNumber := 0
			curl := func(method, path, header string, extra ...string) (int, http.Header, []byte) {
				t.Helper()
				requestNumber++
				bodyPath := filepath.Join(private, "body-"+strconv.Itoa(requestNumber))
				responseHeaders := filepath.Join(private, "response-"+strconv.Itoa(requestNumber))
				args := []string{"--silent", "--show-error", "--noproxy", "*", "--proto", "=https",
					"--cacert", caPath, "--max-time", "15", "--request", method,
					"--header", "@" + header, "--dump-header", responseHeaders,
					"--output", bodyPath, "--write-out", "%{http_code}"}
				args = append(args, extra...)
				args = append(args, server.URL+prefix+path)
				command := exec.CommandContext(t.Context(), "curl", args...)
				code, err := command.Output()
				if err != nil {
					t.Fatal("stock curl request failed", method, path, err)
				}
				status, err := strconv.Atoi(string(code))
				if err != nil {
					t.Fatal("stock curl did not return an HTTP status", err)
				}
				headers, err := os.ReadFile(responseHeaders)
				if err != nil {
					t.Fatal(err)
				}
				parsed, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(headers)), nil)
				if err != nil || parsed.StatusCode != status {
					t.Fatal("stock curl header and status records differ", err)
				}
				body, err := os.ReadFile(bodyPath)
				if err != nil || len(body) > 1<<20 {
					t.Fatal("stock curl returned an unbounded body", err)
				}
				return status, parsed.Header, body
			}
			overwrite := func(header, key string, destination store.PathEntry) (int, http.Header, []byte) {
				t.Helper()
				return curl(profile.method, "/dav/source/", header,
					"--header", "Overwrite: T", "--header", "Depth: "+profile.depth,
					"--header", "Idempotency-Key: "+key,
					"--header", "X-Freightctl-Namespace-Revision: "+source.ID+":"+strconv.FormatInt(source.Revision, 10),
					"--header", "X-Freightctl-Destination-Revision: "+destination.ID+":"+strconv.FormatInt(destination.Revision, 10),
					"--header", "Destination: "+server.URL+prefix+"/dav/target/")
			}
			status, _, _ := overwrite(noManageHeader, "curl-denied", target)
			if status != 403 || stat("/target/obsolete.dat").FileID != oldFile.ID {
				t.Fatal("stock curl bypassed target management authority")
			}
			stale := target
			stale.Revision++
			status, _, _ = overwrite(operatorHeader, "curl-stale", stale)
			if status != 412 || stat("/target/obsolete.dat").FileID != oldFile.ID {
				t.Fatal("stock curl accepted a stale target revision")
			}
			status, headers, body := overwrite(operatorHeader, "curl-original", target)
			if status != 204 || len(body) != 0 || headers.Get("X-Freightctl-Namespace-State") != "collection-replaced-at-commit" ||
				headers.Get("X-Freightctl-Changed-Entries") != strconv.Itoa(profile.changed) ||
				!store.ValidID(headers.Get("X-Freightctl-Event-ID")) || headers.Get("ETag") != "" || headers.Get("Location") != "" {
				t.Fatal("stock curl overwrite lost atomic no-content receipt")
			}
			current := stat("/target")
			if current.ID == target.ID || (profile.method == "MOVE" && current.ID != source.ID) ||
				(profile.method == "COPY" && current.ID == source.ID) {
				t.Fatal("stock curl overwrite reused the wrong collection identity")
			}
			status, _, body = curl("GET", "/dav/target/obsolete.dat", operatorHeader)
			if status != 404 || bytes.Contains(body, oldBytes) {
				t.Fatal("stock curl merged an old target member")
			}
			status, headers, body = curl("GET", "/dav/target/current.dat", operatorHeader)
			if profile.depth == "0" {
				if status != 404 || bytes.Contains(body, sourceBytes) {
					t.Fatal("stock curl shallow overwrite copied a source file")
				}
			} else if status != 200 || !bytes.Equal(body, sourceBytes) || headers.Get("X-File-Revision-ID") != sourceFile.ID {
				t.Fatal("stock curl read different replacement bytes")
			}
			status, _, body = curl("GET", "/dav/target/nested/child.dat", operatorHeader)
			if profile.depth == "0" {
				if status != 404 {
					t.Fatal("stock curl shallow overwrite copied a child")
				}
			} else if status != 200 || !bytes.Equal(body, sourceBytes) {
				t.Fatal("stock curl full overwrite lost a source child")
			}
			status, _, body = curl("GET", "/files/"+oldFile.ID, adminHeader)
			if status != 200 || !bytes.Equal(body, oldBytes) {
				t.Fatal("stock curl overwrite erased immutable old custody")
			}
			if profile.method == "MOVE" {
				if _, err := service.StatPath(t.Context(), scope, "/source"); !errors.Is(err, store.ErrNotFound) {
					t.Fatal("stock curl MOVE retained its original source", err)
				}
			} else if stat("/source").ID != source.ID {
				t.Fatal("stock curl COPY changed its source identity")
			}
			selection := store.PathCommand{Operation: "copy_tree", Path: "/source", Target: "/target",
				ExpectedEntryID: source.ID, ExpectedRevision: &source.Revision,
				Replace: true, TargetEntryID: target.ID, TargetRevision: &target.Revision}
			if profile.method == "MOVE" {
				selection.Operation = "move_tree"
			} else if profile.depth == "0" {
				selection.Operation = "copy_dir"
			}
			reference := filepath.Join(private, "original-command.json")
			wire, err := json.Marshal(selection)
			if err != nil || os.WriteFile(reference, wire, 0600) != nil {
				t.Fatal("stock curl receipt reference failed", err)
			}
			status, _, body = curl("POST", "/namespace/receipts", operatorHeader,
				"--header", "Content-Type: application/json", "--header", "Idempotency-Key: curl-original",
				"--data-binary", "@"+reference)
			var receipt store.PathCommandReceipt
			if status != 200 || json.Unmarshal(body, &receipt) != nil || receipt.Observation != "original-commit-not-current-state" ||
				receipt.Result.Changed != profile.changed || receipt.Result.Entry.ID != current.ID || receipt.Result.Replayed {
				t.Fatal("stock curl could not recover the original private commit receipt")
			}
			t.Logf("stock curl %s whole-target overwrite: fresh collection, no merge, %d changed entries, exact bytes and historical receipt", profile.name, profile.changed)
		})
	}
}
