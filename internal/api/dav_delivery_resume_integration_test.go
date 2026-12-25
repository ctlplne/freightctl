//go:build integration

package api

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/store"
)

// A PUT into the partner's private folder breaks off. If the whole file had
// arrived and only the answer was lost, the next attempt takes it. If a part had
// arrived, the next attempt removes exactly that part and creates the file anew.
// The file gets its name once in each case. The partner's server is a stand-in
// that remembers operation keys, as real ones may.
func TestAnInterruptedWebDAVUploadIsRepeated(t *testing.T) {
	for _, part := range []string{"the answer is lost", "half of it arrives", "nothing arrives"} {
		t.Run(part, func(t *testing.T) {
			consumer, scope, _, _ := browserAPI(t, time.Minute)
			data := bytes.Repeat([]byte("account;amount\n0001;10\n"), 5000)
			file, _, err := consumer.Accept(t.Context(), scope, "dav-resume-source", int64(len(data)), secure.Digest(data), bytes.NewReader(data))
			if err != nil {
				t.Fatal(err)
			}
			private := t.TempDir()
			tokenRef := filepath.Join(private, "receiver.token")
			if err = secure.WriteToken(tokenRef); err != nil {
				t.Fatal(err)
			}
			credential, err := secure.ReadSecret(tokenRef, 64)
			if err != nil {
				t.Fatal(err)
			}
			defer credential.Close()
			var mu sync.Mutex
			files, said, broken, keys := map[string][]byte{}, []string{}, false, map[string]bool{}
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				name := r.URL.Path
				if key := r.Header.Get("Idempotency-Key"); key != "" {
					if keys[key] {
						w.WriteHeader(201) // the receipt of an operation that it knows
						return
					}
					defer func() { keys[key] = true }()
				}
				tag := func() string { return fmt.Sprintf("%q", secure.Digest(files[name])) }
				hangUp := func() {
					if c, _, err := w.(http.Hijacker).Hijack(); err == nil {
						c.Close()
					}
				}
				switch r.Method {
				case "HEAD", "GET":
					if files[name] == nil {
						w.WriteHeader(404)
						return
					}
					w.Header().Set("ETag", tag())
					w.Header().Set("Content-Length", fmt.Sprint(len(files[name])))
					if r.Method == "GET" {
						w.Write(files[name])
					}
				case "PUT":
					if r.Header.Get("If-None-Match") != "*" || files[name] != nil {
						w.WriteHeader(412)
						return
					}
					body, _ := io.ReadAll(r.Body)
					said = append(said, "PUT")
					if !broken {
						broken = true
						switch part {
						case "the answer is lost":
							files[name] = body
						case "half of it arrives":
							files[name] = body[:len(body)/2]
						}
						hangUp()
						return
					}
					files[name] = body
					w.WriteHeader(201)
				case "DELETE":
					if r.Header.Get("If-Match") != tag() || files[name] == nil {
						w.WriteHeader(412)
						return
					}
					said = append(said, "DELETE")
					delete(files, name)
					w.WriteHeader(204)
				case "MOVE":
					final := "/inbox/" + strings.TrimPrefix(r.Header.Get("Destination")[strings.LastIndex(r.Header.Get("Destination"), "/"):], "/")
					if r.Header.Get("If-Match") != tag() || files[name] == nil || files[final] != nil || r.Header.Get("Overwrite") != "F" {
						w.WriteHeader(412)
						return
					}
					said = append(said, "MOVE")
					files[final] = files[name]
					delete(files, name)
					w.WriteHeader(201)
				}
			}))
			defer server.Close()
			ca, err := secure.NativeProofCertificatePEM(server.Certificate().Raw)
			if err != nil {
				t.Fatal(err)
			}
			caRef := filepath.Join(private, "receiver-ca.pem")
			if err = os.WriteFile(caRef, ca, 0600); err != nil {
				t.Fatal(err)
			}
			definition := delivery.DAVDefinition{Destination: secure.HTTPSReadDestination{Address: strings.TrimPrefix(server.URL, "https://"), ServerName: "example.com", CAFile: caRef, CASHA256: secure.Digest(ca), TokenFile: tokenRef, TokenSHA256: secure.Digest(credential.Bytes)}, StagingDirectory: "/stage", ReceiverContract: store.DAVReceiverContract{Schema: 1, DocumentSHA256: secure.Digest([]byte("the partner keeps its staging folder private")), StagingVisibility: "receiver-private", Put: "exclusive-create", Move: "source-etag-no-overwrite", Duplicates: "receiver-deduplicates-delivery-id", Receipt: "exact-readback"}}
			sender := &delivery.Service{Custody: consumer}
			created, err := sender.Create(t.Context(), scope, "dav-resume-create", delivery.Request{FileID: file.ID, Directory: "/inbox", Filename: "input.dat", DAV: &definition})
			if err != nil {
				t.Fatal(err)
			}
			id := created.Delivery.ID
			if _, err = sender.Command(t.Context(), scope, id, "dav-resume-queue", "approve", created.Delivery.DefinitionHash, created.Delivery.Revision); err != nil {
				t.Fatal(err)
			}
			first, err := sender.Work(t.Context(), scope, id)
			if err != nil || first.State != "retry" || delivery.Code(first) != "receiver_stage_write_failed" {
				t.Fatal("the interrupted attempt", first.State, delivery.Code(first), err)
			}
			if _, err = sender.Command(t.Context(), scope, id, "dav-resume-again", "retry", first.DefinitionHash, first.Revision); err != nil {
				t.Fatal(err)
			}
			second, err := sender.Work(t.Context(), scope, id)
			if err != nil || second.State != "succeeded" || second.Attempts != 2 {
				t.Fatal("the next attempt", second.State, delivery.Code(second), err)
			}
			mu.Lock()
			defer mu.Unlock()
			want := map[string][]string{"the answer is lost": {"PUT", "MOVE"}, "half of it arrives": {"PUT", "DELETE", "PUT", "MOVE"}, "nothing arrives": {"PUT", "PUT", "MOVE"}}[part]
			if !slices.Equal(said, want) || len(files) != 1 || !bytes.Equal(files["/inbox/"+id+"-input.dat"], data) {
				t.Fatalf("the partner did %v and has %d files", said, len(files))
			}
		})
	}
}
