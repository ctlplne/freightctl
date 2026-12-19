//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
)

// qualifyNamespaceRevisionsCLI: namespace-revisions lists the revisions
// published at a file path, newest first, with who published each, as the
// HTTPS read does; a folder has none.
func qualifyNamespaceRevisionsCLI(t *testing.T, ctx context.Context, service *custody.Service, scope store.Scope, manager string, command func(string, string, ...string) ([]byte, error), requestFile func(any) string) {
	t.Helper()
	if _, err := command(manager, "namespace", "-request-file", requestFile(store.PathCommand{Operation: "mkdir", Path: "/cli-revisions"}), "-idempotency-key", "cli-revisions-dir"); err != nil {
		t.Fatal("CLI revision folder not created", err)
	}
	identity, err := service.DB.Identity(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	var published []*store.File
	for i, data := range [][]byte{[]byte("first edition\n"), []byte("second edition\n")} {
		target := custody.UploadTarget{Path: "/cli-revisions/notes.txt", RequireAbsent: i == 0}
		if i > 0 {
			entry, err := service.StatPath(ctx, scope, target.Path)
			if err != nil {
				t.Fatal(err)
			}
			target.ExpectedRevision = &entry.Revision
		}
		file, _, err := service.AcceptAt(ctx, scope, "cli-revisions-"+string(rune('a'+i)), int64(len(data)), secure.Digest(data), bytes.NewReader(data), target)
		if err != nil {
			t.Fatal(err)
		}
		published = append(published, file)
	}
	raw, err := command(manager, "namespace-revisions", "-path", "/cli-revisions/notes.txt")
	var history custody.EntryRevisionHistory
	if err != nil || json.Unmarshal(raw, &history) != nil || history.Profile != "namespace-revisions-v1" || len(history.Revisions) != 2 ||
		history.Revisions[0].RevisionID != published[1].ID || !history.Revisions[0].Current || history.Revisions[1].RevisionID != published[0].ID ||
		history.Revisions[1].Current || history.Revisions[0].PublishedBy != identity.Actor || history.Revisions[1].SHA256 != published[0].SHA256 {
		t.Fatalf("namespace-revisions: %v %s", err, raw)
	}
	if _, err = command(manager, "namespace-revisions", "-path", "/cli-revisions"); !errors.Is(err, store.ErrState) {
		t.Fatal("a folder's revisions", err)
	}
}
