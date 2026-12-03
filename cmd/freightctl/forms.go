package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/durablefs"
	"github.com/ctlplne/freightctl/internal/protectedfs"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

// formCLI carries the form owner's options.
type formCLI struct {
	shareCLI
	Submission string
}

// runForm is the CLI face of the form owner's routes: the same store and
// workflow calls, so PostgreSQL re-checks every transition. form-publish
// writes the form and its link secret to a new protected file and prints
// only the form. form-export writes formula-safe CSV to a new protected file.
// Submitters use the link over HTTPS with any stock client, not this CLI:
// they have no account and no database access.
func runForm(ctx context.Context, command string, o formCLI, stdout io.Writer) error {
	if !store.ValidID(o.Tenant) || !store.ValidID(o.Partner) {
		return store.ErrFormInput
	}
	token, err := secure.ReadSecret(o.Token, 64)
	if err != nil {
		return err
	}
	if len(token.Bytes) != 64 {
		token.Close()
		return store.ErrUnauthorized
	}
	scope := store.Scope{Tenant: o.Tenant, Partner: o.Partner, TokenHash: secure.Digest(token.Bytes)}
	token.Close()
	var in store.FormInput
	switch command {
	case "form-publish", "form-export":
		if _, statErr := os.Lstat(o.Output); !os.IsNotExist(statErr) {
			return errors.New("form output must be a new file")
		}
		if command == "form-publish" {
			if err = readPackageRequest(o.Input, 32<<10, &in); errors.Is(err, store.ErrPackageInput) {
				return store.ErrFormInput
			} else if err != nil {
				return errors.New("cannot open form request reference")
			}
		}
	}
	db, err := store.Open(ctx, o.DSN)
	if err != nil {
		return err
	}
	defer db.Pool.Close()
	var result any
	switch command {
	case "form-publish":
		var issue *store.FormIssue
		if issue, err = db.PublishForm(ctx, scope, o.Key, in); err == nil {
			if issue.Replayed {
				result = map[string]any{"form": issue.Form, "replayed": true, "output": nil}
			} else if err = writeArtifact(o.Output, issue); err == nil {
				result = map[string]any{"form": issue.Form, "replayed": false, "output": o.Output}
			}
		}
	case "form-list":
		var list []store.Form
		if list, err = db.Forms(ctx, scope); err == nil {
			result = map[string]any{"forms": list, "limit": 200}
		}
	case "form-status":
		result, err = db.FormStatus(ctx, scope, o.ID)
	case "form-close":
		result, err = db.CloseForm(ctx, scope, o.Key, o.ID)
	case "form-start":
		service := &workflow.Service{Custody: &custody.Service{DB: db}}
		result, err = service.StartFormSubmission(ctx, scope, o.ID, o.Submission)
	case "form-export":
		var count int
		if count, err = exportForm(ctx, db, scope, o.ID, o.Output); err == nil {
			result = map[string]any{"form_id": o.ID, "submissions": count, "output": o.Output}
		}
	default:
		err = store.ErrFormInput
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(stdout).Encode(result)
}

// exportForm stages the CSV in a protected file beside the output and links
// it into place only when the export completed.
func exportForm(ctx context.Context, db *store.Store, scope store.Scope, id, output string) (int, error) {
	f, err := protectedfs.CreateExclusive(filepath.Join(filepath.Dir(output), ".freightctl-artifact-"+secure.NewID()))
	if err != nil {
		return 0, errors.New("cannot stage form export in output directory")
	}
	defer os.Remove(f.Name())
	defer f.Close()
	count, err := db.ExportFormSubmissions(ctx, scope, id, f, nil)
	if err != nil {
		return 0, err
	}
	if err = protectedfs.SealReadOnly(f); err != nil {
		return 0, err
	}
	if err = f.Sync(); err != nil {
		return 0, err
	}
	if err = f.Close(); err != nil {
		return 0, err
	}
	if err = os.Link(f.Name(), output); err != nil {
		return 0, errors.New("form export output must be a new file")
	}
	d, err := os.Open(filepath.Dir(output))
	if err != nil {
		return 0, err
	}
	defer d.Close()
	return count, durablefs.SyncDirectory(d)
}
