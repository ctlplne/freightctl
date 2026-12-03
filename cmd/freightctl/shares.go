package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

type shareCLI struct {
	DSN, Token, Tenant, Partner, Key, ID, Input, Output string
}

// runShare is the CLI face of the share-link routes: the same store calls,
// so PostgreSQL re-checks every transition. share-create writes the link
// secret and passcode to a new protected file and prints only the share;
// they are shown once and never stored. Recipients use HTTPS (any stock
// client, such as curl), not this CLI: they have no account.
func runShare(ctx context.Context, command string, o shareCLI, stdout io.Writer) error {
	if !store.ValidID(o.Tenant) || !store.ValidID(o.Partner) {
		return store.ErrShareInput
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
	var in store.ShareInput
	if command == "share-create" {
		if _, statErr := os.Lstat(o.Output); !os.IsNotExist(statErr) {
			return errors.New("share output must be a new file")
		}
		if err = readShareRequest(o.Input, &in); err != nil {
			return err
		}
	}
	db, err := store.Open(ctx, o.DSN)
	if err != nil {
		return err
	}
	defer db.Pool.Close()
	var result any
	switch command {
	case "share-create":
		var issue *store.ShareIssue
		if issue, err = db.CreateShare(ctx, scope, o.Key, in); err == nil {
			if issue.Replayed {
				// Nothing secret to write: the secrets were shown once.
				result = map[string]any{"share": issue.Share, "replayed": true, "output": nil}
			} else if err = writeArtifact(o.Output, issue); err == nil {
				result = map[string]any{"share": issue.Share, "replayed": false, "output": o.Output}
			}
		}
	case "share-list":
		var list []store.Share
		if list, err = db.Shares(ctx, scope); err == nil {
			result = map[string]any{"shares": list, "limit": 100}
		}
	case "share-status":
		result, err = db.ShareStatus(ctx, scope, o.ID)
	case "share-recall":
		result, err = db.RecallShare(ctx, scope, o.Key, o.ID)
	default:
		err = store.ErrShareInput
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(stdout).Encode(result)
}

func readShareRequest(path string, target any) error {
	f, err := os.Open(path)
	if err != nil {
		return errors.New("cannot open share request reference")
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > 2<<10 {
		return store.ErrShareInput
	}
	data, err := io.ReadAll(io.LimitReader(f, (2<<10)+1))
	if err != nil {
		return err
	}
	if workflow.Decode(data, target) != nil {
		return store.ErrShareInput
	}
	return nil
}
