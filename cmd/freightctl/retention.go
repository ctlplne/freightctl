package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

type retentionCLI struct {
	DSN, Token, Tenant, Partner, Storage, Input, Key string
	FileID, HoldID, CaseReference                    string
	Limit                                            int
	MaxFile, MaxStored                               int64
}

// runRetention is the CLI face of the HTTPS retention routes: the same store
// and custody calls, so the database re-checks every rule either way.
func runRetention(ctx context.Context, command string, o retentionCLI, stdout io.Writer) error {
	if !store.ValidID(o.Tenant) || !store.ValidID(o.Partner) {
		return store.ErrRetentionInput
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
	db, err := store.Open(ctx, o.DSN)
	if err != nil {
		return err
	}
	defer db.Pool.Close()
	service := &custody.Service{DB: db, MaxFile: o.MaxFile, MaxStored: o.MaxStored}
	if command == "file-delete" || command == "retention-sweep" {
		disk, err := custody.OpenExisting(o.Storage)
		if err != nil {
			return err
		}
		defer disk.Close()
		service.Disk = disk
	}
	var result any
	switch command {
	case "retention-policy-status":
		result, err = db.RetentionPolicy(ctx, scope)
	case "retention-policy-set":
		var request store.RetentionPolicyCommand
		if err = readRetentionRequest(o.Input, &request); err == nil {
			result, err = db.SetRetentionPolicy(ctx, scope, o.Key, request)
		}
	case "retention-status":
		result, err = db.FileRetention(ctx, scope, o.FileID)
	case "legal-hold-place":
		result, err = db.PlaceLegalHold(ctx, scope, o.Key, o.FileID, o.CaseReference)
	case "legal-hold-release":
		result, err = db.ReleaseLegalHold(ctx, scope, o.Key, o.HoldID)
	case "file-delete":
		result, err = service.DeleteFile(ctx, scope, o.Key, o.FileID, "operator")
	case "retention-sweep":
		result, err = service.SweepExpiredFiles(ctx, scope, o.Key, o.Limit)
	default:
		err = store.ErrRetentionInput
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(stdout).Encode(result)
}

func readRetentionRequest(path string, target any) error {
	f, err := os.Open(path)
	if err != nil {
		return errors.New("cannot open retention request reference")
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > 8<<10 {
		return store.ErrRetentionInput
	}
	data, err := io.ReadAll(io.LimitReader(f, (8<<10)+1))
	if err != nil {
		return err
	}
	if workflow.Decode(data, target) != nil {
		return store.ErrRetentionInput
	}
	return nil
}
