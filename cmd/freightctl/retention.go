package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"time"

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
	Output                                           string
}

// deletionLedger is the file an operator keeps outside backups. After a
// whole-system restore from before some deletions, retention-ledger-reapply
// deletes those exact bytes again under the ordinary deletion rules.
type deletionLedger struct {
	Schema     int                         `json:"schema_version"`
	Profile    string                      `json:"profile"`
	Tenant     string                      `json:"tenant_id"`
	Partner    string                      `json:"partner_id"`
	ExportedAt time.Time                   `json:"exported_at"`
	Entries    []store.DeletionLedgerEntry `json:"entries"`
}

const deletionLedgerProfile = "freightctl-deletion-ledger-v1"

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
	if command == "file-delete" || command == "retention-sweep" || command == "retention-ledger-reapply" {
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
	case "retention-ledger-export":
		ledger := deletionLedger{Schema: 1, Profile: deletionLedgerProfile, Tenant: o.Tenant, Partner: o.Partner, ExportedAt: time.Now().UTC(), Entries: []store.DeletionLedgerEntry{}}
		after := ""
		for err == nil {
			var page *store.DeletionLedgerPage
			if page, err = db.DeletionLedger(ctx, scope, after, 1000); err != nil {
				break
			}
			ledger.Entries = append(ledger.Entries, page.Entries...)
			if len(ledger.Entries) > 100000 {
				err = store.ErrLimit
			} else if after = page.Next; after == "" {
				break
			}
		}
		if err == nil {
			if err = writeArtifact(o.Output, ledger); err == nil {
				result = map[string]any{"output": o.Output, "entries": len(ledger.Entries)}
			}
		}
	case "retention-ledger-reapply":
		var ledger deletionLedger
		if ledger, err = readDeletionLedger(o.Input); err == nil {
			if ledger.Tenant != o.Tenant || ledger.Partner != o.Partner {
				err = store.ErrRetentionInput
			} else {
				result, err = service.ReapplyDeletions(ctx, scope, o.Key, ledger.Entries)
			}
		}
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

func readDeletionLedger(path string) (deletionLedger, error) {
	var ledger deletionLedger
	f, err := os.Open(path)
	if err != nil {
		return ledger, errors.New("cannot open deletion ledger reference")
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > 32<<20 {
		return ledger, store.ErrRetentionInput
	}
	data, err := io.ReadAll(io.LimitReader(f, (32<<20)+1))
	if err != nil {
		return ledger, err
	}
	if workflow.Decode(data, &ledger) != nil || ledger.Schema != 1 || ledger.Profile != deletionLedgerProfile || len(ledger.Entries) > 100000 {
		return ledger, store.ErrRetentionInput
	}
	return ledger, nil
}
