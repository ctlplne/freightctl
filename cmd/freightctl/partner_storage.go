package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
)

// partner-storage and partner-storage-limit (docs/storage-full.md): a tenant
// administrator sees what the tenant and its partners store and may store,
// and limits one partner, or every partner without a limit of its own.
func runPartnerStorage(command string, args []string, stdout, stderr io.Writer) error {
	f := flag.NewFlagSet(command, flag.ContinueOnError)
	f.SetOutput(stderr)
	tenant := f.String("tenant", "", "tenant UUID")
	partner := f.String("partner", "", "the administrator's own partner UUID")
	dsn := f.String("dsn-file", ".private/pg-runtime.dsn", "protected runtime database reference")
	token := f.String("token-file", ".private/partner.token", "protected credential of a tenant administrator")
	var storage, after, target, key string
	var page int
	var maximum, bytes, objects, revision int64
	var every bool
	setting := command == "partner-storage-limit"
	if setting {
		f.StringVar(&target, "target-partner", "", "the partner to limit")
		f.BoolVar(&every, "every-partner", false, "instead of one partner: the rule for every partner that has no limit of its own, now and later")
		f.Int64Var(&bytes, "max-bytes", 0, "the most bytes the partner may store; without it there is no such limit")
		f.Int64Var(&objects, "max-objects", 0, "the most objects the partner may store; without it there is no such limit")
		f.Int64Var(&revision, "expected-revision", 0, "the revision of the limit this one replaces, as partner-storage shows it; 0 if there is none")
		f.StringVar(&key, "idempotency-key", "", "this decision's key; the same key is the same decision")
	} else {
		f.StringVar(&storage, "storage", ".private/custody", "private custody root")
		f.Int64Var(&maximum, "max-stored-bytes", 1<<30, "total custody quota, as the servers have it")
		f.StringVar(&after, "after", "", "the last partner of the page before")
		f.IntVar(&page, "limit", 50, "how many partners, 1 to 100")
		storedObjects(f)
	}
	if err := f.Parse(args); err != nil {
		return err
	}
	if !store.ValidID(*tenant) || !store.ValidID(*partner) || f.NArg() != 0 || !setting && maximum < 1 || setting && every == (target != "") {
		return store.ErrPartnerStorageInput
	}
	secret, err := secure.ReadSecret(*token, 64)
	if err != nil {
		return err
	}
	scope := store.Scope{Tenant: *tenant, Partner: *partner, TokenHash: secure.Digest(secret.Bytes)}
	secret.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	db, err := store.Open(ctx, *dsn)
	if err != nil {
		return err
	}
	defer db.Pool.Close()
	var result any
	if setting {
		command := store.PartnerStorageCommand{ExpectedRevision: revision}
		f.Visit(func(given *flag.Flag) {
			switch given.Name {
			case "max-bytes":
				command.MaxBytes = &bytes
			case "max-objects":
				command.MaxObjects = &objects
			}
		})
		if every {
			result, err = db.SetPartnerStorageRule(ctx, scope, key, command)
		} else {
			result, err = db.SetPartnerStorageLimit(ctx, scope, key, target, command)
		}
		if err == nil {
			fmt.Fprintln(stderr, "freightctl: running servers put this into force within a minute")
		}
	} else {
		var disk *custody.Disk
		if disk, err = custody.OpenExisting(storage); err != nil {
			return err
		}
		defer disk.Close()
		service := &custody.Service{DB: db, Disk: disk, MaxStored: maximum}
		result, err = service.PartnerStorage(ctx, scope, after, page)
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(stdout).Encode(result)
}
