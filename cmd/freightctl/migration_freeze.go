package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// migration-freeze-declare, migration-freeze-cancel and migration-freeze-list:
// periods when no migration wave of the partner is cut over
// (docs/sftpgo-migration.md, "Freeze cut-overs for a while"). Declaring and
// cancelling need an account manager's credential; any account may list.
func runMigrationFreeze(command string, args []string, stdout, stderr io.Writer) error {
	f := flag.NewFlagSet(command, flag.ContinueOnError)
	f.SetOutput(stderr)
	tenant := f.String("tenant", "", "tenant UUID")
	partner := f.String("partner", "", "partner UUID")
	dsn := f.String("dsn-file", ".private/pg-runtime.dsn", "protected runtime database reference")
	token := f.String("token-file", ".private/partner.token", "protected credential (an account manager's to declare or cancel)")
	key := f.String("idempotency-key", "", "migration-freeze-declare: the declaration's key; the same key is the same window")
	startsAt := f.String("starts-at", "", "migration-freeze-declare: start, RFC 3339 in UTC to the second (2026-12-28T00:00:00Z)")
	endsAt := f.String("ends-at", "", "migration-freeze-declare: end, after the start and in the future, at most 90 days later")
	reason := f.String("reason", "", "migration-freeze-declare: why, as people will read it (1 to 500 bytes)")
	window := f.String("window", "", "migration-freeze-cancel: the window to end")
	after := f.String("after", "", "migration-freeze-list: the last window of the previous page (its next)")
	limit := f.Int("limit", 25, "migration-freeze-list: how many windows, latest start first (1 to 100)")
	if err := f.Parse(args); err != nil {
		return err
	}
	if !store.ValidID(*tenant) || !store.ValidID(*partner) || f.NArg() != 0 {
		return store.ErrMigrationFreezeInput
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
	switch command {
	case "migration-freeze-declare":
		start, startErr := time.Parse(time.RFC3339, *startsAt)
		end, endErr := time.Parse(time.RFC3339, *endsAt)
		if startErr != nil || endErr != nil || start.Location() != time.UTC || end.Location() != time.UTC {
			return errors.New("--starts-at and --ends-at are RFC 3339 times in UTC, such as 2026-12-28T00:00:00Z")
		}
		result, err = db.DeclareMigrationFreeze(ctx, scope, *key, start, end, *reason)
	case "migration-freeze-cancel":
		result, err = db.CancelMigrationFreeze(ctx, scope, *window)
	default:
		result, err = db.MigrationFreezeWindows(ctx, scope, *after, *limit)
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(stdout).Encode(result)
}
