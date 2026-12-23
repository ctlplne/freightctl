package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
)

// runRetentionWorker deletes what the retention policy says is due, again
// and again, with the credential of an account that may delete files
// (docs/retention.md).
func runRetentionWorker(args []string, stdout, stderr io.Writer) error {
	f := flag.NewFlagSet("retention-worker", flag.ContinueOnError)
	f.SetOutput(stderr)
	tenant := f.String("tenant", "", "tenant UUID")
	partner := f.String("partner", "", "partner UUID")
	dsn := f.String("dsn-file", ".private/pg-runtime.dsn", "protected runtime database reference")
	token := f.String("token-file", "", "protected credential of an account that may delete files (root admin and manage_paths)")
	storage := f.String("storage", ".private/custody", "private custody root")
	poll := f.Duration("poll", time.Hour, "wait between passes (1m to 24h)")
	once := f.Bool("once", false, "delete what is due now, then exit")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || *token == "" || !store.ValidID(*tenant) || !store.ValidID(*partner) || *poll < time.Minute || *poll > 24*time.Hour {
		return store.ErrRetentionInput
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	credential, err := secure.ReadSecret(*token, 64)
	if err != nil {
		return err
	}
	scope := store.Scope{Tenant: *tenant, Partner: *partner, TokenHash: secure.Digest(credential.Bytes)}
	credential.Close()
	db, err := store.Open(ctx, *dsn)
	if err != nil {
		return err
	}
	defer db.Pool.Close()
	disk, err := custody.OpenExisting(*storage)
	if err != nil {
		return err
	}
	defer disk.Close()
	worker := &custody.RetentionWorker{Service: &custody.Service{DB: db, Disk: disk}, Scope: scope}
	report := func(result *custody.SweepResult) {
		line, _ := json.Marshal(result)
		fmt.Fprintf(stdout, "%s\n", line)
	}
	if *once {
		result, err := worker.Once(ctx)
		if result != nil {
			report(result)
		}
		return err
	}
	fmt.Fprintln(stderr, "freightctl retention-worker running (not production qualified)")
	return worker.Run(ctx, *poll, report, func(err error) {
		fmt.Fprintln(stderr, "a pass over the expired files stopped and will be repeated:", err)
	})
}
