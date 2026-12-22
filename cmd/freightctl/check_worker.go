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

	"github.com/ctlplne/freightctl/internal/checks"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
)

// runCheckWorker checks held files of every account as they arrive, with the
// credential of an account that manages intake (docs/intake.md).
func runCheckWorker(args []string, stdout, stderr io.Writer) error {
	f := flag.NewFlagSet("check-worker", flag.ContinueOnError)
	f.SetOutput(stderr)
	tenant := f.String("tenant", "", "tenant UUID")
	partner := f.String("partner", "", "partner UUID")
	dsn := f.String("dsn-file", ".private/pg-runtime.dsn", "protected runtime database reference")
	token := f.String("token-file", "", "protected credential of an account that manages intake and may run checks")
	storage := f.String("storage", ".private/custody", "private custody root")
	entries := f.Int("namespace-max-entries", store.DefaultNamespaceEntries, "partner namespace entry bound when a release publishes a file")
	release := f.Bool("release-passed", false, "also release files whose required checks passed; without it they wait for a person")
	poll := f.Duration("poll", 5*time.Second, "wait between passes (1s to 1h)")
	once := f.Bool("once", false, "work through what waits now, then exit")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || *token == "" || !store.ValidID(*tenant) || !store.ValidID(*partner) || *poll < time.Second || *poll > time.Hour {
		return checks.ErrInput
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
	worker := &checks.Worker{Checks: &checks.Service{Custody: &custody.Service{DB: db, Disk: disk, NamespaceMaxEntries: *entries}}, Scope: scope, Release: *release}
	report := func(result *checks.WorkResult) {
		line, _ := json.Marshal(result)
		fmt.Fprintf(stdout, "%s\n", line)
	}
	if *once {
		result, err := worker.Once(ctx)
		if err != nil {
			return err
		}
		report(result)
		return nil
	}
	fmt.Fprintln(stderr, "freightctl check-worker running (not production qualified)")
	return worker.Run(ctx, *poll, report, func(err error) {
		fmt.Fprintln(stderr, "a pass over the held files stopped and will be repeated:", err)
	})
}
