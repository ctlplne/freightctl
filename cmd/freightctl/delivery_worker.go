package main

import (
	"context"
	"encoding/json"
	"errors"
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
	"github.com/ctlplne/freightctl/internal/workflow"
)

// runDeliveryWorker sends what one account has approved, or every account of the
// workspace, as soon as it is due, and keeps trying while a partner's server is
// away (docs/delivery-worker.md).
// Each attempt is one JSON line.
func runDeliveryWorker(args []string, stdout, stderr io.Writer) error {
	f := flag.NewFlagSet("delivery-worker", flag.ContinueOnError)
	f.SetOutput(stderr)
	tenant := f.String("tenant", "", "tenant UUID")
	partner := f.String("partner", "", "partner UUID")
	dsn := f.String("dsn-file", ".private/pg-runtime.dsn", "protected runtime database reference")
	token := f.String("token-file", "", "protected credential of the account whose deliveries are sent, or with --all-accounts of one that may operate")
	storage := f.String("storage", ".private/custody", "private custody directory")
	maxFile := f.Int64("max-file-bytes", 1<<30, "largest file to send, at most 1 GiB")
	poll := f.Duration("poll", 5*time.Second, "wait between rounds in which nothing was due (1s to 1m)")
	atOnce := f.Int("at-once", 4, "files sent at the same time, at most one less to the same server (1 to 10)")
	all := f.Bool("all-accounts", false, "send what any account of the workspace has approved, each in the place of its owner")
	once := f.Bool("once", false, "try each delivery that is due now once, then exit")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || *token == "" || !store.ValidID(*tenant) || !store.ValidID(*partner) || *poll < time.Second || *poll > time.Minute || *maxFile < 1 || *maxFile > 1<<30 || *atOnce < 1 || *atOnce > 10 {
		return errors.New("delivery-worker needs --tenant, --partner and --token-file, a --poll of 1s to 1m, 1 to 10 files --at-once and at most 1 GiB of --max-file-bytes")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	credential, err := secure.ReadSecret(*token, 64)
	if err != nil {
		return err
	}
	scope := store.Scope{Tenant: *tenant, Partner: *partner, TokenHash: secure.Digest(credential.Bytes)}
	credential.Close()
	db, err := store.OpenToSend(ctx, *dsn, *atOnce)
	if err != nil {
		return err
	}
	defer db.Pool.Close()
	disk, err := custody.OpenExisting(*storage)
	if err != nil {
		return err
	}
	defer disk.Close()
	c := &custody.Service{DB: db, Disk: disk, MaxFile: *maxFile, MaxStored: *maxFile}
	w := &workflow.DeliveryWorker{Service: &workflow.Service{Custody: c, Processor: &checks.Service{Custody: c}}, Scope: scope, AtOnce: *atOnce, Once: *once, All: *all}
	lines := json.NewEncoder(stdout)
	report := func(r workflow.DeliveryWork) { _ = lines.Encode(r) }
	if !*once {
		fmt.Fprintln(stderr, "freightctl delivery-worker running (transport integrity only; not production qualified)")
	}
	return w.Run(ctx, *poll, report)
}
