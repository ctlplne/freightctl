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
	"sync"
	"syscall"
	"time"

	"github.com/ctlplne/freightctl/internal/checks"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

// runWorker carries out everything that was approved in one workspace: it sends
// deliveries, follows schedules and fetches files (docs/worker.md). Everything that
// happens is one JSON line.
func runWorker(args []string, stdout, stderr io.Writer) error {
	f := flag.NewFlagSet("worker", flag.ContinueOnError)
	f.SetOutput(stderr)
	tenant := f.String("tenant", "", "tenant UUID")
	partner := f.String("partner", "", "partner UUID")
	dsn := f.String("dsn-file", ".private/pg-runtime.dsn", "protected runtime database reference")
	token := f.String("token-file", "", "protected credential of an account that may operate")
	storage := f.String("storage", ".private/custody", "private custody directory")
	maxFile := f.Int64("max-file-bytes", 1<<30, "largest file to send or fetch, at most 1 GiB")
	maxStored := f.Int64("max-stored-bytes", 1<<40, "stop fetching when the custody holds this much")
	poll := f.Duration("poll", 5*time.Second, "wait before asking again when nothing was due (1s to 1m)")
	atOnce := f.Int("at-once", 4, "files sent at the same time, at most one less to the same server (1 to 10)")
	fetches := f.Int("fetches", 2, "collections that run at the same time (1 to 4)")
	once := f.Bool("once", false, "do what is due now, and what follows from it, then exit")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || *token == "" || !store.ValidID(*tenant) || !store.ValidID(*partner) || *poll < time.Second || *poll > time.Minute || *maxFile < 1 || *maxFile > 1<<30 || *maxStored < *maxFile || *atOnce < 1 || *atOnce > 10 || *fetches < 1 || *fetches > 4 {
		return errors.New("worker needs --tenant, --partner and --token-file, a --poll of 1s to 1m, 1 to 10 files --at-once, 1 to 4 --fetches and at most 1 GiB of --max-file-bytes")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	credential, err := secure.ReadSecret(*token, 64)
	if err != nil {
		return err
	}
	scope := store.Scope{Tenant: *tenant, Partner: *partner, TokenHash: secure.Digest(credential.Bytes)}
	credential.Close()
	db, err := store.OpenToSend(ctx, *dsn, *atOnce+*fetches+workflow.LooksAtOnce)
	if err != nil {
		return err
	}
	defer db.Pool.Close()
	disk, err := custody.OpenExisting(*storage)
	if err != nil {
		return err
	}
	defer disk.Close()
	c := &custody.Service{DB: db, Disk: disk, MaxFile: *maxFile, MaxStored: *maxStored}
	service := &workflow.Service{Custody: c, Processor: &checks.Service{Custody: c}}
	var mu sync.Mutex
	lines := json.NewEncoder(stdout)
	say := func(line any) {
		mu.Lock()
		defer mu.Unlock()
		_ = lines.Encode(line)
	}
	sender := &workflow.DeliveryWorker{Service: service, Scope: scope, AtOnce: *atOnce, Once: *once, All: true}
	diary := &workflow.CalendarWorker{Service: service, Scope: scope, Fetches: *fetches, Once: *once}
	follow := func(ctx context.Context) error {
		return diary.Run(ctx, *poll, func(r workflow.CalendarWork) { say(r) })
	}
	send := func(ctx context.Context) error {
		return sender.Run(ctx, *poll, func(r workflow.DeliveryWork) { say(r) })
	}
	if *once { // what the calendars start is sent in the same turn, and then noted
		for _, part := range []func(context.Context) error{follow, send, follow} {
			if err = part(ctx); err != nil {
				return err
			}
		}
		return nil
	}
	fmt.Fprintln(stderr, "freightctl worker running (transport integrity only; not production qualified)")
	// If one half has to end, so does the other, and whoever watches over the
	// process starts both again.
	both, end := context.WithCancel(ctx)
	defer end()
	ended := make(chan error, 2)
	for _, part := range []func(context.Context) error{follow, send} {
		go func() { ended <- part(both) }()
	}
	err = <-ended
	end()
	return errors.Join(err, <-ended)
}
