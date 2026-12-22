package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"os/signal"
	"time"

	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
)

// as4-pull collects a partner's AS4 messages from its message partition
// channel: it sends a PullRequest signed with the agreement's receipt key,
// checks and stores what comes back exactly as serve-as4 checks a pushed
// message, and sends the signed receipt back as a separate signal. It
// keeps pulling while messages arrive and waits --interval when the
// channel is empty; with --once it stops at the first empty answer.
func runAS4Pull(args []string, stdout, stderr io.Writer) error {
	f := flag.NewFlagSet("as4-pull", flag.ContinueOnError)
	f.SetOutput(stderr)
	tenant := f.String("tenant", "", "tenant UUID")
	partner := f.String("partner", "", "partner UUID")
	dsn := f.String("dsn-file", ".private/pg-runtime.dsn", "protected runtime database reference")
	token := f.String("token-file", "", "protected 64-character credential with write")
	storage := f.String("storage", ".private/custody", "private custody directory")
	requestFile := f.String("request-file", "", "protected AS4 agreement JSON with a pull block")
	maxFile := f.Int64("max-file-bytes", 64<<20, "largest file one message may carry")
	maxStored := f.Int64("max-stored-bytes", 1<<30, "total custody quota, including retained orphans")
	storedObjects(f)
	interval := f.Duration("interval", 30*time.Second, "wait after an empty channel, 5s to 1h")
	once := f.Bool("once", false, "stop at the first empty or failed pull instead of waiting")
	maxMessages := f.Int("max-messages", 1000, "most messages to collect before stopping, 1 to 100000")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || *token == "" || *requestFile == "" || *interval < 5*time.Second || *interval > time.Hour ||
		*maxMessages < 1 || *maxMessages > 100000 || *maxFile < 1 || *maxFile > 1<<30 || *maxStored < *maxFile {
		return errors.New("as4-pull needs --tenant, --partner, --token-file, --request-file, an --interval from 5s to 1h, 1 to 100000 --max-messages and a file limit of 1 byte to 1 GiB within the quota")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	db, err := store.Open(ctx, *dsn)
	if err != nil {
		return err
	}
	defer db.Pool.Close()
	disk, err := custody.Open(*storage)
	if err != nil {
		return err
	}
	defer disk.Close()
	service := &custody.Service{DB: db, Disk: disk, MaxFile: *maxFile, MaxStored: *maxStored}
	handler, err := configureAS4Receiver(ctx, service, *tenant, *partner, *token, *requestFile)
	if err != nil {
		return err
	}
	out := json.NewEncoder(stdout)
	collected := 0
	for collected < *maxMessages {
		result, err := handler.PullOnce(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			out.Encode(map[string]string{"state": "pull_failed", "error": err.Error()})
			if *once {
				return err
			}
		} else {
			out.Encode(result)
			if result.State == "received" || result.State == "duplicate" || result.State == "refused" {
				collected++
				continue
			}
			if *once {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(*interval):
		}
	}
	return nil
}
