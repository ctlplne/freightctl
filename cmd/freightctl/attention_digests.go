package main

import (
	"bytes"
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
	"github.com/ctlplne/freightctl/internal/notify"
	"github.com/ctlplne/freightctl/internal/store"
)

// attention-digest-create, attention-digest-list, attention-digest-revoke
// and attention-digest-worker: an account's own Attention list mailed to it
// as counts only (docs/attention-digests.md). Each runs with that account's
// own credential, so the list is exactly what that account may see.
func runAttentionDigests(command string, args []string, stdout, stderr io.Writer) error {
	f := flag.NewFlagSet(command, flag.ContinueOnError)
	f.SetOutput(stderr)
	tenant := f.String("tenant", "", "tenant UUID")
	partner := f.String("partner", "", "partner UUID")
	dsn := f.String("dsn-file", ".private/pg-runtime.dsn", "protected runtime database reference")
	token := f.String("token-file", "", "protected credential of the account whose list is mailed")
	request := f.String("request-file", "", "digest JSON (attention-digest-create): digest_id (optional), mail, horizon_seconds, every_seconds")
	digest := f.String("digest-id", "", "digest UUID (attention-digest-revoke)")
	poll := f.Duration("poll", time.Minute, "attention-digest-worker: wait between passes (1s to 1h)")
	once := f.Bool("once", false, "attention-digest-worker: queue due windows, work due runs, then exit")
	var storage string
	var maximum int64
	if command == "attention-digest-worker" {
		f.StringVar(&storage, "storage", "", "the servers' custody directory, to count who is near its storage limit; without it that is not checked")
		f.Int64Var(&maximum, "max-stored-bytes", 1<<30, "total custody quota, as the servers have it")
		storedObjects(f)
	}
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || *token == "" || !store.ValidID(*tenant) || !store.ValidID(*partner) || *poll < time.Second || *poll > time.Hour {
		return store.ErrDigestInput
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	db, err := store.Open(ctx, *dsn)
	if err != nil {
		return err
	}
	defer db.Pool.Close()
	credential, err := secure.ReadSecret(*token, 64)
	if err != nil {
		return err
	}
	scope := store.Scope{Tenant: *tenant, Partner: *partner, TokenHash: secure.Digest(credential.Bytes)}
	credential.Close()
	print := func(v any) error {
		b, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(stdout, "%s\n", b)
		return err
	}
	switch command {
	case "attention-digest-create":
		raw, err := os.ReadFile(*request)
		if err != nil || len(raw) > 16<<10 {
			return store.ErrDigestInput
		}
		var in store.AttentionDigestInput
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		if err = decoder.Decode(&in); err != nil {
			return store.ErrDigestInput
		}
		if in.ID == "" {
			in.ID = secure.NewID()
		}
		out, err := db.CreateAttentionDigest(ctx, scope, in)
		if err != nil {
			return err
		}
		return print(out)
	case "attention-digest-list":
		out, err := db.AttentionDigests(ctx, scope)
		if err != nil {
			return err
		}
		return print(out)
	case "attention-digest-revoke":
		if err := db.RevokeAttentionDigest(ctx, scope, *digest); err != nil {
			return err
		}
		return print(map[string]string{"digest_id": *digest, "state": "revoked"})
	case "attention-digest-worker":
		read, done, err := attentionOf(db, storage, maximum)
		if err != nil {
			return err
		}
		defer done()
		if storage == "" {
			fmt.Fprintln(stderr, storageUnread)
		}
		w := &notify.DigestWorker{DB: db, Scope: scope, Attention: read}
		report := func(r *notify.DigestResult) {
			b, _ := json.Marshal(r)
			fmt.Fprintf(stdout, "%s\n", b)
		}
		if *once {
			r, err := w.Once(ctx)
			if err != nil {
				return err
			}
			report(r)
			return nil
		}
		fmt.Fprintln(stderr, "freightctl attention-digest-worker running (counts only; not production qualified)")
		return w.Run(ctx, *poll, report)
	}
	return store.ErrDigestInput
}
