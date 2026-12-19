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

// runAccountNotice reads (account-notice-status) or sets
// (account-notice-set) where an account's stop notice goes. An account
// manager may name any account, an account itself; an empty
// --notice-address clears it, and --expected-revision names the revision
// the change replaces (0 for an account that never had one).
func runAccountNotice(ctx context.Context, command, dsn, token, tenant, partner, account, address string, revision int64, stdout io.Writer) error {
	secret, err := secure.ReadSecret(token, 64)
	if err != nil {
		return err
	}
	scope := store.Scope{Tenant: tenant, Partner: partner, TokenHash: secure.Digest(secret.Bytes)}
	secret.Close()
	db, err := store.Open(ctx, dsn)
	if err != nil {
		return err
	}
	defer db.Pool.Close()
	var result any
	if command == "account-notice-status" {
		result, err = db.AccountNoticeAddress(ctx, scope, account)
	} else {
		result, err = db.SetAccountNoticeAddress(ctx, scope, store.AccountNoticeCommand{AccountID: account, Address: address, ExpectedRevision: revision})
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(stdout).Encode(result)
}

// account-notice-settings-status, account-notice-settings-set and
// account-notice-worker: turning stop notices on or off for a partner, and
// the worker that mails them (docs/account-inactivity.md). Each runs with
// an account manager's own credential.
func runAccountNoticeSettings(command string, args []string, stdout, stderr io.Writer) error {
	f := flag.NewFlagSet(command, flag.ContinueOnError)
	f.SetOutput(stderr)
	tenant := f.String("tenant", "", "tenant UUID")
	partner := f.String("partner", "", "partner UUID")
	dsn := f.String("dsn-file", ".private/pg-runtime.dsn", "protected runtime database reference")
	token := f.String("token-file", "", "protected credential of an account manager")
	request := f.String("request-file", "", "settings JSON (account-notice-settings-set): lead_days and mail (on) or both null (off), and expected_revision")
	poll := f.Duration("poll", time.Minute, "account-notice-worker: wait between passes (1s to 1h)")
	once := f.Bool("once", false, "account-notice-worker: queue due notices, work them, then exit")
	after := f.String("after", "", "account-stop-notices: the last notice of the previous page (its next)")
	limit := f.Int("limit", 25, "account-stop-notices: how many notices, newest first (1 to 100)")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || *token == "" || !store.ValidID(*tenant) || !store.ValidID(*partner) || *poll < time.Second || *poll > time.Hour {
		return store.ErrNoticeInput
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
	case "account-notice-settings-status":
		out, err := db.AccountNoticeSettingsStatus(ctx, scope)
		if err != nil {
			return err
		}
		return print(out)
	case "account-notice-settings-set":
		raw, err := os.ReadFile(*request)
		if err != nil || len(raw) > 16<<10 {
			return store.ErrNoticeInput
		}
		var in store.AccountNoticeSettingsCommand
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		if err = decoder.Decode(&in); err != nil {
			return store.ErrNoticeInput
		}
		out, err := db.SetAccountNoticeSettings(ctx, scope, in)
		if err != nil {
			return err
		}
		return print(out)
	case "account-stop-notices":
		out, err := db.AccountStopNotices(ctx, scope, *after, *limit)
		if err != nil {
			return err
		}
		return print(out)
	case "account-notice-worker":
		w := &notify.NoticeWorker{DB: db, Scope: scope}
		report := func(r *notify.NoticeResult) {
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
		fmt.Fprintln(stderr, "freightctl account-notice-worker running (label and date only; not production qualified)")
		return w.Run(ctx, *poll, report)
	}
	return store.ErrNoticeInput
}
