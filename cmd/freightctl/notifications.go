package main

import (
	"bytes"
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

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/notify"
	"github.com/ctlplne/freightctl/internal/store"
)

// notification-subscribe, notification-revoke, notification-status and
// notify-worker: file-published notifications (docs/notifications.md).
func runNotifications(command string, args []string, stdout, stderr io.Writer) error {
	f := flag.NewFlagSet(command, flag.ContinueOnError)
	f.SetOutput(stderr)
	tenant := f.String("tenant", "", "tenant UUID")
	partner := f.String("partner", "", "partner UUID")
	dsn := f.String("dsn-file", ".private/pg-runtime.dsn", "protected runtime database reference")
	token := f.String("token-file", "", "protected credential of the subscribing account")
	storage := f.String("storage", ".private/custody", "private custody directory")
	request := f.String("request-file", "", "subscription JSON (notification-subscribe)")
	subscription := f.String("subscription-id", "", "subscription UUID")
	poll := f.Duration("poll", time.Second, "notify-worker: wait between empty passes (1s to 1m)")
	once := f.Bool("once", false, "notify-worker: handle due notifications, then exit")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || *token == "" || !store.ValidID(*tenant) || !store.ValidID(*partner) || *poll < time.Second || *poll > time.Minute {
		return store.ErrNotificationInput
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
	case "notification-subscribe":
		raw, err := os.ReadFile(*request)
		if err != nil || len(raw) > 16<<10 {
			return store.ErrNotificationInput
		}
		var in store.NotificationSubscription
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		if err = decoder.Decode(&in); err != nil {
			return store.ErrNotificationInput
		}
		if in.ID == "" {
			in.ID = secure.NewID()
		}
		out, err := db.CreateNotificationSubscription(ctx, scope, in)
		if err != nil {
			return err
		}
		return print(out)
	case "notification-revoke":
		if err := db.RevokeNotificationSubscription(ctx, scope, *subscription); err != nil {
			return err
		}
		return print(map[string]string{"subscription_id": *subscription, "state": "revoked"})
	case "notification-status":
		out, err := db.NotificationSubscriptionStatus(ctx, scope, *subscription)
		if err != nil {
			return err
		}
		return print(out)
	case "notify-worker":
		if *subscription != "" && !store.ValidID(*subscription) {
			return store.ErrNotificationInput
		}
		disk, err := custody.Open(*storage)
		if err != nil {
			return err
		}
		defer disk.Close()
		w := &notify.Worker{Custody: &custody.Service{DB: db, Disk: disk, MaxFile: 1, MaxStored: 1}, Scope: scope, Subscription: *subscription}
		report := func(r *notify.Result) {
			b, _ := json.Marshal(r)
			fmt.Fprintf(stdout, "%s\n", b)
		}
		if *once {
			for {
				r, err := w.Once(ctx)
				if errors.Is(err, store.ErrNotFound) {
					return nil
				}
				if err != nil {
					return err
				}
				report(r)
			}
		}
		fmt.Fprintln(stderr, "freightctl notify-worker running (integrity-only; not production qualified)")
		return w.Run(ctx, *poll, report)
	}
	return store.ErrNotificationInput
}
