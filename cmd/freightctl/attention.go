package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
)

// attentionOf reads an account's Attention list. Only a command that is told
// where the files are, and like the servers how much they may take, can say
// who is near its storage limit; for any other that section stays hidden.
func attentionOf(db *store.Store, storage string, maximum int64) (read func(context.Context, store.Scope, time.Duration) (*store.Attention, error), done func(), err error) {
	if storage == "" {
		return db.Attention, func() {}, nil
	}
	if maximum < 1 {
		return nil, nil, store.ErrLimit
	}
	disk, err := custody.OpenExisting(storage)
	if err != nil {
		return nil, nil, err
	}
	service := &custody.Service{DB: db, Disk: disk, MaxStored: maximum}
	return service.Attention, func() { disk.Close() }, nil
}

const storageUnread = "freightctl: storage limits are not checked; name the servers' custody directory with --storage to include them"

// runAttention prints the same permission-filtered list as HTTPS /attention.
func runAttention(ctx context.Context, o auditHistoryOptions, horizon time.Duration, storage string, maximum int64, stdout, stderr io.Writer) error {
	if !store.ValidID(o.Tenant) || !store.ValidID(o.Partner) {
		return store.ErrExchangeInput
	}
	if horizon < time.Hour || horizon > 90*24*time.Hour || horizon%time.Second != 0 {
		return store.ErrLimit
	}
	token, err := secure.ReadSecret(o.Token, 64)
	if err != nil {
		return err
	}
	if len(token.Bytes) != 64 {
		token.Close()
		return store.ErrUnauthorized
	}
	scope := store.Scope{Tenant: o.Tenant, Partner: o.Partner, TokenHash: secure.Digest(token.Bytes)}
	token.Close()
	db, err := store.Open(ctx, o.DSN)
	if err != nil {
		return err
	}
	defer db.Pool.Close()
	read, done, err := attentionOf(db, storage, maximum)
	if err != nil {
		return err
	}
	defer done()
	out, err := read(ctx, scope, horizon)
	if err != nil {
		return err
	}
	if storage == "" && out.Storage != store.NoStorage {
		fmt.Fprintln(stderr, storageUnread)
	}
	return json.NewEncoder(stdout).Encode(out)
}
