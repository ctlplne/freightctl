package main

import (
	"context"
	"encoding/json"
	"io"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// runAttention prints the same permission-filtered list as HTTPS /attention.
func runAttention(ctx context.Context, o auditHistoryOptions, horizon time.Duration, stdout io.Writer) error {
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
	out, err := db.Attention(ctx, scope, horizon)
	if err != nil {
		return err
	}
	return json.NewEncoder(stdout).Encode(out)
}
