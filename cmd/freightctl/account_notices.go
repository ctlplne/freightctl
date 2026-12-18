package main

import (
	"context"
	"encoding/json"
	"io"

	secure "github.com/ctlplne/freightctl/internal/crypto"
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
