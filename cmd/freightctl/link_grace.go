package main

import (
	"context"
	"encoding/json"
	"io"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// runLinkGrace is the CLI face of the partner's link rule: link-grace prints
// it, link-grace-set takes -grace-days (0 turns it off) and
// -expected-revision (the rule's current revision, 0 if never set).
func runLinkGrace(ctx context.Context, command string, o shareCLI, days int, revision int64, stdout io.Writer) error {
	if !store.ValidID(o.Tenant) || !store.ValidID(o.Partner) {
		return store.ErrLinkGraceInput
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
	var result any
	if command == "link-grace" {
		result, err = db.LinkGrace(ctx, scope)
	} else {
		c := store.LinkGraceCommand{ExpectedRevision: revision}
		if days != 0 {
			c.GraceDays = &days
		}
		result, err = db.SetLinkGrace(ctx, scope, c)
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(stdout).Encode(result)
}
