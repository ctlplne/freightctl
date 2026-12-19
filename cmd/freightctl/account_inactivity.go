package main

import (
	"context"
	"encoding/json"
	"io"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// inactivityView is what account-inactivity prints: the rule and, with
// -inactive-days N, how many accounts N days would stop at once.
type inactivityView struct {
	Rule    *store.AccountInactivity        `json:"rule"`
	Preview *store.AccountInactivityPreview `json:"preview,omitempty"`
}

// groupInactivityView is what account-group-inactivity prints: one group's
// own rule and, with -inactive-days N, how many of its members N days would
// stop at once.
type groupInactivityView struct {
	Rule    *store.AccountGroupInactivity   `json:"rule"`
	Preview *store.AccountInactivityPreview `json:"preview,omitempty"`
}

// runAccountInactivity is the CLI face of the partner's inactivity rule and
// of reactivation: the same store calls, so PostgreSQL re-checks each one.
// account-inactivity prints the rule; account-inactivity-set takes
// -inactive-days (0 turns the rule off) and -expected-revision (the rule's
// current revision, 0 if never set); account-reactivate takes -account-id.
// account-group-inactivity and account-group-inactivity-set do the same
// for one group's own, stricter rule, named by -group-id.
func runAccountInactivity(ctx context.Context, command string, o shareCLI, id string, days int, revision int64, stdout io.Writer) error {
	if !store.ValidID(o.Tenant) || !store.ValidID(o.Partner) {
		return store.ErrInactivityInput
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
	switch command {
	case "account-inactivity":
		view := inactivityView{}
		view.Rule, view.Preview, err = db.AccountInactivity(ctx, scope, days)
		result = view
	case "account-inactivity-set", "account-group-inactivity-set":
		var d *int
		if days != 0 {
			d = &days
		}
		c := store.AccountInactivityCommand{InactiveDays: d, ExpectedRevision: revision}
		if command == "account-inactivity-set" {
			result, err = db.SetAccountInactivity(ctx, scope, c)
		} else {
			result, err = db.SetAccountGroupInactivity(ctx, scope, id, c)
		}
	case "account-group-inactivity":
		view := groupInactivityView{}
		view.Rule, view.Preview, err = db.AccountGroupInactivity(ctx, scope, id, days)
		result = view
	default:
		result, err = db.ReactivateAccount(ctx, scope, id)
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(stdout).Encode(result)
}
