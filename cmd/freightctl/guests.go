package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// runGuest is the CLI face of the guest-account routes: the same store
// calls, so PostgreSQL re-checks every transition. guest-invite,
// guest-reinvite and guest-recover write the link secret and passcode to a new
// protected file and print only the guest. Guests redeem their invitation
// over HTTPS with any stock client, not this CLI: they have no database
// access.
func runGuest(ctx context.Context, command string, o shareCLI, stdout io.Writer) error {
	if !store.ValidID(o.Tenant) || !store.ValidID(o.Partner) {
		return store.ErrGuestInput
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
	var invite store.GuestInput
	var recovery store.GuestRecoverInput
	var delegation store.GuestDelegationInput
	switch command {
	case "guest-invite", "guest-reinvite", "guest-recover":
		if _, statErr := os.Lstat(o.Output); !os.IsNotExist(statErr) {
			return errors.New("guest invitation output must be a new file")
		}
		if command == "guest-invite" {
			err = readGuestRequest(o.Input, 4<<10, &invite)
		} else {
			err = readGuestRequest(o.Input, 1<<10, &recovery)
		}
	case "guest-delegate":
		err = readGuestRequest(o.Input, 4<<10, &delegation)
	}
	if err != nil {
		return err
	}
	db, err := store.Open(ctx, o.DSN)
	if err != nil {
		return err
	}
	defer db.Pool.Close()
	var result any
	switch command {
	case "guest-invite", "guest-reinvite", "guest-recover":
		var issue *store.GuestIssue
		if command == "guest-invite" {
			issue, err = db.InviteGuest(ctx, scope, o.Key, invite)
		} else if command == "guest-reinvite" {
			issue, err = db.ReinviteGuest(ctx, scope, o.Key, o.ID, recovery)
		} else {
			issue, err = db.RecoverGuest(ctx, scope, o.Key, o.ID, recovery)
		}
		if err == nil {
			if issue.Replayed {
				result = map[string]any{"guest": issue.Guest, "invitation": issue.Invitation, "replayed": true, "output": nil}
			} else if err = writeArtifact(o.Output, issue); err == nil {
				result = map[string]any{"guest": issue.Guest, "invitation": issue.Invitation, "replayed": false, "output": o.Output}
			}
		}
	case "guest-list":
		result, err = db.Guests(ctx, scope)
	case "guest-status":
		result, err = db.GuestStatus(ctx, scope, o.ID)
	case "guest-revoke":
		result, err = db.RevokeGuest(ctx, scope, o.Key, o.ID)
	case "guest-delegate":
		result, err = db.SetGuestDelegation(ctx, scope, o.Key, delegation)
	case "guest-delegation-list":
		var list []store.GuestDelegation
		if list, err = db.GuestDelegations(ctx, scope); err == nil {
			result = map[string]any{"delegations": list, "limit": 200}
		}
	case "guest-delegation-withdraw":
		result, err = db.WithdrawGuestDelegation(ctx, scope, o.Key, o.ID)
	default:
		err = store.ErrGuestInput
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(stdout).Encode(result)
}

func readGuestRequest(path string, limit int64, target any) error {
	if err := readPackageRequest(path, limit, target); errors.Is(err, store.ErrPackageInput) {
		return store.ErrGuestInput
	} else if err != nil {
		return errors.New("cannot open guest request reference")
	}
	return nil
}
