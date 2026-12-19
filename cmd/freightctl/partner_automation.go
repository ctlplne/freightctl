package main

import (
	"context"
	"encoding/json"
	"flag"
	"io"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// partner-automation-status, partner-automation-pause and
// partner-automation-resume: pause and drain (docs/partner-automation.md).
// Pausing and resuming need an account manager's credential, who also sees
// the drain count; any account reads whether automation is paused.
func runPartnerAutomation(command string, args []string, stdout, stderr io.Writer) error {
	f := flag.NewFlagSet(command, flag.ContinueOnError)
	f.SetOutput(stderr)
	tenant := f.String("tenant", "", "tenant UUID")
	partner := f.String("partner", "", "partner UUID")
	dsn := f.String("dsn-file", ".private/pg-runtime.dsn", "protected runtime database reference")
	token := f.String("token-file", ".private/partner.token", "protected credential (an account manager's to pause, resume or see the drain count)")
	key := f.String("idempotency-key", "", "partner-automation-pause: the pause's key; the same key is the same pause")
	reason := f.String("reason", "", "partner-automation-pause: why, as people will read it (1 to 500 bytes, one line)")
	pause := f.String("pause", "", "partner-automation-resume: the pause to end")
	if err := f.Parse(args); err != nil {
		return err
	}
	if !store.ValidID(*tenant) || !store.ValidID(*partner) || f.NArg() != 0 {
		return store.ErrAutomationInput
	}
	secret, err := secure.ReadSecret(*token, 64)
	if err != nil {
		return err
	}
	scope := store.Scope{Tenant: *tenant, Partner: *partner, TokenHash: secure.Digest(secret.Bytes)}
	secret.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	db, err := store.Open(ctx, *dsn)
	if err != nil {
		return err
	}
	defer db.Pool.Close()
	var result any
	switch command {
	case "partner-automation-pause":
		result, err = db.PausePartnerAutomation(ctx, scope, *key, *reason)
	case "partner-automation-resume":
		result, err = db.ResumePartnerAutomation(ctx, scope, *pause)
	default:
		result, err = db.PartnerAutomationStatus(ctx, scope)
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(stdout).Encode(result)
}
