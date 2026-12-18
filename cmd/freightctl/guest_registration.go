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

// registrationLink is what guest-registration-publish writes to its new
// protected output file: the form, its link secret shown once, and the
// fragment a browser link to the form ends with. Append the fragment to the
// server's own address, for example https://files.example.com/#register=...
type registrationLink struct {
	store.GuestRegistrationFormIssue
	Tenant   string `json:"tenant_id"`
	Partner  string `json:"partner_id"`
	Fragment string `json:"link_fragment"`
}

// runGuestRegistration is the CLI face of the sign-up routes: the same store
// calls, so PostgreSQL re-checks every transition.
// guest-registration-publish writes the form's link secret, and
// guest-registration-approve the approval's passcode, to a new protected
// file and print only the form or decision. People asking for access use the
// form's link over HTTPS with a browser or any stock client, not this CLI.
func runGuestRegistration(ctx context.Context, command string, o shareCLI, stdout io.Writer) error {
	if !store.ValidID(o.Tenant) || !store.ValidID(o.Partner) {
		return store.ErrRegistrationInput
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
	var form store.GuestRegistrationFormInput
	var approve store.GuestRegistrationApproveInput
	switch command {
	case "guest-registration-publish", "guest-registration-approve":
		if _, statErr := os.Lstat(o.Output); !os.IsNotExist(statErr) {
			return errors.New("guest sign-up output must be a new file")
		}
		if command == "guest-registration-publish" {
			err = readRegistrationRequest(o.Input, 4<<10, &form)
		} else {
			err = readRegistrationRequest(o.Input, 1<<10, &approve)
		}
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
	case "guest-registration-publish":
		var issue *store.GuestRegistrationFormIssue
		if issue, err = db.PublishGuestRegistrationForm(ctx, scope, o.Key, form); err == nil {
			if issue.Replayed {
				result = map[string]any{"form": issue.Form, "replayed": true, "output": nil}
			} else if err = writeArtifact(o.Output, registrationLink{GuestRegistrationFormIssue: *issue, Tenant: o.Tenant, Partner: o.Partner,
				Fragment: "#register=" + o.Tenant + "/" + o.Partner + "/" + issue.Form.ID + "/" + issue.Secret}); err == nil {
				result = map[string]any{"form": issue.Form, "replayed": false, "output": o.Output}
			}
		}
	case "guest-registration-list":
		result, err = db.GuestRegistrations(ctx, scope)
	case "guest-registration-close":
		result, err = db.CloseGuestRegistrationForm(ctx, scope, o.Key, o.ID)
	case "guest-registration-approve":
		var approval *store.GuestRegistrationApproval
		if approval, err = db.ApproveGuestRegistration(ctx, scope, o.Key, o.ID, approve); err == nil {
			decision := map[string]any{"request": approval.Request, "guest": approval.Guest, "invitation": approval.Invitation, "replayed": approval.Replayed, "output": nil}
			if !approval.Replayed {
				if err = writeArtifact(o.Output, approval); err == nil {
					decision["output"] = o.Output
				}
			}
			result = decision
		}
	case "guest-registration-decline":
		result, err = db.DeclineGuestRegistration(ctx, scope, o.Key, o.ID)
	default:
		err = store.ErrRegistrationInput
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(stdout).Encode(result)
}

func readRegistrationRequest(path string, limit int64, target any) error {
	if err := readPackageRequest(path, limit, target); errors.Is(err, store.ErrPackageInput) {
		return store.ErrRegistrationInput
	} else if err != nil {
		return errors.New("cannot open guest sign-up request reference")
	}
	return nil
}
