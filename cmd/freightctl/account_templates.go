package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// runAccountTemplates is the CLI face of account templates and account
// groups: the same store calls, so PostgreSQL re-checks every change.
// account-group-save takes {"operation","id","expected_revision","group":{"label","members"}}.
// account-template-save takes {"operation","id","expected_revision","template"}.
// account-create-from-template takes {"template_id","template_revision","id","label"}
// and the new account's credential from -new-token-file (made with
// freightctl token), sending only its digest.
func runAccountTemplates(ctx context.Context, command string, o shareCLI, newToken string, maxEntries int, stdout io.Writer) error {
	if !store.ValidID(o.Tenant) || !store.ValidID(o.Partner) {
		return store.ErrTemplateInput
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
	var change store.AccountTemplateCommand
	var make store.TemplateAccountInput
	var group store.AccountGroupCommand
	var alias struct {
		AccountID string `json:"account_id"`
		Alias     string `json:"alias"`
	}
	switch command {
	case "sftp-alias-set":
		if readRegistrationRequest(o.Input, 1<<10, &alias) != nil {
			return store.ErrAccountInput
		}
	case "account-group-save":
		if readRegistrationRequest(o.Input, 64<<10, &group) != nil {
			return store.ErrGroupInput
		}
	case "account-template-save":
		if readRegistrationRequest(o.Input, 4<<10, &change) != nil {
			return store.ErrTemplateInput
		}
	case "account-create-from-template":
		if readRegistrationRequest(o.Input, 2<<10, &make) != nil || make.CredentialHash != "" {
			return store.ErrTemplateInput
		}
		credential, err := secure.ReadSecret(newToken, 64)
		if err != nil {
			return errors.New("account-create-from-template needs -new-token-file with the new account's credential")
		}
		if len(credential.Bytes) != 64 {
			credential.Close()
			return store.ErrTemplateInput
		}
		make.CredentialHash = secure.Digest(credential.Bytes)
		credential.Close()
	}
	db, err := store.Open(ctx, o.DSN)
	if err != nil {
		return err
	}
	defer db.Pool.Close()
	var result any
	switch command {
	case "account-template-list":
		var list []store.AccountTemplate
		if list, err = db.AccountTemplates(ctx, scope); err == nil {
			result = map[string]any{"templates": list, "limit": 200}
		}
	case "account-template-save":
		result, err = db.ChangeAccountTemplate(ctx, scope, change)
	case "account-create-from-template":
		result, err = db.CreateAccountFromTemplate(ctx, scope, o.Key, make, maxEntries)
	case "account-group-list":
		var list []store.AccountGroup
		if list, err = db.AccountGroups(ctx, scope); err == nil {
			result = map[string]any{"groups": list, "limit": 200}
		}
	case "account-group-save":
		result, err = db.ChangeAccountGroup(ctx, scope, group)
	case "sftp-alias-list":
		result, err = db.SFTPLoginAliases(ctx, scope, "", 200)
	case "sftp-alias-set":
		if err = db.SetSFTPLoginAlias(ctx, scope, alias.Alias, alias.AccountID); err == nil {
			result = alias
		}
	default:
		err = store.ErrTemplateInput
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(stdout).Encode(result)
}
