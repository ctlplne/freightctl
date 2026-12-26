package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

type sshKeyOptions struct {
	DSN, Token, Tenant, Partner string
	// Account is whose keys they are; without it, those of the account that the
	// credential belongs to.
	Account, Public, Label, ID, RequestKey string
}

// runSSHKeys shows, adds or removes the SSH keys of an account (docs/ssh-keys.md).
func runSSHKeys(ctx context.Context, command string, o sshKeyOptions, stdout io.Writer) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if o.RequestKey != "" && !store.ValidBrowserOperationKey(o.RequestKey) {
		return errors.New("use 1 to 128 letters, digits, dots, colons, dashes or underscores for --idempotency-key")
	}
	var add store.SSHKeyCommand
	switch command {
	case "ssh-key-enroll":
		if o.Public == "" {
			return errors.New("ssh-key-enroll needs --ssh-public-file, the file of the key that ends in .pub")
		}
		public, comment, err := secure.ReadSSHPublicComment(o.Public)
		if err != nil {
			return err
		}
		label := o.Label
		if label == "" { // what ssh-keygen wrote there, such as anna@laptop
			label = strings.ToValidUTF8(comment, "")
		}
		if label == "" {
			label = filepath.Base(o.Public)
		}
		add = store.SSHKeyCommand{Account: o.Account, Label: label, Public: public}
	case "ssh-key-revoke":
		if !store.ValidID(o.ID) {
			return errors.New("ssh-key-revoke needs --ssh-key-id, which ssh-key-list shows")
		}
	}
	credential, err := secure.ReadSecret(o.Token, 64)
	if err != nil {
		return err
	}
	scope := store.Scope{Tenant: o.Tenant, Partner: o.Partner, TokenHash: secure.Digest(bytes.TrimSpace(credential.Bytes))}
	credential.Close()
	db, err := store.Open(ctx, o.DSN)
	if err != nil {
		return err
	}
	defer db.Pool.Close()
	var out any
	switch command {
	case "ssh-key-enroll":
		out, err = db.AddSSHKey(ctx, scope, o.RequestKey, add)
	case "ssh-key-revoke":
		out, err = db.RemoveSSHKey(ctx, scope, o.RequestKey, o.ID)
	default:
		out, err = db.SSHKeys(ctx, scope, o.Account)
	}
	if err != nil {
		return err
	}
	// Keep the original top-level CLI fields for scripts that already
	// consume key_id and revoked. Explicit requests also report replay.
	if r, ok := out.(*store.SSHKeyResult); ok && o.RequestKey == "" {
		out = struct {
			ID          string `json:"key_id"`
			Actor       string `json:"actor_id"`
			Fingerprint string `json:"fingerprint"`
			Event       string `json:"changed_event_id"`
			Revoked     bool   `json:"revoked"`
		}{r.Key.ID, r.Key.AccountID, r.Key.Fingerprint, r.Key.EventID, r.Key.Removed}
	}
	return json.NewEncoder(stdout).Encode(out)
}
