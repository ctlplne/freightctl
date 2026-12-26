package migration

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/vpath"
)

// Account import gives each selected SFTPGo user a freightctl account whose
// folder is where that user's files were copied, with permissions mapped
// from the user's root permissions and its SSH keys enrolled, so the same
// key signs in after the cut-over. Think of new house keys cut to open the
// same rooms the old keys did, and no more: anything the old lock did that
// the new one cannot is written on the list, not quietly widened.

type sftpgoUserDump struct {
	Users []struct {
		Username       string              `json:"username"`
		Status         *int                `json:"status"`
		Permissions    map[string][]string `json:"permissions"`
		PublicKeys     []string            `json:"public_keys"`
		Password       string              `json:"password"`
		VirtualFolders []json.RawMessage   `json:"virtual_folders"`
		Groups         []json.RawMessage   `json:"groups"`
		QuotaSize      int64               `json:"quota_size"`
		QuotaFiles     int64               `json:"quota_files"`
		ExpirationDate int64               `json:"expiration_date"`
		Filters        map[string]any      `json:"filters"`
	} `json:"users"`
}

// ImportedAccount is what the import did for one SFTPGo user.
type ImportedAccount struct {
	SourceUser  string   `json:"source_user"`
	Outcome     string   `json:"outcome"`
	AccountID   string   `json:"account_id,omitempty"`
	Login       string   `json:"sftp_login,omitempty"`
	Root        string   `json:"namespace_root,omitempty"`
	Permissions []string `json:"permissions,omitempty"`
	Keys        []string `json:"enrolled_key_fingerprints,omitempty"`
	TokenFile   string   `json:"token_file,omitempty"`
	Alias       string   `json:"sftp_login_alias,omitempty"`
	NotImported []string `json:"not_imported"`
}

// AccountImport is the whole result.
type AccountImport struct {
	Schema   int               `json:"schema_version"`
	Accounts []ImportedAccount `json:"accounts"`
}

// ImportOptions names where accounts land and where their new tokens go.
type ImportOptions struct {
	Users      []string // SFTPGo usernames to import
	TargetRoot string   // each user's folder is TargetRoot/<username>
	TokenDir   string   // a new 0700 folder of new 0600 token files
}

var ErrImportInput = errors.New("account import needs users, an absolute target root and a private token folder")

// mapPermissions maps an SFTPGo root permission list to freightctl's:
// list (see names) is list, download is read, upload and overwrite are
// write, and creating, renaming or deleting entries is manage_paths. "*" is
// all four. Anything with no equivalent is noted, never granted.
func mapPermissions(perms []string) ([]string, []string) {
	have := map[string]bool{}
	var notes []string
	for _, p := range perms {
		switch p {
		case "*":
			have["list"], have["read"], have["write"], have["manage_paths"] = true, true, true, true
		case "list":
			have["list"] = true
		case "download":
			have["read"] = true
		case "upload", "overwrite":
			have["write"] = true
		case "delete", "delete_files", "delete_dirs", "rename", "rename_files", "rename_dirs", "create_dirs":
			have["manage_paths"] = true
		default:
			notes = append(notes, "permission "+p+" has no freightctl equivalent")
		}
	}
	var out []string
	for _, p := range []string{"list", "read", "write", "manage_paths"} {
		if have[p] {
			out = append(out, p)
		}
	}
	return out, notes
}

// ImportSFTPGoAccounts reads a format-17 dump (the same file the planner
// reads) and imports the selected users with the manager's credential.
// Running it again finds the same accounts and keys and changes nothing.
func ImportSFTPGoAccounts(ctx context.Context, svc *custody.Service, manager store.Scope, dump []byte, o ImportOptions) (*AccountImport, error) {
	root, err := vpath.Canonical(o.TargetRoot)
	if err != nil || root != o.TargetRoot || root == "/" || len(o.Users) == 0 || len(o.Users) > 1000 || o.TokenDir == "" {
		return nil, ErrImportInput
	}
	if err = os.MkdirAll(o.TokenDir, 0o700); err != nil {
		return nil, err
	}
	if st, err := os.Lstat(o.TokenDir); err != nil || !st.IsDir() || st.Mode().Perm() != 0o700 {
		return nil, errors.New("the token folder must be a directory private to this account (mode 0700)")
	}
	var d sftpgoUserDump
	dec := json.NewDecoder(bytes.NewReader(dump))
	if err = dec.Decode(&d); err != nil {
		return nil, ErrImportInput
	}
	wanted := map[string]bool{}
	for _, u := range o.Users {
		wanted[u] = true
	}
	out := &AccountImport{Schema: 1, Accounts: []ImportedAccount{}}
	found := map[string]bool{}
	for _, u := range d.Users {
		if !wanted[u.Username] {
			continue
		}
		found[u.Username] = true
		a := ImportedAccount{SourceUser: u.Username, NotImported: []string{}}
		if u.Status == nil || *u.Status != 1 {
			a.Outcome = "skipped_disabled"
			out.Accounts = append(out.Accounts, a)
			continue
		}
		folder, err := vpath.Resolve(root, "/"+u.Username)
		if err != nil || strings.Contains(u.Username, "/") {
			a.Outcome = "refused_name"
			out.Accounts = append(out.Accounts, a)
			continue
		}
		perms, notes := mapPermissions(u.Permissions["/"])
		a.NotImported = append(a.NotImported, notes...)
		var sub []string
		for p := range u.Permissions {
			if p != "/" {
				sub = append(sub, p)
			}
		}
		sort.Strings(sub)
		for _, p := range sub {
			a.NotImported = append(a.NotImported, "per-folder permissions on "+p+" (review; the account has its root permissions everywhere)")
		}
		if u.Password != "" {
			a.NotImported = append(a.NotImported, "password sign-in (the account signs in with its SSH keys or its new token)")
		}
		if len(u.VirtualFolders) > 0 {
			a.NotImported = append(a.NotImported, "virtual folders")
		}
		if len(u.Groups) > 0 {
			a.NotImported = append(a.NotImported, "group memberships")
		}
		if u.QuotaSize > 0 || u.QuotaFiles > 0 {
			a.NotImported = append(a.NotImported, "quotas")
		}
		if u.ExpirationDate > 0 {
			a.NotImported = append(a.NotImported, "expiration date")
		}
		if len(u.Filters) > 0 {
			a.NotImported = append(a.NotImported, "filters (allowed IPs, protocols, file patterns and other limits; review)")
		}
		if len(perms) == 0 {
			a.Outcome = "refused_no_permissions"
			out.Accounts = append(out.Accounts, a)
			continue
		}
		// The folder exists before the account, so it can be its root.
		if _, err = svc.MakeDirectoryIfAbsent(ctx, manager, "import-dir:"+secure.Digest([]byte(folder)), root); err != nil && !errors.Is(err, store.ErrExists) {
			return out, err
		}
		// The account's root folder must exist before the account and is
		// therefore owned by the manager. Mode 0770 gives the account (a
		// non-owner) the group bits, so it can work in its own root and
		// owns everything it creates there, such as the files it copies
		// with its own credential.
		shared := uint32(0o770)
		if _, err = svc.PathCommand(ctx, manager, "import-dir:"+secure.Digest([]byte(folder+"\n")), store.PathCommand{Operation: "mkdir", Path: folder, Mode: &shared}); err != nil && !errors.Is(err, store.ErrExists) {
			return out, err
		}
		// One token per imported account, kept on a rerun.
		token := filepath.Join(o.TokenDir, u.Username+".token")
		if _, err = os.Lstat(token); errors.Is(err, os.ErrNotExist) {
			if err = secure.WriteToken(token); err != nil {
				return out, err
			}
		}
		secret, err := secure.ReadSecret(token, 64)
		if err != nil {
			return out, err
		}
		credential := secure.Digest(secret.Bytes)
		secret.Close()
		id := store.AccountIDFor("sftpgo-import:" + manager.Tenant + "/" + manager.Partner + "/" + u.Username)
		r, err := svc.DB.ChangeAccount(ctx, manager, "import-sftpgo-"+secure.Digest([]byte(u.Username))[:48], store.AccountCommand{Operation: "create", ID: id,
			CredentialHash: credential, Policy: &store.AccountPolicy{Label: "Imported from SFTPGo user " + u.Username, Root: folder, Permissions: perms}})
		if err != nil {
			return out, err
		}
		a.AccountID, a.Root, a.Permissions, a.TokenFile = r.Account.ID, folder, perms, token
		a.Login = manager.Tenant + "." + manager.Partner + "." + r.Account.ID
		// The partner keeps its username: a listener configured for this
		// tenant and partner resolves it to the new account.
		if store.ValidSFTPLoginAlias(u.Username) {
			switch err = svc.DB.SetSFTPLoginAlias(ctx, manager, u.Username, r.Account.ID); {
			case err == nil:
				a.Alias = u.Username
			case errors.Is(err, store.ErrConflict):
				a.NotImported = append(a.NotImported, "the username as an SFTP login alias (already used for another account)")
			default:
				return out, err
			}
		} else {
			a.NotImported = append(a.NotImported, "the username as an SFTP login alias (not a plain name)")
		}
		for _, line := range u.PublicKeys {
			public, err := secure.ParseSSHAuthorizedKey([]byte(line))
			if err != nil {
				a.NotImported = append(a.NotImported, "an SSH key outside freightctl's key policy")
				continue
			}
			key, err := svc.DB.AddSSHKey(ctx, manager, "", store.SSHKeyCommand{Account: r.Account.ID, Label: "Imported from SFTPGo", Public: public})
			if errors.Is(err, store.ErrSSHKeyTaken) {
				a.NotImported = append(a.NotImported, "an SSH key that was registered here before")
				continue
			}
			if err != nil {
				return out, err
			}
			a.Keys = append(a.Keys, key.Key.Fingerprint)
		}
		a.Outcome = "imported"
		if r.Replayed {
			a.Outcome = "already_imported"
		}
		out.Accounts = append(out.Accounts, a)
	}
	for _, u := range o.Users {
		if !found[u] {
			out.Accounts = append(out.Accounts, ImportedAccount{SourceUser: u, Outcome: "not_in_dump", NotImported: []string{}})
		}
	}
	return out, nil
}
