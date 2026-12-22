package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"os/signal"
	"path/filepath"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/protectedfs"
	"github.com/ctlplne/freightctl/internal/store"
)

var errImportList = errors.New("account import list has problems; nothing was created")

type importedAccount struct {
	store.ImportRow
	AccountID   string `json:"account_id"`
	TokenFile   string `json:"token_file,omitempty"`
	Outcome     string `json:"outcome"`
	TokenSignIn bool   `json:"token_signs_in"`
}

type importReport struct {
	TemplateID       string            `json:"template_id"`
	TemplateRevision int64             `json:"template_revision"`
	TokenDir         string            `json:"token_dir"`
	Accounts         []importedAccount `json:"accounts"`
	Stopped          string            `json:"stopped,omitempty"`
}

// account-import makes an account from one reviewed template revision for
// each person in a list (one label per line, or a CSV with a "label"
// column). Each account gets its own new credential file in -token-dir;
// only digests reach SQL. Account IDs and request keys are derived from the
// template and label, so running the same list again (here or in the
// browser) replays the accounts already made. A list with any problem
// creates nothing; a changed or retired template stops the import.
func runAccountImport(args []string, stdout, stderr io.Writer) error {
	f := flag.NewFlagSet("account-import", flag.ContinueOnError)
	f.SetOutput(stderr)
	tenant := f.String("tenant", "", "tenant UUID")
	partner := f.String("partner", "", "partner UUID")
	dsn := f.String("dsn-file", ".private/pg-runtime.dsn", "protected runtime database reference")
	token := f.String("token-file", "", "protected credential of an account manager")
	templateID := f.String("template", "", "account template UUID")
	revision := f.Int64("template-revision", 0, "the template revision you reviewed")
	source := f.String("source-file", "", "protected list: one label per line, or CSV with a label column")
	tokenDir := f.String("token-dir", "", "private folder for the new accounts' credential files")
	out := f.String("out", "", "new file for the JSON result")
	maxEntries := f.Int("namespace-max-entries", store.DefaultNamespaceEntries, "partner namespace entry bound for new home folders")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || !store.ValidID(*tenant) || !store.ValidID(*partner) || *token == "" || !store.ValidID(*templateID) || *revision < 1 || *source == "" || *tokenDir == "" || *out == "" || *maxEntries < 1 {
		return store.ErrTemplateInput
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	credential, err := secure.ReadSecret(*token, 64)
	if err != nil {
		return err
	}
	scope := store.Scope{Tenant: *tenant, Partner: *partner, TokenHash: secure.Digest(credential.Bytes)}
	credential.Close()
	list, err := secure.ReadSecret(*source, store.MaxImportBytes+1)
	if err != nil {
		return err
	}
	defer list.Close()
	db, err := store.Open(ctx, *dsn)
	if err != nil {
		return err
	}
	defer db.Pool.Close()
	templates, err := db.AccountTemplates(ctx, scope)
	if err != nil {
		return err
	}
	var tmpl *store.AccountTemplate
	for i := range templates {
		if templates[i].ID == *templateID {
			tmpl = &templates[i]
		}
	}
	switch {
	case tmpl == nil:
		return store.ErrTemplateNotFound
	case tmpl.State != "active":
		return store.ErrTemplateRetired
	case tmpl.Revision != *revision:
		return store.ErrRevision
	}
	rows, problems := store.PlanAccountImport(list.Bytes, *tmpl, store.MaxImportRows)
	if len(problems) > 0 {
		json.NewEncoder(stdout).Encode(map[string]any{"problems": problems})
		return errImportList
	}
	if err = protectedfs.EnsureDirectory(*tokenDir); err != nil {
		return err
	}
	report := importReport{TemplateID: tmpl.ID, TemplateRevision: tmpl.Revision, TokenDir: *tokenDir}
	counts := map[string]int{}
	for _, row := range rows {
		id := store.ImportAccountID(*tenant, *partner, tmpl.ID, row.Label)
		a := importedAccount{ImportRow: row, AccountID: id, TokenFile: filepath.Join(*tokenDir, "freightctl-"+id+".token")}
		// One credential file per account, kept when the list runs again.
		fresh := false
		if _, err = os.Lstat(a.TokenFile); errors.Is(err, os.ErrNotExist) {
			err, fresh = secure.WriteToken(a.TokenFile), true
		}
		if err != nil {
			report.Stopped = "credential file: " + err.Error()
			break
		}
		secret, err := secure.ReadSecret(a.TokenFile, 64)
		if err != nil {
			report.Stopped = "credential file: " + err.Error()
			break
		}
		digest := secure.Digest(secret.Bytes)
		secret.Close()
		made, err := db.CreateAccountFromTemplate(ctx, scope, store.ImportRequestKey(tmpl.ID, row.Label),
			store.TemplateAccountInput{TemplateID: tmpl.ID, TemplateRevision: tmpl.Revision, ID: id, Label: row.Label, CredentialHash: digest}, *maxEntries)
		switch {
		case err == nil && !made.Replayed:
			a.Outcome = "created"
		case err == nil:
			a.Outcome = "replayed"
		case errors.Is(err, store.ErrExists):
			a.Outcome, a.TokenFile = "refused_exists", ""
		case errors.Is(err, store.ErrTemplateInput):
			a.Outcome, a.TokenFile = "refused_invalid", ""
		default:
			report.Stopped = err.Error()
		}
		if report.Stopped != "" {
			break
		}
		if a.Outcome == "created" || a.Outcome == "replayed" {
			// The report says whether this file really signs in as this
			// account: a replay of an account an earlier import made with
			// another credential does not.
			who, err := db.Identity(ctx, store.Scope{Tenant: *tenant, Partner: *partner, TokenHash: digest})
			a.TokenSignIn = err == nil && who.Actor == id
			if !a.TokenSignIn {
				a.Outcome, a.TokenFile = "replayed_other_credential", ""
			}
		}
		if a.TokenFile == "" && fresh {
			// A file made in this run that opens no account is removed;
			// files from earlier runs are left alone.
			os.Remove(filepath.Join(*tokenDir, "freightctl-"+id+".token"))
		}
		counts[a.Outcome]++
		report.Accounts = append(report.Accounts, a)
	}
	if _, err = writeResult(*out, report); err != nil {
		return err
	}
	json.NewEncoder(stdout).Encode(map[string]any{"outcomes": counts, "report": *out, "stopped": report.Stopped != ""})
	if report.Stopped != "" {
		return errors.New("account import stopped; see the report")
	}
	return nil
}
