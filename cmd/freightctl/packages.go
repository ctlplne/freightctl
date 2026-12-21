package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

// runPackage is the CLI face of the guest-package routes: the same store
// calls, so PostgreSQL re-checks every transition. package-create writes the
// link secret and passcode to a new protected file and prints only the
// package. package-approve and package-reject read the exact manifest
// SHA-256 the approver reviewed (from package-status) from a request file.
// package-approval-rule shows the partner's rule (how many different
// approvers each package needs) and package-approval-rule-set changes it
// from {"expected_revision":N,"approvers":1|2} (account managers only).
// Recipients use HTTPS with any stock client, not this CLI.
func runPackage(ctx context.Context, command string, o shareCLI, stdout io.Writer) error {
	if !store.ValidID(o.Tenant) || !store.ValidID(o.Partner) {
		return store.ErrPackageInput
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
	var in store.PackageInput
	var decision store.PackageDecision
	var rule store.PackageApprovalPolicyInput
	switch command {
	case "package-create":
		if _, statErr := os.Lstat(o.Output); !os.IsNotExist(statErr) {
			return errors.New("package output must be a new file")
		}
		err = readPackageRequest(o.Input, 16<<10, &in)
	case "package-approve", "package-reject":
		err = readPackageRequest(o.Input, 1<<10, &decision)
	case "package-approval-rule-set":
		err = readPackageRequest(o.Input, 1<<10, &rule)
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
	case "package-create":
		var issue *store.PackageIssue
		if issue, err = db.CreatePackage(ctx, scope, o.Key, in); err == nil {
			if issue.Replayed {
				result = map[string]any{"package": issue.Package, "replayed": true, "output": nil}
			} else if err = writeArtifact(o.Output, issue); err == nil {
				result = map[string]any{"package": issue.Package, "replayed": false, "output": o.Output}
			}
		}
	case "package-list":
		var list []store.Package
		if list, err = db.Packages(ctx, scope); err == nil {
			result = map[string]any{"packages": list, "limit": 100}
		}
	case "package-status":
		result, err = db.PackageStatus(ctx, scope, o.ID)
	case "package-approve", "package-reject":
		result, err = db.DecidePackage(ctx, scope, o.Key, o.ID, command == "package-approve", decision)
	case "package-recall":
		result, err = db.RecallPackage(ctx, scope, o.Key, o.ID)
	case "package-approval-rule":
		result, err = db.PackageApprovalPolicy(ctx, scope)
	case "package-approval-rule-set":
		result, err = db.SetPackageApprovalPolicy(ctx, scope, o.Key, rule)
	default:
		err = store.ErrPackageInput
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(stdout).Encode(result)
}

func readPackageRequest(path string, limit int64, target any) error {
	f, err := os.Open(path)
	if err != nil {
		return errors.New("cannot open package request reference")
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > limit {
		return store.ErrPackageInput
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return err
	}
	if workflow.Decode(data, target) != nil {
		return store.ErrPackageInput
	}
	return nil
}
