package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"

	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

func runActivityReportDefinition(ctx context.Context, action string, o auditHistoryOptions, id, after string, limit int, key string, maxEvents, maxBytes int, output string, stdout io.Writer) error {
	if !store.ValidID(o.Tenant) || !store.ValidID(o.Partner) {
		return store.ErrExchangeInput
	}
	var input *store.ActivityReportDefinitionInput
	if action == "audit-report-definition-save" {
		secret, err := secure.ReadSecret(o.Input, 8<<10)
		if err != nil {
			return errors.New("saved report definition must be a protected bounded regular file")
		}
		input, err = store.DecodeActivityReportDefinition(secret.Bytes)
		secret.Close()
		if err != nil {
			return err
		}
	} else if action == "audit-report-definition-export" {
		if !store.ValidID(id) || output == "" {
			return store.ErrExchangeInput
		}
		if _, err := os.Lstat(output); !os.IsNotExist(err) {
			return errors.New("artifact output must be a new file")
		}
		if _, err := os.Lstat(output + ".selectors.json"); !os.IsNotExist(err) {
			return errors.New("selector output must be a new file")
		}
	} else if action == "audit-report-definition-list" {
		if after != "" && !store.ValidID(after) || limit < 1 || limit > 100 {
			return store.ErrLimit
		}
	} else if action == "audit-report-definition-status" {
		if !store.ValidID(id) {
			return store.ErrExchangeInput
		}
	} else {
		return store.ErrExchangeInput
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
	switch action {
	case "audit-report-definition-save":
		d, err := db.CreateActivityReportDefinition(ctx, scope, *input)
		if err != nil {
			return err
		}
		return json.NewEncoder(stdout).Encode(d)
	case "audit-report-definition-list":
		page, err := db.ActivityReportDefinitions(ctx, scope, after, limit)
		if err != nil {
			return err
		}
		return json.NewEncoder(stdout).Encode(page)
	case "audit-report-definition-status":
		d, err := db.ActivityReportDefinition(ctx, scope, id)
		if err != nil {
			return err
		}
		return json.NewEncoder(stdout).Encode(d)
	case "audit-report-definition-export":
		request, err := db.ResolveActivityReportDefinition(ctx, scope, id)
		if err != nil {
			return err
		}
		envelope, err := (&audit.Service{DB: db, KeyFile: key, MaxEvents: maxEvents, MaxBytes: maxBytes}).ExportActivityReport(ctx, scope, request)
		if err != nil {
			return err
		}
		if err = writeArtifact(output+".selectors.json", request); err != nil {
			return err
		}
		return writeArtifact(output, envelope)
	}
	return store.ErrExchangeInput
}
