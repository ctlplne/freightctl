package main

import (
	"context"
	"errors"
	"os"

	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

func runActivityReportExport(ctx context.Context, o auditHistoryOptions, key string, maxEvents, maxBytes int, output string) error {
	if !store.ValidID(o.Tenant) || !store.ValidID(o.Partner) {
		return store.ErrExchangeInput
	}
	if output == "" {
		return store.ErrExchangeInput
	}
	if _, err := os.Lstat(output); !os.IsNotExist(err) {
		return errors.New("artifact output must be a new file")
	}
	input, err := secure.ReadSecret(o.Input, 8<<10)
	if err != nil {
		return errors.New("activity report selectors must be a protected bounded regular file")
	}
	r, err := store.DecodeActivityReport(input.Bytes)
	input.Close()
	if err != nil {
		return err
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
	envelope, err := (&audit.Service{DB: db, KeyFile: key, MaxEvents: maxEvents, MaxBytes: maxBytes}).ExportActivityReport(ctx, scope, *r)
	if err != nil {
		return err
	}
	return writeArtifact(output, envelope)
}
