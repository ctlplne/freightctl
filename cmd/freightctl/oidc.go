package main

import (
	"errors"
	"os"

	"github.com/ctlplne/freightctl/internal/oidc"
	"github.com/ctlplne/freightctl/internal/store"
)

// loadOIDC reads the sign-in configuration and the protected secrets it
// references. A refused configuration stops serve rather than silently
// leaving directory sign-in off.
func loadOIDC(path string, db *store.Store) (*oidc.Handler, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("cannot read OIDC configuration")
	}
	defer f.Close()
	cfg, err := oidc.ParseConfig(f)
	if err != nil {
		return nil, err
	}
	return oidc.New(cfg, db)
}
