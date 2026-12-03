package main

import (
	"errors"
	"os"

	"github.com/ctlplne/freightctl/internal/ldap"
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

// loadLDAP reads the directory sign-in configuration and the protected
// service-account password and manager credential it references.
func loadLDAP(path string, db *store.Store) (*ldap.Authenticator, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("cannot read LDAP configuration")
	}
	defer f.Close()
	cfg, err := ldap.ParseConfig(f)
	if err != nil {
		return nil, err
	}
	return ldap.New(cfg, db)
}
