package main

import (
	"errors"
	"os"

	"github.com/ctlplne/freightctl/internal/ldap"
	"github.com/ctlplne/freightctl/internal/oidc"
	"github.com/ctlplne/freightctl/internal/radius"
	"github.com/ctlplne/freightctl/internal/saml"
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

// loadOIDCExchange reads the agent token exchange configuration and the
// protected manager credential it references. A refused configuration stops
// serve rather than silently leaving agent sign-in off.
func loadOIDCExchange(path string, db *store.Store) (*oidc.Exchanger, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("cannot read OIDC token exchange configuration")
	}
	defer f.Close()
	cfg, err := oidc.ParseExchangeConfig(f)
	if err != nil {
		return nil, err
	}
	return oidc.NewExchanger(cfg, db)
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

// loadRADIUS reads the RADIUS sign-in configuration with its pinned CA,
// client certificate, protected client key and manager credential.
func loadRADIUS(path string, db *store.Store) (*radius.Authenticator, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("cannot read RADIUS configuration")
	}
	defer f.Close()
	cfg, err := radius.ParseConfig(f)
	if err != nil {
		return nil, err
	}
	return radius.New(cfg, db)
}

// loadSAML reads the SAML sign-in configuration, the pinned IdP signing
// certificate it names and the protected secrets it references.
func loadSAML(path string, db *store.Store) (*saml.Handler, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("cannot read SAML configuration")
	}
	defer f.Close()
	cfg, err := saml.ParseConfig(f)
	if err != nil {
		return nil, err
	}
	return saml.New(cfg, db)
}
