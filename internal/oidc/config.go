// Package oidc signs people in through an OpenID Connect identity provider.
// Like a hotel front desk that accepts a passport: the IdP (the passport
// office) vouches for who the person is and which groups they belong to;
// freightctl checks the passport is genuine, meant for this desk and issued
// just now, then hands out a room key (a short-lived account credential and
// browser session) that opens only the rooms their groups were delegated.
package oidc

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/ctlplne/freightctl/internal/delegation"
	"github.com/ctlplne/freightctl/internal/store"
)

var ErrConfiguration = errors.New("invalid OIDC sign-in configuration")

// CallbackPath is the only redirect path freightctl registers with an IdP.
const (
	StartPath    = "/v1/oidc/start"
	CallbackPath = "/v1/oidc/callback"
)

// Role delegates freightctl permissions under one namespace root to members
// of one IdP group.
type Role = delegation.Role

type Config struct {
	Schema  int    `json:"schema_version"`
	Tenant  string `json:"tenant"`
	Partner string `json:"partner"`
	// Issuer must equal the discovery document's issuer and every ID token's iss.
	Issuer          string   `json:"issuer"`
	ClientID        string   `json:"client_id"`
	ClientSecretRef string   `json:"client_secret_reference"`
	RedirectURL     string   `json:"redirect_url"`
	IssuerCAFile    string   `json:"issuer_ca_file,omitempty"`
	ManagerTokenRef string   `json:"manager_token_reference"`
	CookieKeyRef    string   `json:"cookie_key_reference"`
	GroupsClaim     string   `json:"groups_claim,omitempty"`
	ExtraScopes     []string `json:"extra_scopes,omitempty"`
	Roles           []Role   `json:"roles"`
	AccountLifetime int      `json:"account_lifetime_seconds,omitempty"`
	// RequireACR makes sign-in need an extra step at the IdP, such as an
	// authenticator code: freightctl asks for these authentication context
	// classes (acr_values) and refuses an ID token whose acr is not one of
	// them, whatever the IdP did. Empty: any acr is accepted.
	RequireACR []string `json:"require_acr,omitempty"`
	// RequireAMR lists authentication methods (RFC 8176 amr values, such as
	// "otp" or "mfa") that must all appear in the ID token's amr. There is
	// no standard way to ask for them: the IdP's own policy must apply them,
	// and freightctl only checks. Empty: any amr is accepted.
	RequireAMR []string `json:"require_amr,omitempty"`
}

var (
	clientIDPattern = regexp.MustCompile(`^[\x21-\x7e]{1,255}$`)
	scopePattern    = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,64}$`)
	claimPattern    = regexp.MustCompile(`^[A-Za-z0-9_.:/-]{1,128}$`)
	// acrPattern is one authentication context class reference: printable
	// ASCII without spaces, because acr_values separates them with spaces.
	acrPattern = regexp.MustCompile(`^[\x21-\x7e]{1,255}$`)
	// amrPattern is one authentication method reference, such as "otp".
	amrPattern = regexp.MustCompile(`^[\x21-\x7e]{1,64}$`)
)

func ParseConfig(r io.Reader) (*Config, error) {
	data, err := io.ReadAll(io.LimitReader(r, 64<<10+1))
	if err != nil || len(data) > 64<<10 {
		return nil, ErrConfiguration
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	var c Config
	if d.Decode(&c) != nil || d.More() {
		return nil, ErrConfiguration
	}
	if c.GroupsClaim == "" {
		c.GroupsClaim = "groups"
	}
	if c.AccountLifetime == 0 {
		c.AccountLifetime = 900
	}
	issuer, err1 := url.Parse(c.Issuer)
	redirect, err2 := url.Parse(c.RedirectURL)
	if c.Schema != 1 || !store.ValidID(c.Tenant) || !store.ValidID(c.Partner) || err1 != nil || err2 != nil ||
		issuer.Scheme != "https" || issuer.Host == "" || issuer.RawQuery != "" || issuer.Fragment != "" || issuer.User != nil || strings.HasSuffix(c.Issuer, "/") ||
		redirect.Scheme != "https" || redirect.Host == "" || redirect.Path != CallbackPath || redirect.RawQuery != "" || redirect.Fragment != "" || redirect.User != nil ||
		!clientIDPattern.MatchString(c.ClientID) || c.ClientSecretRef == "" || c.ManagerTokenRef == "" || c.CookieKeyRef == "" ||
		!claimPattern.MatchString(c.GroupsClaim) || len(c.ExtraScopes) > 8 ||
		c.AccountLifetime < 10 || c.AccountLifetime > 86400 {
		return nil, ErrConfiguration
	}
	for _, s := range c.ExtraScopes {
		if !scopePattern.MatchString(s) || s == "openid" {
			return nil, ErrConfiguration
		}
	}
	if len(c.RequireACR) > 8 {
		return nil, ErrConfiguration
	}
	for i, a := range c.RequireACR {
		if !acrPattern.MatchString(a) || slices.Contains(c.RequireACR[:i], a) {
			return nil, ErrConfiguration
		}
	}
	if len(c.RequireAMR) > 8 {
		return nil, ErrConfiguration
	}
	for i, m := range c.RequireAMR {
		if !amrPattern.MatchString(m) || slices.Contains(c.RequireAMR[:i], m) {
			return nil, ErrConfiguration
		}
	}
	if delegation.ValidateRoles(c.Roles) != nil {
		return nil, ErrConfiguration
	}
	return &c, nil
}

// delegate returns the permissions and root granted by the matching roles.
func (c *Config) delegate(groups []string) ([]string, string, error) {
	return delegation.Delegate(c.Roles, groups)
}
