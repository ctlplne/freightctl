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

	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/vpath"
)

var ErrConfiguration = errors.New("invalid OIDC sign-in configuration")

// CallbackPath is the only redirect path freightctl registers with an IdP.
const (
	StartPath    = "/v1/oidc/start"
	CallbackPath = "/v1/oidc/callback"
)

// Role delegates freightctl permissions under one namespace root to members
// of one IdP group. The configured manager credential must itself hold every
// permission it delegates.
type Role struct {
	Group       string   `json:"group"`
	Permissions []string `json:"permissions"`
	Root        string   `json:"namespace_root"`
}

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
}

var (
	clientIDPattern = regexp.MustCompile(`^[\x21-\x7e]{1,255}$`)
	scopePattern    = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,64}$`)
	claimPattern    = regexp.MustCompile(`^[A-Za-z0-9_.:/-]{1,128}$`)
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
		!claimPattern.MatchString(c.GroupsClaim) || len(c.ExtraScopes) > 8 || len(c.Roles) < 1 || len(c.Roles) > 64 ||
		c.AccountLifetime < 10 || c.AccountLifetime > 86400 {
		return nil, ErrConfiguration
	}
	for _, s := range c.ExtraScopes {
		if !scopePattern.MatchString(s) || s == "openid" {
			return nil, ErrConfiguration
		}
	}
	groups := map[string]bool{}
	for i := range c.Roles {
		r := &c.Roles[i]
		root, err := vpath.Canonical(r.Root)
		if r.Group == "" || len(r.Group) > 255 || groups[r.Group] || err != nil || root != r.Root || vpath.ControlPath(root) ||
			len(r.Permissions) < 1 || len(r.Permissions) > len(store.DefaultPermissions) {
			return nil, ErrConfiguration
		}
		groups[r.Group] = true
		r.Permissions = slices.Clone(r.Permissions)
		slices.Sort(r.Permissions)
		for j, p := range r.Permissions {
			if !slices.Contains(store.DefaultPermissions, p) || (j > 0 && r.Permissions[j-1] == p) {
				return nil, ErrConfiguration
			}
		}
	}
	return &c, nil
}

// delegate returns the permissions and root granted by the matching roles.
// Groups that grant different roots are ambiguous and refused.
func (c *Config) delegate(groups []string) ([]string, string, error) {
	var perms []string
	root := ""
	for _, r := range c.Roles {
		if !slices.Contains(groups, r.Group) {
			continue
		}
		if root != "" && root != r.Root {
			return nil, "", ErrAmbiguousRole
		}
		root = r.Root
		for _, p := range r.Permissions {
			if !slices.Contains(perms, p) {
				perms = append(perms, p)
			}
		}
	}
	if root == "" {
		return nil, "", ErrNoRole
	}
	slices.Sort(perms)
	return perms, root, nil
}
