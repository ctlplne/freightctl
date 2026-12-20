// Package saml signs people in through a SAML 2.0 identity provider using
// the Web Browser SSO profile: an HTTP-Redirect AuthnRequest out and an
// HTTP-POST Response back.
//
// Like a sealed letter of introduction carried by the person themselves:
// freightctl writes "please introduce the bearer, reference _abc" and keeps
// the reference in a tamper-proof browser cookie. The identity provider
// (IdP) writes back a letter it signs with a seal freightctl already knows,
// naming the person, their groups, the reference, and that the letter is for
// freightctl only and only for the next few minutes. freightctl never talks
// to the IdP directly; it trusts only the seal, the reference it issued to
// this very browser, and the clock.
package saml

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

var ErrConfiguration = errors.New("invalid SAML sign-in configuration")

const (
	StartPath    = "/v1/saml/start"
	ACSPath      = "/v1/saml/acs"
	MetadataPath = "/v1/saml/metadata"
)

type Role = delegation.Role

type Config struct {
	Schema  int    `json:"schema_version"`
	Tenant  string `json:"tenant"`
	Partner string `json:"partner"`
	// IdPEntityID must equal every assertion's Issuer.
	IdPEntityID string `json:"idp_entity_id"`
	// IdPSSOURL receives the HTTP-Redirect AuthnRequest.
	IdPSSOURL string `json:"idp_sso_url"`
	// IdPCertificateFile is the IdP's signing certificate; its DER SHA-256
	// must equal IdPCertificateSHA256, so replacing the file alone cannot
	// change whom freightctl trusts.
	IdPCertificateFile   string `json:"idp_certificate_file"`
	IdPCertificateSHA256 string `json:"idp_certificate_sha256"`
	// SPEntityID must appear in every AudienceRestriction; ACSURL must be
	// the assertion's Recipient and the response's Destination.
	SPEntityID      string `json:"sp_entity_id"`
	ACSURL          string `json:"acs_url"`
	ManagerTokenRef string `json:"manager_token_reference"`
	CookieKeyRef    string `json:"cookie_key_reference"`
	GroupsAttribute string `json:"groups_attribute,omitempty"`
	EmailAttribute  string `json:"email_attribute,omitempty"`
	Roles           []Role `json:"roles"`
	AccountLifetime int    `json:"account_lifetime_seconds,omitempty"`
	// RequireAuthnContext makes sign-in need an extra step at the IdP, such
	// as an authenticator code: freightctl asks for these authentication
	// context classes (RequestedAuthnContext, exact) and refuses an
	// assertion whose authentication statement names none of them, whatever
	// the IdP did. Empty: any context is accepted.
	RequireAuthnContext []string `json:"require_authn_context,omitempty"`
}

var (
	entityPattern    = regexp.MustCompile(`^[\x21-\x7e]+$`)
	attributePattern = regexp.MustCompile(`^[A-Za-z0-9_.:/-]{1,256}$`)
	hashPattern      = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func httpsURL(raw, path string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && u.Fragment == "" && u.RawQuery == "" &&
		(path == "" || u.Path == path) && u.String() == raw
}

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
	if c.GroupsAttribute == "" {
		c.GroupsAttribute = "groups"
	}
	if c.EmailAttribute == "" {
		c.EmailAttribute = "email"
	}
	if c.AccountLifetime == 0 {
		c.AccountLifetime = 900
	}
	if c.Schema != 1 || !store.ValidID(c.Tenant) || !store.ValidID(c.Partner) ||
		!entityPattern.MatchString(c.IdPEntityID) || !entityPattern.MatchString(c.SPEntityID) || len(c.IdPEntityID) > 1024 || len(c.SPEntityID) > 1024 || c.IdPEntityID == c.SPEntityID ||
		!httpsURL(c.IdPSSOURL, "") || !httpsURL(c.ACSURL, ACSPath) ||
		c.IdPCertificateFile == "" || !hashPattern.MatchString(c.IdPCertificateSHA256) || c.ManagerTokenRef == "" || c.CookieKeyRef == "" ||
		!attributePattern.MatchString(c.GroupsAttribute) || !attributePattern.MatchString(c.EmailAttribute) || c.GroupsAttribute == c.EmailAttribute ||
		strings.ContainsAny(c.IdPEntityID+c.SPEntityID, "<>&\"'") ||
		c.AccountLifetime < 10 || c.AccountLifetime > 86400 {
		return nil, ErrConfiguration
	}
	if delegation.ValidateRoles(c.Roles) != nil {
		return nil, ErrConfiguration
	}
	if len(c.RequireAuthnContext) > 8 {
		return nil, ErrConfiguration
	}
	for i, class := range c.RequireAuthnContext {
		if !entityPattern.MatchString(class) || len(class) > 1024 || strings.ContainsAny(class, "<>&\"'") || slices.Contains(c.RequireAuthnContext[:i], class) {
			return nil, ErrConfiguration
		}
	}
	return &c, nil
}
