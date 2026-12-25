package oidc

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/ctlplne/freightctl/internal/delegation"
)

// Refusals the API turns into stable error codes.
var (
	ErrState         = errors.New("sign-in attempt expired or does not belong to this browser")
	ErrProvider      = errors.New("identity provider refused or is unavailable")
	ErrToken         = errors.New("ID token not accepted")
	ErrMFA           = errors.New("the identity provider did not confirm the sign-in step this workspace requires")
	ErrNoRole        = delegation.ErrNoRole
	ErrAmbiguousRole = delegation.ErrAmbiguousRole
	ErrRevoked       = delegation.ErrRevoked
)

// Unconfirmed is ErrMFA together with what the provider did confirm. The
// person is told only that the step is missing; the operator's log names the
// class and the methods, because they say which setting to look at.
type Unconfirmed struct {
	ACR string
	AMR []string
}

func (e *Unconfirmed) Error() string { return ErrMFA.Error() }
func (e *Unconfirmed) Unwrap() error { return ErrMFA }

// clockSkew tolerates small clock differences between IdP and freightctl.
const clockSkew = 60 * time.Second

type Claims struct {
	Subject string
	Email   string
	Groups  []string
	// ACR is the authentication context class the IdP says it satisfied,
	// empty when the token names none or names it in a form freightctl does
	// not accept (not a string, empty, a space, or over 255 bytes).
	ACR string
	// AMR lists the authentication methods the IdP says were used, such as
	// "pwd" and "otp": the well-formed entries of an amr array of at most 32
	// strings, otherwise none.
	AMR []string
}

// validateClaims applies OpenID Connect Core 3.1.3.7 to a payload whose
// signature was already verified: exact issuer, this client in the audience
// (and as authorized party when there are several), unexpired, not issued in
// the future, and carrying this attempt's nonce.
func validateClaims(payload []byte, issuer, clientID, nonce, groupsClaim string, now time.Time) (*Claims, error) {
	var raw map[string]json.RawMessage
	if json.Unmarshal(payload, &raw) != nil {
		return nil, ErrToken
	}
	str := func(name string) (string, bool) {
		var s string
		v, ok := raw[name]
		if !ok || json.Unmarshal(v, &s) != nil {
			return "", false
		}
		return s, true
	}
	num := func(name string) (int64, bool) {
		var f float64
		v, ok := raw[name]
		if !ok || json.Unmarshal(v, &f) != nil || f < 0 || f > 1e11 {
			return 0, false
		}
		return int64(f), true
	}
	if iss, ok := str("iss"); !ok || iss != issuer {
		return nil, ErrToken
	}
	var audience []string
	if a, ok := str("aud"); ok {
		audience = []string{a}
	} else if v, ok := raw["aud"]; !ok || json.Unmarshal(v, &audience) != nil {
		return nil, ErrToken
	}
	found := false
	for _, a := range audience {
		found = found || a == clientID
	}
	if !found || len(audience) == 0 || len(audience) > 16 {
		return nil, ErrToken
	}
	if azp, ok := str("azp"); (len(audience) > 1 && (!ok || azp != clientID)) || (ok && azp != clientID) {
		return nil, ErrToken
	}
	exp, ok1 := num("exp")
	iat, ok2 := num("iat")
	if !ok1 || !ok2 || !now.Before(time.Unix(exp, 0).Add(clockSkew)) || time.Unix(iat, 0).After(now.Add(clockSkew)) || exp-iat > 86400 {
		return nil, ErrToken
	}
	if _, present := raw["nbf"]; present {
		if nbf, ok := num("nbf"); !ok || time.Unix(nbf, 0).After(now.Add(clockSkew)) {
			return nil, ErrToken
		}
	}
	if got, ok := str("nonce"); !ok || got != nonce {
		return nil, ErrToken
	}
	c := &Claims{}
	var ok bool
	if c.Subject, ok = str("sub"); !ok || c.Subject == "" || len(c.Subject) > 255 {
		return nil, ErrToken
	}
	c.Email, _ = str("email")
	if len(c.Email) > 254 {
		c.Email = ""
	}
	// A malformed acr counts as none: it never breaks a sign-in that
	// requires no class, and never satisfies one that does.
	if acr, ok := str("acr"); ok && acrPattern.MatchString(acr) {
		c.ACR = acr
	}
	var methods []string
	if v, present := raw["amr"]; present && json.Unmarshal(v, &methods) == nil && len(methods) <= 32 {
		for _, m := range methods {
			if amrPattern.MatchString(m) {
				c.AMR = append(c.AMR, m)
			}
		}
	}
	if v, present := raw[groupsClaim]; present {
		if json.Unmarshal(v, &c.Groups) != nil || len(c.Groups) > 256 {
			return nil, ErrToken
		}
	}
	return c, nil
}
