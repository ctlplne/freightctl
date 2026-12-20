package api

import (
	"net/http"
	"regexp"
)

// SignInMethods tells the sign-in page which ways in this server offers,
// like the sign at a door listing which keys it takes: a button for each
// identity provider (OIDC, SAML), a form for each directory (LDAP,
// RADIUS), and whether a passkey may stand in for the two-step code. It
// names no tenant, partner, provider or address, and the account
// credential file always works.
type SignInMethods struct {
	OIDC     bool `json:"oidc"`
	SAML     bool `json:"saml"`
	LDAP     bool `json:"ldap"`
	RADIUS   bool `json:"radius"`
	Passkeys bool `json:"passkeys"`
}

func (s *Server) signInMethods(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	respond(w, 200, SignInMethods{OIDC: s.oidc != nil, SAML: s.saml != nil, LDAP: s.ldap != nil, RADIUS: s.radius != nil, Passkeys: s.passkeyOrigin.Configured()})
}

// refusalCode is the shape of every refusal code this server writes.
var refusalCode = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)

// refuseSignIn answers a refused identity-provider sign-in. A person's
// browser that arrived by following the provider's redirect (a top-level page
// navigation) goes back to the sign-in page with the reason in the fragment,
// like a note on the door saying why it stayed shut: the fragment never
// reaches a server, carries only the fixed refusal code, and lets the page say
// what happened in words instead of showing raw JSON. Everything else (API
// clients, scripts, browsers that do not say how they arrived) gets the
// usual JSON refusal with its status.
func refuseSignIn(w http.ResponseWriter, r *http.Request, code int, reason string) {
	if r.Header.Get("Sec-Fetch-Mode") == "navigate" && r.Header.Get("Sec-Fetch-Dest") == "document" && refusalCode.MatchString(reason) {
		w.Header().Set("Cache-Control", "no-store")
		http.Redirect(w, r, "/#sign-in-refused="+reason, http.StatusSeeOther)
		return
	}
	fail(w, code, reason)
}
