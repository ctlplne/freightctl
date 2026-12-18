//go:build integration && (samlpeer || keycloakpeer)

package api

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"testing"
)

// Stock Keycloak, shared by the SAML sign-in journey (Keycloak as a SAML
// identity provider) and the agent token exchange journey (Keycloak issuing
// OAuth 2.0 client-credentials access tokens). The multi-arch index digest
// pins the exact image both journeys run.
const keycloakImage = "quay.io/keycloak/keycloak@sha256:7e66a96e4739239070aeaf72e4c5decf0f7f682cfc725b9f7ea2b336eaba38b3"

// keycloakAdmin changes the freightctl realm through Keycloak's own admin
// REST API, as an operator would: group membership, clients, keys.
type keycloakAdmin struct {
	t      *testing.T
	client *http.Client
	base   string
	user   string
	pass   string
}

func (k keycloakAdmin) call(method, path string, out any) {
	k.t.Helper()
	k.send(method, path, nil, out)
}

// send makes one admin call with an optional JSON body and returns the
// Location header (Keycloak names a created object there).
func (k keycloakAdmin) send(method, path string, body, out any) string {
	k.t.Helper()
	tok, err := k.client.PostForm(k.base+"/realms/master/protocol/openid-connect/token", url.Values{"grant_type": {"password"}, "client_id": {"admin-cli"}, "username": {k.user}, "password": {k.pass}})
	if err != nil {
		k.t.Fatal(err)
	}
	var token struct {
		AccessToken string `json:"access_token"`
	}
	err = json.NewDecoder(tok.Body).Decode(&token)
	tok.Body.Close()
	if err != nil || token.AccessToken == "" {
		k.t.Fatal("Keycloak admin token:", tok.StatusCode, err)
	}
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			k.t.Fatal(err)
		}
		reader = bytes.NewReader(raw)
	}
	r, _ := http.NewRequest(method, k.base+"/admin/realms/freightctl"+path, reader)
	r.Header.Set("Authorization", "Bearer "+token.AccessToken)
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	resp, err := k.client.Do(r)
	if err != nil {
		k.t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		k.t.Fatalf("Keycloak admin %s %s: %d %s", method, path, resp.StatusCode, b)
	}
	if out != nil {
		if err = json.NewDecoder(resp.Body).Decode(out); err != nil {
			k.t.Fatal(err)
		}
	}
	return resp.Header.Get("Location")
}

func (k keycloakAdmin) membership(user, group string, member bool) {
	k.t.Helper()
	var users, groups []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	k.call(http.MethodGet, "/users?exact=true&username="+url.QueryEscape(user), &users)
	k.call(http.MethodGet, "/groups?exact=true&search="+url.QueryEscape(group), &groups)
	if len(users) != 1 || len(groups) != 1 || groups[0].Name != group {
		k.t.Fatalf("Keycloak lookup %s/%s: %+v %+v", user, group, users, groups)
	}
	method := http.MethodPut
	if !member {
		method = http.MethodDelete
	}
	k.call(method, "/users/"+users[0].ID+"/groups/"+groups[0].ID, nil)
}
