package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/oidc"
)

func exchangeRequest(body, contentType string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, oidc.ExchangePath, strings.NewReader(body))
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	return r
}

func TestTokenExchangeFormAcceptsOnlyTheRFC8693Request(t *testing.T) {
	good := url.Values{"grant_type": {oidc.GrantTokenExchange}, "subject_token": {"a.b.c"}, "subject_token_type": {oidc.TokenTypeAccess}}
	form := "application/x-www-form-urlencoded"
	for name, r := range map[string]*http.Request{
		"access token":      exchangeRequest(good.Encode(), form),
		"jwt token type":    exchangeRequest(strings.Replace(good.Encode(), url.QueryEscape(oidc.TokenTypeAccess), url.QueryEscape(oidc.TokenTypeJWT), 1), form),
		"utf-8 charset":     exchangeRequest(good.Encode(), form+"; charset=UTF-8"),
		"requested access":  exchangeRequest(good.Encode()+"&requested_token_type="+url.QueryEscape(oidc.TokenTypeAccess), form),
		"parameter reorder": exchangeRequest("subject_token=a.b.c&subject_token_type="+url.QueryEscape(oidc.TokenTypeAccess)+"&grant_type="+url.QueryEscape(oidc.GrantTokenExchange), form),
	} {
		if values, ok := tokenExchangeForm(httptest.NewRecorder(), r); !ok || values.Get("subject_token") != "a.b.c" {
			t.Error("refused:", name)
		}
	}
	withAuth := exchangeRequest(good.Encode(), form)
	withAuth.Header.Set("Authorization", "Basic YTpi")
	withQuery := exchangeRequest(good.Encode(), form)
	withQuery.URL.RawQuery = "subject_token=x"
	for name, r := range map[string]*http.Request{
		"json body":           exchangeRequest(`{"subject_token":"a.b.c"}`, "application/json"),
		"no content type":     exchangeRequest(good.Encode(), ""),
		"other charset":       exchangeRequest(good.Encode(), form+"; charset=latin1"),
		"authorization":       withAuth,
		"query string":        withQuery,
		"password grant":      exchangeRequest(strings.Replace(good.Encode(), url.QueryEscape(oidc.GrantTokenExchange), "password", 1), form),
		"id token type":       exchangeRequest(strings.Replace(good.Encode(), url.QueryEscape(oidc.TokenTypeAccess), url.QueryEscape("urn:ietf:params:oauth:token-type:id_token"), 1), form),
		"no subject token":    exchangeRequest(strings.Replace(good.Encode(), "subject_token=a.b.c", "subject_token=", 1), form),
		"repeated token":      exchangeRequest(good.Encode()+"&subject_token=d.e.f", form),
		"actor token":         exchangeRequest(good.Encode()+"&actor_token=x", form),
		"audience parameter":  exchangeRequest(good.Encode()+"&audience=other", form),
		"scope parameter":     exchangeRequest(good.Encode()+"&scope=admin", form),
		"requested id token":  exchangeRequest(good.Encode()+"&requested_token_type="+url.QueryEscape("urn:ietf:params:oauth:token-type:id_token"), form),
		"oversized body":      exchangeRequest(good.Encode()+"&x="+strings.Repeat("a", oidc.MaxSubjectToken+2048), form),
		"malformed encoding":  exchangeRequest(good.Encode()+"&%zz", form),
		"missing grant":       exchangeRequest(strings.Replace(good.Encode(), "grant_type="+url.QueryEscape(oidc.GrantTokenExchange)+"&", "", 1), form),
		"missing token type":  exchangeRequest("grant_type="+url.QueryEscape(oidc.GrantTokenExchange)+"&subject_token=a.b.c", form),
		"multipart form body": exchangeRequest(good.Encode(), "multipart/form-data; boundary=x"),
	} {
		if _, ok := tokenExchangeForm(httptest.NewRecorder(), r); ok {
			t.Error("accepted:", name)
		}
	}
}

func TestTokenExchangeIsNotFoundUntilConfigured(t *testing.T) {
	_, h := newServer(&custody.Service{}, nil, Options{BrowserSessionLifetime: time.Minute})
	server := httptest.NewTLSServer(h)
	t.Cleanup(server.Close)
	body := url.Values{"grant_type": {oidc.GrantTokenExchange}, "subject_token": {"a.b.c"}, "subject_token_type": {oidc.TokenTypeAccess}}.Encode()
	resp, err := server.Client().Post(server.URL+oidc.ExchangePath, "application/x-www-form-urlencoded", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var answer struct {
		Error string `json:"error"`
	}
	if resp.StatusCode != 404 || json.NewDecoder(resp.Body).Decode(&answer) != nil || answer.Error != "oidc_token_exchange_not_configured" || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatal(resp.StatusCode, answer, resp.Header)
	}
}
