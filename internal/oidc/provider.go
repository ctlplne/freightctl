package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ctlplne/freightctl/internal/admission"
	secure "github.com/ctlplne/freightctl/internal/crypto"
)

const maxDocument = 64 << 10

type metadata struct {
	Issuer                string   `json:"issuer"`
	AuthorizationEndpoint string   `json:"authorization_endpoint"`
	TokenEndpoint         string   `json:"token_endpoint"`
	JWKSURI               string   `json:"jwks_uri"`
	ChallengeMethods      []string `json:"code_challenge_methods_supported"`
}

// provider fetches and caches the IdP's discovery document and keys over
// TLS 1.3 (optionally trusting a private CA). Responses are size-bounded and
// redirects are not followed, so a compromised network path cannot point
// freightctl at a different key set.
type provider struct {
	issuer string
	client *http.Client
	mu     sync.Mutex
	meta   *metadata
	metaAt time.Time
	jwks   []byte
	jwksAt time.Time
}

func newProvider(issuer, caFile string) (*provider, error) {
	tlsConfig := secure.TLSConfig()
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil || len(pem) > 256<<10 {
			return nil, ErrConfiguration
		}
		if tlsConfig, err = secure.TLSConfigWithRoots(pem); err != nil {
			return nil, ErrConfiguration
		}
	}
	return &provider{issuer: issuer, client: &http.Client{
		Timeout:       10 * time.Second,
		Transport:     &http.Transport{TLSClientConfig: tlsConfig, Proxy: nil, MaxIdleConns: 4, IdleConnTimeout: 30 * time.Second},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

func (p *provider) fetch(ctx context.Context, target string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, ErrProvider
	}
	req.Header.Set("Accept", "application/json")
	return p.ask(ctx, req)
}

// ask sends one request to the provider and returns the body of its 200.
// Waiting for it takes no turn from other requests.
func (p *provider) ask(ctx context.Context, req *http.Request) (body []byte, err error) {
	admission.Elsewhere(ctx, func() {
		resp, failed := p.client.Do(req)
		if failed != nil {
			err = ErrProvider
			return
		}
		defer resp.Body.Close()
		body, failed = io.ReadAll(io.LimitReader(resp.Body, maxDocument+1))
		if failed != nil || resp.StatusCode != http.StatusOK || len(body) > maxDocument {
			body, err = nil, ErrProvider
		}
	})
	return body, err
}

func httpsURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && u.Fragment == ""
}

func (p *provider) metadata(ctx context.Context) (*metadata, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.meta != nil && time.Since(p.metaAt) < 10*time.Minute {
		return p.meta, nil
	}
	body, err := p.fetch(ctx, p.issuer+"/.well-known/openid-configuration")
	if err != nil {
		return nil, err
	}
	var m metadata
	if json.Unmarshal(body, &m) != nil || m.Issuer != p.issuer || !httpsURL(m.AuthorizationEndpoint) || !httpsURL(m.TokenEndpoint) || !httpsURL(m.JWKSURI) {
		return nil, ErrProvider
	}
	if len(m.ChallengeMethods) > 0 && !slices.Contains(m.ChallengeMethods, "S256") {
		return nil, ErrProvider
	}
	p.meta, p.metaAt = &m, time.Now()
	return p.meta, nil
}

// keys returns the cached JWKS; refresh fetches it again, at most every 30
// seconds, so an unknown key id cannot make freightctl hammer the IdP.
func (p *provider) keys(ctx context.Context, refresh bool) ([]byte, error) {
	m, err := p.metadata(ctx)
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	age := time.Since(p.jwksAt)
	if p.jwks != nil && age < 10*time.Minute && (!refresh || age < 30*time.Second) {
		return p.jwks, nil
	}
	body, err := p.fetch(ctx, m.JWKSURI)
	if err != nil {
		return nil, err
	}
	p.jwks, p.jwksAt = body, time.Now()
	return body, nil
}

// exchange redeems the authorization code with client_secret_basic and the
// PKCE verifier, returning the raw ID token.
func (p *provider) exchange(ctx context.Context, clientID string, secret []byte, code, verifier, redirect string) (string, error) {
	m, err := p.metadata(ctx)
	if err != nil {
		return "", err
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirect}, "code_verifier": {verifier}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, m.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return "", ErrProvider
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.SetBasicAuth(url.QueryEscape(clientID), url.QueryEscape(string(secret)))
	body, err := p.ask(ctx, req)
	if err != nil {
		return "", err
	}
	var t struct {
		IDToken   string `json:"id_token"`
		TokenType string `json:"token_type"`
	}
	if json.Unmarshal(body, &t) != nil || t.IDToken == "" || !strings.EqualFold(t.TokenType, "bearer") {
		return "", ErrProvider
	}
	return t.IDToken, nil
}

// verify checks the ID token signature against the IdP keys, fetching a
// rotated key set once when the token names an unknown key.
func (p *provider) verify(ctx context.Context, token string) ([]byte, error) {
	keys, err := p.keys(ctx, false)
	if err != nil {
		return nil, err
	}
	payload, unknown, err := secure.VerifyJWS(token, keys)
	if unknown {
		if keys, err = p.keys(ctx, true); err != nil {
			return nil, err
		}
		payload, _, err = secure.VerifyJWS(token, keys)
	}
	if errors.Is(err, secure.ErrJWS) {
		return nil, ErrToken
	}
	return payload, err
}
