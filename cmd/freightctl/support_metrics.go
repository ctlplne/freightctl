package main

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

// maxSupportMetrics bounds the /metrics snapshot: far above what serve
// writes (its label sets are bounded), small enough for an email.
const maxSupportMetrics = 4 << 20

// snapshotMetrics fetches serve's /metrics with its scrape token over
// verified HTTPS within ten seconds. On success it returns the exact text;
// either way it returns what to record in system.json. Errors are named by
// kind, never by the token or the response body.
func snapshotMetrics(target, tokenFile, caFile string) ([]byte, *supportMetrics) {
	u, err := url.Parse(target)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return nil, &supportMetrics{Error: "metrics_url_invalid"}
	}
	facts := &supportMetrics{Host: u.Host}
	token, err := secure.ReadSecret(tokenFile, 4096)
	if err != nil {
		facts.Error = "metrics_token_unreadable"
		return nil, facts
	}
	defer token.Close()
	cfg := secure.TLSConfig()
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			facts.Error = "metrics_ca_unreadable"
			return nil, facts
		}
		if cfg, err = secure.TLSConfigWithRoots(pem); err != nil {
			facts.Error = "metrics_ca_invalid"
			return nil, facts
		}
	}
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg, Proxy: nil},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		facts.Error = "metrics_url_invalid"
		return nil, facts
	}
	req.Header.Set("Authorization", "Bearer "+string(token.Bytes))
	resp, err := client.Do(req)
	if err != nil {
		facts.Error = "metrics_unreachable"
		return nil, facts
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		facts.Error = "metrics_status_" + strconv.Itoa(resp.StatusCode)
		return nil, facts
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSupportMetrics+1))
	if err != nil || len(body) > maxSupportMetrics {
		facts.Error = "metrics_body_unread_or_too_large"
		return nil, facts
	}
	facts.Bytes, facts.SHA256 = len(body), secure.Digest(body)
	return body, facts
}
