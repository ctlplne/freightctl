package crypto

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"regexp"
	"strconv"
	"time"
)

// ErrNotification reports an invalid endpoint or an HTTPS exchange that did
// not produce a status. The cause is deliberately not echoed: it may name
// local references.
var ErrNotification = errors.New("notification endpoint identity, secret or HTTPS exchange failed")

var (
	notificationPath = regexp.MustCompile(`^/[!-~]{0,511}$`)
	notificationID36 = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// NotificationEndpoint is an HTTPS receiver for file-published notifications:
// a fixed socket address, the TLS name and CA it must present (pinned by
// SHA-256), the request path, and a shared signing secret (by reference,
// pinned by SHA-256). The secret never leaves this package except as an HMAC.
type NotificationEndpoint struct {
	Address         string `json:"address"`
	ServerName      string `json:"server_name"`
	Path            string `json:"path"`
	CAReference     string `json:"ca_reference"`
	CASHA256        string `json:"ca_sha256"`
	SecretReference string `json:"secret_reference"`
	SecretSHA256    string `json:"secret_sha256"`
}

func ValidNotificationEndpoint(e NotificationEndpoint) bool {
	if !ValidHTTPSPeer(e.Address, e.ServerName) || !notificationPath.MatchString(e.Path) ||
		!httpsReadDigest(e.CASHA256) || !httpsReadDigest(e.SecretSHA256) {
		return false
	}
	for _, ref := range []string{e.CAReference, e.SecretReference} {
		if !filepath.IsAbs(ref) || filepath.Clean(ref) != ref || !ftpsText(ref, 1024) {
			return false
		}
	}
	return true
}

// Digest fingerprints the endpoint definition (not the secret itself).
func (e NotificationEndpoint) Digest() string {
	b, _ := json.Marshal(e)
	return Digest(b)
}

// NotificationSignature is the value of the Freightctl-Signature header:
// "t=<unix seconds>,v1=<hex HMAC-SHA256 of '<t>.<body>'>". The receiver
// recomputes it with its copy of the secret, compares in constant time and
// refuses stale timestamps, so a captured request cannot be replayed later
// or altered in flight.
func NotificationSignature(secret []byte, unix int64, body []byte) string {
	t := strconv.FormatInt(unix, 10)
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(t))
	mac.Write([]byte{'.'})
	mac.Write(body)
	return "t=" + t + ",v1=" + hex.EncodeToString(mac.Sum(nil))
}

// PostNotification sends one notification body and returns the receiver's
// HTTP status. Redirects are not followed and at most 4 KiB of the response
// is read. A zero status with ErrNotification means no response arrived; the
// receiver may or may not have seen the request, so a retry carries the same
// notification id for the receiver to deduplicate.
func PostNotification(ctx context.Context, e NotificationEndpoint, notificationID string, body []byte) (int, error) {
	if !ValidNotificationEndpoint(e) || len(body) < 2 || len(body) > 16<<10 || !notificationID36.MatchString(notificationID) {
		return 0, ErrNotification
	}
	trust, err := httpsReadTrust(HTTPSReadDestination{CAFile: e.CAReference, CASHA256: e.CASHA256, ServerName: e.ServerName})
	if err != nil {
		return 0, ErrNotification
	}
	secret, err := ReadSecret(e.SecretReference, 4096)
	if err != nil {
		return 0, ErrNotification
	}
	defer secret.Close()
	if len(secret.Bytes) < 32 || Digest(secret.Bytes) != e.SecretSHA256 {
		return 0, ErrNotification
	}
	signature := NotificationSignature(secret.Bytes, time.Now().Unix(), body)
	transport := pinnedHTTPTransport(trust, e.Address)
	defer transport.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+e.Address+e.Path, bytes.NewReader(body))
	if err != nil {
		return 0, ErrNotification
	}
	request.Host = e.ServerName
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Freightctl-Notification-Id", notificationID)
	request.Header.Set("Freightctl-Signature", signature)
	request.Header.Set("User-Agent", "freightctl-notify/1")
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(request)
	if err != nil {
		return 0, ErrNotification
	}
	defer response.Body.Close()
	io.Copy(io.Discard, io.LimitReader(response.Body, 4<<10))
	return response.StatusCode, nil
}
