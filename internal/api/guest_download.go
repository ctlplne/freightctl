package api

import (
	"encoding/binary"
	"net/http"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

const (
	guestResumeCookie = "__Secure-freightctl-resume"
	guestResumeWindow = 5 * time.Minute
)

// One key per HTTPS server. Restarting it invalidates browser continuations.
// A client that has the original link can still use the secret header.
func newGuestResumeSealer() *secure.CookieSealer {
	key := secure.ProtectBytes(make([]byte, 32))
	defer key.Close()
	secure.FillRandom(key.Bytes)
	sealer, err := secure.NewCookieSealer(key.Bytes, "guest-download-resume-v1")
	if err != nil {
		panic(err) // fixed key size and purpose above
	}
	return sealer
}

func guestCookie(name, path, value string, lifetime time.Duration) *http.Cookie {
	return &http.Cookie{Name: name, Value: value, Path: path, MaxAge: int(lifetime / time.Second),
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode}
}

// Each ticket gets its own path. Starting one member cannot erase another
// member's cookie, even if the two admissions overlap.
func admitGuestCookie(w http.ResponseWriter, path, secret string) {
	http.SetCookie(w, guestCookie(shareSecretCookie, path, secret, store.ShareTicket))
}

// The browser cannot add the secret header when its download manager
// retries. Replace the admission secret with an encrypted continuation
// valid for one retrieval URL, and only when requesting a byte range.
func (s *Server) continueGuestCookie(w http.ResponseWriter, path, secret string, now time.Time) {
	http.SetCookie(w, guestCookie(shareSecretCookie, path, "", -time.Second))
	plain := secure.ProtectBytes(make([]byte, 8+len(secret)))
	defer plain.Close()
	binary.BigEndian.PutUint64(plain.Bytes, uint64(now.Add(guestResumeWindow).Unix()))
	copy(plain.Bytes[8:], secret)
	http.SetCookie(w, guestCookie(guestResumeCookie, path, s.guestResume.Seal(plain.Bytes, path), guestResumeWindow))
}

func (s *Server) guestSecret(r *http.Request, ranged bool, now time.Time) string {
	if secret := r.Header.Get(shareSecretHeader); secret != "" {
		return secret
	}
	if c, err := r.Cookie(shareSecretCookie); err == nil {
		return c.Value
	}
	if !ranged {
		return ""
	}
	c, err := r.Cookie(guestResumeCookie)
	if err != nil || len(c.Value) > 256 {
		return ""
	}
	opened, err := s.guestResume.Open(c.Value, r.URL.Path)
	if err != nil {
		return ""
	}
	plain := secure.ProtectBytes(opened)
	defer plain.Close()
	if len(plain.Bytes) != 8+64 || binary.BigEndian.Uint64(plain.Bytes) <= uint64(now.Unix()) {
		return ""
	}
	return string(plain.Bytes[8:])
}
