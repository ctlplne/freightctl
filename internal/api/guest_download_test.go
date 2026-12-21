package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestGuestBrowserResumeCookieBoundToOneRangedRetrieval(t *testing.T) {
	const path = "/v1/shared/tenant/partner/share/retrievals/first"
	secret := strings.Repeat("a", 64)
	now := time.Unix(1_800_000_000, 0)
	s := &Server{guestResume: newGuestResumeSealer()}

	admission := httptest.NewRecorder()
	admitGuestCookie(admission, path, secret)
	issued := admission.Result().Cookies()
	if len(issued) != 1 || issued[0].Path != path || !issued[0].HttpOnly || !issued[0].Secure || issued[0].SameSite != http.SameSiteStrictMode {
		t.Fatal("admission cookie was not restricted to the retrieval")
	}

	response := httptest.NewRecorder()
	s.continueGuestCookie(response, path, secret, now)
	cookies := response.Result().Cookies()
	if len(cookies) != 2 || cookies[0].Name != shareSecretCookie || cookies[0].MaxAge >= 0 || cookies[1].Name != guestResumeCookie ||
		cookies[1].Path != path || cookies[1].MaxAge != int(guestResumeWindow.Seconds()) || !cookies[1].HttpOnly || !cookies[1].Secure || cookies[1].SameSite != http.SameSiteStrictMode || strings.Contains(cookies[1].Value, secret) {
		t.Fatal("the continuation did not replace the exact retrieval's secret cookie")
	}
	request := func(url string, cookie *http.Cookie) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "https://freightctl.invalid"+url, nil)
		r.AddCookie(cookie)
		return r
	}
	if got := s.guestSecret(request(path, cookies[1]), true, now.Add(guestResumeWindow-time.Second)); got != secret {
		t.Fatal("the interrupted retrieval could not continue")
	}
	for _, tc := range []struct {
		name   string
		url    string
		ranged bool
		at     time.Time
		cookie *http.Cookie
	}{
		{"whole-file replay", path, false, now, cookies[1]},
		{"another retrieval", strings.TrimSuffix(path, "first") + "second", true, now, cookies[1]},
		{"expired", path, true, now.Add(guestResumeWindow), cookies[1]},
		{"altered", path, true, now, &http.Cookie{Name: guestResumeCookie, Value: cookies[1].Value + "A"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := s.guestSecret(request(tc.url, tc.cookie), tc.ranged, tc.at); got != "" {
				t.Fatal("a continuation crossed its boundary")
			}
		})
	}
	if got := (&Server{guestResume: newGuestResumeSealer()}).guestSecret(request(path, cookies[1]), true, now); got != "" {
		t.Fatal("a continuation survived the server key change")
	}
}
