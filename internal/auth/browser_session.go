package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/url"
	"time"
)

const BrowserSessionCookieName = "__Host-arkkvm-session"
const CSRFHeader = "X-CSRF-Token"
const SessionReferenceHeader = "X-Session-Reference"

func BrowserSessionReference(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func BrowserSessionCookie(r *http.Request) (string, bool, error) {
	var token string
	var present bool
	for _, cookie := range r.Cookies() {
		if cookie.Name != BrowserSessionCookieName {
			continue
		}
		if present || cookie.Value == "" {
			return "", true, ErrInvalidToken
		}
		present, token = true, cookie.Value
	}
	return token, present, nil
}

func SetBrowserSessionCookie(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{Name: BrowserSessionCookieName, Value: token, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode, MaxAge: int(SessionTTL / time.Second)})
}

func ClearBrowserSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: BrowserSessionCookieName, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode, MaxAge: -1})
}

func (s *TokenService) BrowserCSRFToken(token string) string {
	mac := hmac.New(sha256.New, s.jwtSecret)
	mac.Write([]byte("browser-csrf:" + token))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (s *TokenService) ValidBrowserCSRF(r *http.Request, token string) bool {
	values := r.Header.Values(CSRFHeader)
	return len(values) == 1 && hmac.Equal([]byte(values[0]), []byte(s.BrowserCSRFToken(token)))
}

func IsAllowedBrowserOrigin(origin string, destinations []string) bool {
	u, err := url.Parse(origin)
	if err != nil || u.User != nil || u.Host == "" || u.Scheme != "https" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	for _, destination := range destinations {
		allowed, err := url.Parse(destination)
		if err == nil && origin == allowed.Scheme+"://"+allowed.Host {
			return true
		}
	}
	return false
}

// Mutations and WS always require Origin. Same-origin safe fetches often omit
// Origin; browser Fetch Metadata or a trusted HTTPS Referer is then required.
func IsAllowedBrowserRequest(r *http.Request, destinations []string, requireOrigin bool) bool {
	sites := r.Header.Values("Sec-Fetch-Site")
	if len(sites) > 1 || (len(sites) == 1 && sites[0] != "same-origin" && sites[0] != "same-site") {
		return false
	}
	origins := r.Header.Values("Origin")
	if len(origins) > 0 {
		return len(origins) == 1 && IsAllowedBrowserOrigin(origins[0], destinations)
	}
	if requireOrigin {
		return false
	}
	if len(sites) == 1 && sites[0] == "same-origin" {
		return true
	}
	refs := r.Header.Values("Referer")
	if len(refs) != 1 {
		return false
	}
	ref, err := url.Parse(refs[0])
	return err == nil && ref.User == nil && IsAllowedBrowserOrigin(ref.Scheme+"://"+ref.Host, destinations)
}
