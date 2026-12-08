package ws

import (
	"net/http"
	"net/url"

	"arkkvm.com/arkkvm-cloud/internal/auth"
)

type signalingCredentialKind uint8

const (
	signalingSessionCredential signalingCredentialKind = iota
	signalingMcpCredential
)

// Native clients do not send browser Origin/Fetch Metadata. Browser handshakes
// must use an exact configured origin, regardless of their credential source.
func (e *ClientEndpoint) allowedOrigin(r *http.Request) bool {
	if len(r.Header.Values("Origin")) == 0 {
		return nativeWebSocketRequest(r)
	}
	return auth.IsAllowedBrowserRequest(r, e.AllowedReturnURLs, true)
}

func nativeWebSocketRequest(r *http.Request) bool {
	return len(r.Header.Values("Origin")) == 0 &&
		len(r.Header.Values("Sec-Fetch-Site")) == 0 &&
		len(r.Header.Values("Sec-Fetch-Mode")) == 0 &&
		len(r.Header.Values("Sec-Fetch-Dest")) == 0
}

func (e *ClientEndpoint) signalingHandshakeCredential(r *http.Request) (string, signalingCredentialKind, error) {
	if !e.allowedOrigin(r) {
		return "", signalingSessionCredential, auth.ErrInvalidToken
	}
	query, queryErr := url.ParseQuery(r.URL.RawQuery)
	if queryErr != nil || query.Has("token") || len(r.Header.Values("Sec-WebSocket-Protocol")) != 0 {
		return "", signalingSessionCredential, auth.ErrInvalidToken
	}
	// MCP explicitly authenticates independently of browser cookies.
	if len(r.Header.Values("Authorization")) > 0 {
		token := auth.BearerToken(r.Header.Get("Authorization"))
		if len(r.Header.Values("Authorization")) != 1 || token == "" {
			return "", signalingMcpCredential, auth.ErrInvalidToken
		}
		return token, signalingMcpCredential, nil
	}
	// Browser signaling authenticates only through the protected session Cookie.
	cookieToken, hasSessionCookie, err := auth.BrowserSessionCookie(r)
	if err != nil {
		return "", signalingSessionCredential, err
	}
	if hasSessionCookie {
		if !auth.IsAllowedBrowserRequest(r, e.AllowedReturnURLs, true) {
			return "", signalingSessionCredential, auth.ErrInvalidToken
		}
		return cookieToken, signalingSessionCredential, nil
	}

	return "", signalingSessionCredential, auth.ErrInvalidToken
}
