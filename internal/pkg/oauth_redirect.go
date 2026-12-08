package pkg

import (
	"errors"
	"net/url"
	"strconv"
	"strings"
	"unicode"
)

// ParseOAuthReturnURL rejects ambiguous URLs before any trust decision.
// Callbacks cannot supply query parameters or fragments: credentials are
// appended by the server and must not be shadowed by caller input.
func ParseOAuthReturnURL(raw string) (*url.URL, error) {
	if strings.ContainsAny(raw, "\\#") || strings.ContainsFunc(raw, unicode.IsSpace) || strings.ContainsFunc(raw, unicode.IsControl) {
		return nil, errReturnURL
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, errReturnURL
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, errReturnURL
	}
	return u, nil
}

var errReturnURL = errors.New("invalid OAuth return URL")

// AllowedOAuthReturnURL matches server-registered URLs, never caller-derived
// Origin/Referer/Host values. An empty registration fails closed.
func AllowedOAuthReturnURL(raw string, registered []string) bool {
	target, err := ParseOAuthReturnURL(raw)
	if err != nil {
		return false
	}
	for _, entry := range registered {
		expected, err := ParseOAuthReturnURL(entry)
		if err == nil && target.Scheme == expected.Scheme && strings.EqualFold(target.Host, expected.Host) && target.EscapedPath() == expected.EscapedPath() {
			return true
		}
	}
	return false
}

// MCP loopback callbacks receive only dedicated one-time grant codes. This
// exception must never be used for browser sessions or device pairing.
func AllowedMCPLoopbackReturnURL(raw string) bool {
	u, err := ParseOAuthReturnURL(raw)
	if err != nil || u.Scheme != "http" {
		return false
	}
	if u.Hostname() != "127.0.0.1" && u.Hostname() != "::1" {
		return false
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port < 1 || port > 65535 {
		return false
	}
	return u.EscapedPath() == "" || u.EscapedPath() == "/" || u.EscapedPath() == "/ad-login"
}
