package auth_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"arkkvm.com/arkkvm-cloud/internal/api/handler"
	"arkkvm.com/arkkvm-cloud/internal/auth"
	"arkkvm.com/arkkvm-cloud/internal/model"
	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
)

type browserMcpStore struct{ row *model.McpToken }

func (s *browserMcpStore) Create(row *model.McpToken) error { s.row = row; return nil }
func (s *browserMcpStore) FindActiveByHash(hash string) (*model.McpToken, error) {
	if s.row != nil && s.row.TokenHash == hash {
		return s.row, nil
	}
	return nil, auth.ErrInvalidToken
}
func (*browserMcpStore) TouchLastUsed(int64, time.Time) error { return nil }
func (*browserMcpStore) Revoke(int64, time.Time) error        { return nil }

func TestBrowserCookieHTTPAndLegacyMCP(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()
	tokens := auth.NewTokenService(rdb, "http-cookie-csrf")
	token, err := tokens.Login(context.Background(), 42, "")
	if err != nil {
		t.Fatal(err)
	}
	other, err := tokens.Login(context.Background(), 43, "")
	if err != nil {
		t.Fatal(err)
	}
	mcp := auth.NewMcpTokenService(&browserMcpStore{})
	mcpToken, err := mcp.Issue(context.Background(), 7)
	if err != nil {
		t.Fatal(err)
	}
	origins := []string{"https://app.arkkvm.com/ad-login"}
	router := gin.New()
	sessionAuth := auth.RequireAuth(tokens, origins)
	reply := func(c *gin.Context) { c.JSON(200, gin.H{"user": auth.UserID(c)}) }
	router.GET("/me", sessionAuth, reply)
	router.POST("/write", sessionAuth, reply)
	router.GET("/mcp-read", auth.RequireAuthOrMcp(tokens, mcp, origins), reply)
	router.POST("/logout", sessionAuth, handler.NewUserHandler(nil, tokens).Logout)
	router.GET("/logout", sessionAuth, handler.NewUserHandler(nil, tokens).Logout)
	for _, tc := range []struct {
		name, method, path, cookie, bearer, origin, site, ref, csrf string
		duplicateCookie, duplicateCSRF                              bool
		status                                                      int
	}{
		{name: "same-origin GET", method: "GET", path: "/me", cookie: token, site: "same-origin", status: 200},
		{name: "cross-origin same-site GET", method: "GET", path: "/me", cookie: token, origin: "https://app.arkkvm.com", site: "same-site", status: 200},
		{name: "older GET with trusted Referer", method: "GET", path: "/me", cookie: token, ref: "https://app.arkkvm.com/devices/list", status: 200},
		{name: "GET with no browser provenance", method: "GET", path: "/me", cookie: token, status: 403},
		{name: "duplicate Cookie", method: "GET", path: "/me", cookie: token, site: "same-origin", duplicateCookie: true, status: 401},
		{name: "Cookie POST with CSRF", method: "POST", path: "/write", cookie: token, origin: "https://app.arkkvm.com", csrf: tokens.BrowserCSRFToken(token), status: 200},
		{name: "Cookie POST missing CSRF", method: "POST", path: "/write", cookie: token, origin: "https://app.arkkvm.com", status: 403},
		{name: "Cookie POST other session CSRF", method: "POST", path: "/write", cookie: token, origin: "https://app.arkkvm.com", csrf: tokens.BrowserCSRFToken(other), status: 403},
		{name: "Cookie POST duplicate CSRF", method: "POST", path: "/write", cookie: token, origin: "https://app.arkkvm.com", csrf: tokens.BrowserCSRFToken(token), duplicateCSRF: true, status: 403},
		{name: "Cookie POST evil Origin", method: "POST", path: "/write", cookie: token, origin: "https://evil.arkkvm.com", csrf: tokens.BrowserCSRFToken(token), status: 403},
		{name: "Cookie POST cross-site metadata", method: "POST", path: "/write", cookie: token, origin: "https://app.arkkvm.com", site: "cross-site", csrf: tokens.BrowserCSRFToken(token), status: 403},
		{name: "Cookie POST missing Origin", method: "POST", path: "/write", cookie: token, site: "same-origin", csrf: tokens.BrowserCSRFToken(token), status: 403},
		{name: "legacy Bearer POST", method: "POST", path: "/write", bearer: token, status: 401},
		{name: "legacy Bearer independent of ambient cookie", method: "POST", path: "/write", bearer: token, cookie: other, status: 401},
		{name: "browser Bearer cannot read MCP allowlist", method: "GET", path: "/mcp-read", bearer: token, status: 401},
		{name: "browser Cookie can read MCP allowlist", method: "GET", path: "/mcp-read", cookie: token, site: "same-origin", status: 200},
		{name: "session reference is not a Bearer credential", method: "GET", path: "/mcp-read", bearer: auth.BrowserSessionReference(token), status: 401},
		{name: "session marker is not a Bearer credential", method: "GET", path: "/mcp-read", bearer: "cookie-session:" + auth.BrowserSessionReference(token), status: 401},
		{name: "MCP read Bearer", method: "GET", path: "/mcp-read", bearer: mcpToken, status: 200},
		{name: "MCP cannot write", method: "POST", path: "/write", bearer: mcpToken, status: 401},
		{name: "MCP cannot use Cookie", method: "GET", path: "/mcp-read", cookie: mcpToken, site: "same-origin", status: 401},
		{name: "Cookie GET logout still needs CSRF", method: "GET", path: "/logout", cookie: token, origin: "https://app.arkkvm.com", status: 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := httptest.NewRequest(tc.method, "https://api.arkkvm.com"+tc.path, nil)
			if tc.cookie != "" {
				request.AddCookie(&http.Cookie{Name: auth.BrowserSessionCookieName, Value: tc.cookie})
			}
			if tc.duplicateCookie {
				request.AddCookie(&http.Cookie{Name: auth.BrowserSessionCookieName, Value: tc.cookie})
			}
			if tc.bearer != "" {
				request.Header.Set("Authorization", "Bearer "+tc.bearer)
			}
			if tc.origin != "" {
				request.Header.Set("Origin", tc.origin)
			}
			if tc.site != "" {
				request.Header.Set("Sec-Fetch-Site", tc.site)
			}
			if tc.ref != "" {
				request.Header.Set("Referer", tc.ref)
			}
			if tc.csrf != "" {
				request.Header.Set(auth.CSRFHeader, tc.csrf)
			}
			if tc.duplicateCSRF {
				request.Header.Add(auth.CSRFHeader, tc.csrf)
			}
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != tc.status {
				t.Fatalf("status %d want %d", response.Code, tc.status)
			}
			if response.Header().Get(auth.SessionReferenceHeader) != "" {
				t.Fatal("generic auth middleware exposed an endpoint-specific session reference")
			}
			if tc.name == "same-origin GET" && response.Header().Get(auth.CSRFHeader) != tokens.BrowserCSRFToken(token) {
				t.Fatal("missing session CSRF response")
			}
		})
	}
	request := httptest.NewRequest("POST", "https://api.arkkvm.com/logout", nil)
	request.Header.Set("Origin", "https://app.arkkvm.com")
	request.Header.Set(auth.CSRFHeader, tokens.BrowserCSRFToken(token))
	request.AddCookie(&http.Cookie{Name: auth.BrowserSessionCookieName, Value: token})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	cookies := response.Result().Cookies()
	if response.Code != 200 || len(cookies) != 1 || cookies[0].Name != auth.BrowserSessionCookieName || cookies[0].Path != "/" || cookies[0].MaxAge != -1 || !cookies[0].Secure || !cookies[0].HttpOnly {
		t.Fatal("logout did not clear the browser Cookie")
	}
	if _, _, err := tokens.Resolve(context.Background(), token); err == nil {
		t.Fatal("logout did not revoke the Cookie session")
	}
	if userID, err := mcp.Resolve(context.Background(), mcpToken); err != nil || userID != 7 {
		t.Fatal("browser logout affected MCP")
	}
}
