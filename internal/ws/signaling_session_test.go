package ws

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"arkkvm.com/arkkvm-cloud/internal/auth"
	"github.com/alicebob/miniredis/v2"
	"github.com/gorilla/websocket"
	"github.com/redis/go-redis/v9"
)

func TestSignalingSessionCookie(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()
	tokens := auth.NewTokenService(rdb, "cookie-test")
	session, err := tokens.Login(context.Background(), 42, "")
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	hub := NewHub(log, nil)
	hub.RegisterDevice(&DeviceConn{SessionAuthLease: true, DeviceID: "device"})
	e := &ClientEndpoint{Tokens: tokens, AllowedReturnURLs: []string{"https://app.example/ad-login"}, Hub: hub, Devices: signalingDeviceStore{true}, Users: signalingUserStore{}, Log: log, Lifetime: context.Background(), McpTokens: &fakeMcpResolver{tokens: map[string]int64{"mcp-test": 7}}, Options: Options{SendBuffer: 8, WriteTimeout: time.Second, ReadDeadline: time.Second, MaxMessageSize: 4096}}
	srv := httptest.NewServer(e)
	defer srv.Close()
	for _, tc := range []struct {
		name, origin, cookie, bearer string
		duplicate                    bool
		status                       int
	}{
		{"cookie", "https://app.example", session, "", false, 101},
		{"cross-site WS", "https://attacker.test", session, "", false, 401},
		{"no origin WS", "", session, "", false, 401},
		{"duplicate cookies", "https://app.example", session, "", true, 401},
		{"MCP cannot use cookie", "https://app.example", "mcp-test", "", false, 401},
		{"MCP Authorization", "", "", "mcp-test", false, 101},
		{"session cannot masquerade as MCP", "", "", session, false, 401},
	} {
		t.Run(tc.name, func(t *testing.T) {
			headers := http.Header{}
			if tc.origin != "" {
				headers.Set("Origin", tc.origin)
			}
			if tc.cookie != "" {
				headers.Set("Cookie", auth.BrowserSessionCookieName+"="+tc.cookie)
			}
			if tc.duplicate {
				headers.Set("Cookie", headers.Get("Cookie")+"; "+auth.BrowserSessionCookieName+"="+tc.cookie)
			}
			if tc.bearer != "" {
				headers.Set("Authorization", "Bearer "+tc.bearer)
			}
			role := RoleUser
			if tc.bearer != "" {
				role = RoleAgent
			}
			conn, resp, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http")+"?id=device&clientType="+role, headers)
			if resp == nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != tc.status {
				t.Fatalf("status %d want %d", resp.StatusCode, tc.status)
			}
			if conn != nil {
				defer conn.Close()
				if conn.Subprotocol() != "" {
					t.Fatal("cookie auth must not reflect credentials")
				}
				conn.SetReadDeadline(time.Now().Add(time.Second))
				if _, _, err := conn.ReadMessage(); err != nil {
					t.Fatal(err)
				}
				if err := conn.WriteMessage(websocket.TextMessage, []byte("ping")); err != nil {
					t.Fatal(err)
				}
				_, message, err := conn.ReadMessage()
				if err != nil || string(message) != "pong" {
					t.Fatal("heartbeat failed")
				}
			}
		})
	}
	if err := tokens.Logout(context.Background(), session); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest("GET", "https://api.example/?id=device", nil)
	request.Header.Set("Origin", "https://app.example")
	request.AddCookie(&http.Cookie{Name: auth.BrowserSessionCookieName, Value: session})
	response := httptest.NewRecorder()
	e.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatal("logged out cookie accepted")
	}
}

func TestSignalingSessionCSRF(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()
	tokens := auth.NewTokenService(rdb, "csrf-test")
	session, err := tokens.Login(context.Background(), 42, "")
	if err != nil {
		t.Fatal(err)
	}
	endpoint := &ClientEndpoint{Tokens: tokens, AllowedReturnURLs: []string{"https://app.arkkvm.com/ad-login"}}
	for _, tc := range []struct {
		name, origin, fetchSite                     string
		duplicateOrigin, duplicateMetadata, allowed bool
	}{
		{name: "same origin", origin: "https://app.arkkvm.com", fetchSite: "same-origin", allowed: true},
		{name: "same site", origin: "https://app.arkkvm.com", fetchSite: "same-site", allowed: true},
		{name: "older browser without metadata", origin: "https://app.arkkvm.com", allowed: true},
		{name: "missing origin", fetchSite: "same-origin"},
		{name: "opaque origin", origin: "null", fetchSite: "same-site"},
		{name: "attacker origin", origin: "https://attacker.example", fetchSite: "cross-site"},
		{name: "untrusted sibling origin", origin: "https://evil.arkkvm.com", fetchSite: "same-site"},
		{name: "different port", origin: "https://app.arkkvm.com:444", fetchSite: "same-site"},
		{name: "origin must not contain path", origin: "https://app.arkkvm.com/path", fetchSite: "same-origin"},
		{name: "cross-site metadata despite trusted origin", origin: "https://app.arkkvm.com", fetchSite: "cross-site"},
		{name: "navigation metadata", origin: "https://app.arkkvm.com", fetchSite: "none"},
		{name: "ambiguous origin", origin: "https://app.arkkvm.com", duplicateOrigin: true},
		{name: "ambiguous metadata", origin: "https://app.arkkvm.com", fetchSite: "same-origin", duplicateMetadata: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := httptest.NewRequest("GET", "https://api.arkkvm.com/webrtc/signaling/client", nil)
			if tc.origin != "" {
				request.Header.Set("Origin", tc.origin)
			}
			if tc.fetchSite != "" {
				request.Header.Set("Sec-Fetch-Site", tc.fetchSite)
			}
			if tc.duplicateOrigin {
				request.Header.Add("Origin", "https://attacker.example")
			}
			if tc.duplicateMetadata {
				request.Header.Add("Sec-Fetch-Site", "cross-site")
			}

			// Apply the same attack to the upgrade with a genuine session Cookie.
			request.Method = "GET"
			request.URL.RawQuery = "id=device"
			request.Header.Del("Authorization")
			request.AddCookie(&http.Cookie{Name: auth.BrowserSessionCookieName, Value: session})
			_, _, err := endpoint.signalingHandshakeCredential(request)
			if (err == nil) != tc.allowed {
				t.Fatalf("upgrade origin policy allowed=%v want=%v", err == nil, tc.allowed)
			}
		})
	}

}

type signalingOwnerStore int64

func (owner signalingOwnerStore) BelongsToUser(_ context.Context, _ string, userID int64) (bool, error) {
	return userID == int64(owner), nil
}

func TestLegacyPagePrefersBrowserCookie(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()
	tokens := auth.NewTokenService(rdb, "cookie-priority")
	session, err := tokens.Login(context.Background(), 42, "")
	if err != nil {
		t.Fatal(err)
	}
	other, err := tokens.Login(context.Background(), 43, "")
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	hub := NewHub(log, nil)
	hub.RegisterDevice(&DeviceConn{SessionAuthLease: true, DeviceID: "owned"})
	endpoint := &ClientEndpoint{Hub: hub, Tokens: tokens, McpTokens: &fakeMcpResolver{tokens: map[string]int64{"mcp-test": 7}}, Devices: signalingOwnerStore(42), Users: signalingUserStore{}, Log: log, Lifetime: context.Background(), AllowedReturnURLs: []string{"https://app.arkkvm.com/ad-login"}, Options: Options{SendBuffer: 8, WriteTimeout: time.Second, ReadDeadline: time.Second, MaxMessageSize: 4096}}
	srv := httptest.NewServer(endpoint)
	defer srv.Close()
	for _, tc := range []struct {
		name, query, cookie, origin string
		want                        int
	}{
		{"old page with unrelated URL token", "&token=" + other, session, "https://app.arkkvm.com", 401},
		{"old page with empty URL token", "&token=", session, "https://app.arkkvm.com", 401},
		{"old page with malformed URL token", "&token=%ZZ", session, "https://app.arkkvm.com", 401},
		{"deprecated reference cannot select another account", "&sessionRef=retired&token=" + other, session, "https://app.arkkvm.com", 401},
		{"old page with missing URL token", "", session, "https://app.arkkvm.com", 101},
		{"old page with duplicate URL tokens", "&token=one&token=two", session, "https://app.arkkvm.com", 401},
		{"invalid Cookie must not use valid URL token", "&token=" + session, "invalid", "https://app.arkkvm.com", 401},
		{"cookie plus URL must still enforce Origin", "&token=" + session, session, "https://attacker.example", 401},
		{"legacy disabled without Cookie", "&token=" + session, "", "https://app.arkkvm.com", 401},
	} {
		t.Run(tc.name, func(t *testing.T) {
			headers := http.Header{"Origin": []string{tc.origin}}
			if tc.cookie != "" {
				headers.Set("Cookie", auth.BrowserSessionCookieName+"="+tc.cookie)
			}
			conn, resp, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http")+"?id=owned"+tc.query, headers)
			if resp == nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if conn != nil {
				defer conn.Close()
			}
			if resp.StatusCode != tc.want {
				t.Fatalf("status %d want %d", resp.StatusCode, tc.want)
			}
		})
	}

}

func TestLoginCookieThenHistoricalWebSocket(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()
	tokens := auth.NewTokenService(rdb, "browser-cookie-flow")
	first, err := tokens.Login(context.Background(), 42, "")
	if err != nil {
		t.Fatal(err)
	}
	second, err := tokens.Login(context.Background(), 43, "")
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	hub := NewHub(log, nil)
	hub.RegisterDevice(&DeviceConn{SessionAuthLease: true, DeviceID: "owned"})
	endpoint := &ClientEndpoint{Hub: hub, Tokens: tokens, Devices: signalingOwnerStore(42), Users: signalingUserStore{}, Log: log, Lifetime: context.Background(), AllowedReturnURLs: []string{"https://app.arkkvm.com/ad-login"}, Options: Options{SendBuffer: 8, WriteTimeout: time.Second, ReadDeadline: time.Second, MaxMessageSize: 4096}}
	mux := http.NewServeMux()
	mux.HandleFunc("/test-login", func(w http.ResponseWriter, r *http.Request) {
		token := auth.BearerToken(r.Header.Get("Authorization"))
		if _, _, err := tokens.Resolve(r.Context(), token); err != nil {
			w.WriteHeader(401)
			return
		}
		auth.SetBrowserSessionCookie(w, token)
		w.WriteHeader(204)
	})
	mux.Handle("/webrtc/signaling/client", endpoint)
	server := httptest.NewTLSServer(mux)
	defer server.Close()
	client := server.Client()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client.Jar = jar
	issue := func(token string) {
		request, _ := http.NewRequest("POST", server.URL+"/test-login", nil)
		request.Header.Set("Origin", "https://app.arkkvm.com")
		request.Header.Set("Authorization", "Bearer "+token)
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		if response.StatusCode != 204 {
			t.Fatalf("cookie issuance status %d", response.StatusCode)
		}
	}
	handshake := func(query string, want int) {
		cookieURL, _ := url.Parse(server.URL + "/webrtc/signaling/client")
		cookies := jar.Cookies(cookieURL)
		if len(cookies) != 1 || cookies[0].Name != auth.BrowserSessionCookieName {
			t.Fatal("browser must have one active session cookie")
		}
		headers := http.Header{"Origin": []string{"https://app.arkkvm.com"}}
		request := &http.Request{Header: headers}
		for _, cookie := range cookies {
			request.AddCookie(cookie)
		}
		dialer := websocket.Dialer{TLSClientConfig: client.Transport.(*http.Transport).TLSClientConfig.Clone()}
		socket, response, err := dialer.Dial("wss"+strings.TrimPrefix(server.URL, "https")+"/webrtc/signaling/client?id=owned"+query, headers)
		if response == nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		if socket != nil {
			defer socket.Close()
		}
		if response.StatusCode != want {
			t.Fatalf("handshake status %d want %d", response.StatusCode, want)
		}
	}
	issue(first)
	handshake("", 101)
	handshake("&token=old-or-invalid", 401) // historical page has no sessionRef
	issue(second)
	handshake("", 403)
	handshake("&token="+first, 401)                     // cannot use URL to regain the previous account
	issue(first)                                        // simulate a delayed response replacing the one browser Cookie
	handshake("&sessionRef=retired&token="+second, 401) // neither old query parameter selects the account
	handshake("", 101)
	handshake("&token=ignored", 401)
	if err := tokens.Logout(context.Background(), first); err != nil {
		t.Fatal(err)
	}
	handshake("&token="+second, 401) // revoked Cookie cannot fall back to URL auth
}
