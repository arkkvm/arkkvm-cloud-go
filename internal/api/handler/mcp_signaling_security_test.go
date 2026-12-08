package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"arkkvm.com/arkkvm-cloud/internal/auth"
	cloudws "arkkvm.com/arkkvm-cloud/internal/ws"
	"github.com/gorilla/websocket"
)

type closureDeviceStore struct{}

func (closureDeviceStore) BelongsToUser(_ context.Context, device string, user int64) (bool, error) {
	return device == "owned" && user == 42, nil
}

type closureUserStore struct{}

func (closureUserStore) OIDCToken(context.Context, int64) (string, error) { return "", nil }

func TestPKCECredentialAndCookieCanConnectWithoutLegacyAuthentication(t *testing.T) {
	h := newMcpHarness(t)
	code := h.seedGrantCode(t, 42, "signaling-flow")
	response := postJSON(t, h.srv.URL+"/mcp/token", fmt.Sprintf(`{"code":%q,"req":"signaling-flow","codeVerifier":%q}`, code, strings.Repeat("a", 43)))
	var result struct {
		Success bool `json:"success"`
		Data    struct {
			Token string `json:"token"`
		} `json:"data"`
	}
	if err := json.NewDecoder(response.Body).Decode(&result); err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if !result.Success || result.Data.Token == "" {
		t.Fatal("PKCE exchange failed")
	}
	session, err := h.tokens.Login(context.Background(), 42, "")
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	hub := cloudws.NewHub(log, nil)
	hub.RegisterDevice(&cloudws.DeviceConn{SessionAuthLease: true, DeviceID: "owned"})
	endpoint := &cloudws.ClientEndpoint{Hub: hub, Tokens: h.tokens, McpTokens: h.mcp, Devices: closureDeviceStore{}, Users: closureUserStore{}, Log: log, Lifetime: context.Background(), AllowedReturnURLs: []string{"https://app.example/ad-login"}, Options: cloudws.Options{SendBuffer: 8, WriteTimeout: time.Second, ReadDeadline: time.Second, MaxMessageSize: 4096}}
	server := httptest.NewServer(endpoint)
	defer server.Close()
	for _, tc := range []struct {
		name, query, bearer, cookie, origin string
		want                                int
	}{
		{"MCP Bearer", "&clientType=agent", result.Data.Token, "", "", 101},
		{"browser Cookie", "&clientType=user", "", session, "https://app.example", 101},
		{"old browser Bearer", "&clientType=agent", session, "", "", 401},
		{"URL session", "&token=" + session, "", "", "", 401},
		{"URL MCP", "&token=" + result.Data.Token, "", "", "", 401},
		{"public marker is not a credential", "&clientType=agent", "cookie-session:" + auth.BrowserSessionReference(session), "", "", 401},
		{"MCP cannot promote role", "&clientType=user", result.Data.Token, "", "", 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			header := http.Header{}
			if tc.bearer != "" {
				header.Set("Authorization", "Bearer "+tc.bearer)
			}
			if tc.cookie != "" {
				header.Set("Cookie", auth.BrowserSessionCookieName+"="+tc.cookie)
			}
			if tc.origin != "" {
				header.Set("Origin", tc.origin)
			}
			connection, response, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http")+"?id=owned"+tc.query, header)
			if response == nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			if connection != nil {
				defer connection.Close()
			}
			if response.StatusCode != tc.want {
				t.Fatalf("status %d want %d", response.StatusCode, tc.want)
			}
			if tc.want == 101 {
				connection.SetReadDeadline(time.Now().Add(time.Second))
				if _, _, err := connection.ReadMessage(); err != nil {
					t.Fatal("metadata missing:", err)
				}
				if err := connection.WriteMessage(websocket.TextMessage, []byte("ping")); err != nil {
					t.Fatal(err)
				}
				if _, _, err := connection.ReadMessage(); err != nil {
					t.Fatal("signaling ping failed:", err)
				}
			}
		})
	}
}
