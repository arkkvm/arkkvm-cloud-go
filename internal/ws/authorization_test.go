package ws

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"arkkvm.com/arkkvm-cloud/internal/auth"
	"github.com/alicebob/miniredis/v2"
	"github.com/gorilla/websocket"
	"github.com/redis/go-redis/v9"
)

type lifecycleHarness struct {
	t      *testing.T
	mr     *miniredis.Miniredis
	tokens *auth.TokenService
	hub    *Hub
	device *DeviceConn
	url    string
}

func newLifecycleHarness(t *testing.T) *lifecycleHarness {
	t.Helper()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	hub := NewHub(log, nil)
	device := &DeviceConn{wsConn: newWSConn(context.Background(), nil, 64, 100*time.Millisecond), DeviceID: "device", SessionAuthLease: true}
	hub.RegisterDevice(device)
	tokens := auth.NewTokenService(rdb, "lifecycle-test")
	tokens.OnRevoked = func(token string) { hub.RevokeCredential(token, false) }
	endpoint := &ClientEndpoint{Hub: hub, Tokens: tokens, McpTokens: &fakeMcpResolver{tokens: map[string]int64{"mcp-test": 42}}, Devices: signalingDeviceStore{true}, Users: signalingUserStore{}, Log: log, Lifetime: context.Background(), AllowedReturnURLs: []string{"https://app.example/ad-login"}, Options: Options{SendBuffer: 16, WriteTimeout: time.Second, ReadDeadline: time.Minute, MaxMessageSize: 4096}}
	server := httptest.NewServer(endpoint)
	t.Cleanup(server.Close)
	t.Cleanup(device.Close)
	return &lifecycleHarness{t, mr, tokens, hub, device, "ws" + strings.TrimPrefix(server.URL, "http")}
}

func (h *lifecycleHarness) dial(token string, mcp bool) (*websocket.Conn, string) {
	h.t.Helper()
	headers := http.Header{}
	role := "user"
	if mcp {
		role = "agent"
		headers.Set("Authorization", "Bearer "+token)
	} else {
		headers.Set("Origin", "https://app.example")
		headers.Set("Cookie", auth.BrowserSessionCookieName+"="+token)
	}
	conn, response, err := websocket.DefaultDialer.Dial(h.url+"?id=device&clientType="+role, headers)
	if response != nil {
		response.Body.Close()
	}
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { _ = conn.Close() })
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var metadata struct {
		ClientID string `json:"client_id"`
	}
	if err := conn.ReadJSON(&metadata); err != nil {
		h.t.Fatal(err)
	}
	return conn, metadata.ClientID
}

func (h *lifecycleHarness) frame(kind, id string) map[string]any {
	h.t.Helper()
	deadline := time.After(2 * time.Second)
	for {
		select {
		case payload := <-h.device.send:
			var frame map[string]any
			if err := json.Unmarshal(payload, &frame); err != nil {
				h.t.Fatal(err)
			}
			if frame["type"] == kind && frame["client_id"] == id {
				return frame
			}
		case <-deadline:
			h.t.Fatalf("missing %s for client", kind)
			return nil
		}
	}
}

func requireCloseCode(t *testing.T, conn *websocket.Conn, code int) {
	t.Helper()
	conn.SetReadDeadline(time.Now().Add(8 * time.Second))
	_, _, err := conn.ReadMessage()
	if !websocket.IsCloseError(err, code) {
		t.Fatalf("expected close %d, got %v", code, err)
	}
}

func requireLive(t *testing.T, conn *websocket.Conn) {
	t.Helper()
	conn.SetReadDeadline(time.Now().Add(time.Second))
	if err := conn.WriteMessage(websocket.TextMessage, []byte("ping")); err != nil {
		t.Fatal(err)
	}
	_, reply, err := conn.ReadMessage()
	if err != nil || string(reply) != "pong" {
		t.Fatalf("unrelated session was affected: %v", err)
	}
}

func TestBrowserReplacementAndLogoutLeaveMCPConnected(t *testing.T) {
	h := newLifecycleHarness(t)
	a, err := h.tokens.Login(context.Background(), 42, "")
	if err != nil {
		t.Fatal(err)
	}
	old, oldID := h.dial(a, false)
	mcp, mcpID := h.dial("mcp-test", true)
	if err := old.WriteJSON(map[string]any{"type": "offer", "data": map[string]string{"sd": "test"}}); err != nil {
		t.Fatal(err)
	}
	offer := h.frame("offer", oldID)
	expires := int64(offer["data"].(map[string]any)["authorizationExpiresAt"].(float64))
	if expires <= time.Now().UnixMilli() || expires > time.Now().Add(authorizationLeaseTTL).UnixMilli() {
		t.Fatal("unbounded offer lease")
	}
	b, err := h.tokens.Login(context.Background(), 42, "")
	if err != nil {
		t.Fatal(err)
	}
	requireCloseCode(t, old, 4401)
	h.frame("session_close", oldID)
	requireLive(t, mcp)
	current, currentID := h.dial(b, false)
	// Revoking an MCP token is also independent of the current browser.
	h.hub.RevokeCredential("mcp-test", true)
	requireCloseCode(t, mcp, 4401)
	h.frame("session_close", mcpID)
	requireLive(t, current)
	if err := h.tokens.Logout(context.Background(), b); err != nil {
		t.Fatal(err)
	}
	requireCloseCode(t, current, 4401)
	h.frame("session_close", currentID)
}

func TestExpiredBrowserSessionCannotKeepExistingSignaling(t *testing.T) {
	h := newLifecycleHarness(t)
	token, err := h.tokens.Login(context.Background(), 42, "")
	if err != nil {
		t.Fatal(err)
	}
	conn, id := h.dial(token, false)
	h.mr.FastForward(31 * 24 * time.Hour)
	requireCloseCode(t, conn, 4401)
	h.frame("session_close", id)
}

func TestSocketCloseAndUnbindReachTheDevice(t *testing.T) {
	h := newLifecycleHarness(t)
	token, err := h.tokens.Login(context.Background(), 42, "")
	if err != nil {
		t.Fatal(err)
	}
	conn, id := h.dial(token, false)
	conn.Close()
	h.frame("session_close", id)
	a, _ := h.dial(token, false)
	m, _ := h.dial("mcp-test", true)
	h.hub.CloseDevice("device")
	requireCloseCode(t, a, 4403)
	requireCloseCode(t, m, 4403)
	// Unbind closes the device's transport; firmware closes all cloud peers
	// on that transport loss. A per-client frame cannot be required afterwards.
	select {
	case <-h.device.Done():
	default:
		t.Fatal("unbind left device transport active")
	}
}

func TestLegacyDeviceConnectsWithoutLeaseAndStillRevokesSignaling(t *testing.T) {
	h := newLifecycleHarness(t)
	h.device.SessionAuthLease = false
	token, err := h.tokens.Login(context.Background(), 42, "")
	if err != nil {
		t.Fatal(err)
	}
	conn, id := h.dial(token, false)
	requireLive(t, conn)
	if err := conn.WriteJSON(map[string]any{"type": "offer", "data": map[string]string{"sd": "legacy-sdp"}}); err != nil {
		t.Fatal(err)
	}
	offer := h.frame("offer", id)
	data := offer["data"].(map[string]any)
	if data["sd"] != "legacy-sdp" {
		t.Fatal("legacy SDP changed")
	}
	if _, exists := data["authorizationExpiresAt"]; exists {
		t.Fatal("lease sent to legacy device")
	}
	if err := conn.WriteJSON(map[string]any{"type": "new-ice-candidate", "data": map[string]string{"candidate": "legacy-ice"}}); err != nil {
		t.Fatal(err)
	}
	h.frame("new-ice-candidate", id)
	h.mr.FastForward(31 * 24 * time.Hour)
	requireCloseCode(t, conn, 4401)
	select {
	case payload := <-h.device.send:
		t.Fatalf("unexpected lease protocol message: %s", payload)
	default:
	}
}

func TestBrowserCannotClaimMCPRole(t *testing.T) {
	h := newLifecycleHarness(t)
	token, err := h.tokens.Login(context.Background(), 42, "")
	if err != nil {
		t.Fatal(err)
	}
	mcp, _ := h.dial("mcp-test", true)
	headers := http.Header{"Origin": []string{"https://app.example"}, "Cookie": []string{auth.BrowserSessionCookieName + "=" + token}}
	conn, response, err := websocket.DefaultDialer.Dial(h.url+"?id=device&clientType=agent", headers)
	if conn != nil {
		conn.Close()
	}
	if response == nil || response.StatusCode != 403 {
		t.Fatalf("browser spoofed MCP role: %v", err)
	}
	response.Body.Close()
	user, id := h.dial(token, false)
	if err := user.WriteJSON(map[string]any{"type": "offer", "data": map[string]string{"clientType": "agent", "sd": "test"}}); err != nil {
		t.Fatal(err)
	}
	requireCloseCode(t, user, 4403)
	h.frame("session_close", id)
	requireLive(t, mcp)
}
