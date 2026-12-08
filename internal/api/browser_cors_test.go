package api

import (
	"arkkvm.com/arkkvm-cloud/internal/api/handler"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBrowserCredentialCORS(t *testing.T) {
	router := NewRouter(Deps{BrowserOrigins: []string{"https://app.arkkvm.com/ad-login"}, OAuth: &handler.OAuthHandler{}, Release: &handler.ReleaseHandler{}, Devices: &handler.DeviceHandler{}, Mcp: &handler.McpHandler{}, Users: &handler.UserHandler{}, Webrtc: &handler.WebrtcHandler{}})
	for _, origin := range []string{"https://app.arkkvm.com", "https://attacker.example"} {
		request := httptest.NewRequest("OPTIONS", "/devices", nil)
		request.Header.Set("Origin", origin)
		request.Header.Set("Access-Control-Request-Method", "POST")
		request.Header.Set("Access-Control-Request-Headers", "X-CSRF-Token")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != 204 {
			t.Fatal("preflight failed")
		}
		if origin == "https://app.arkkvm.com" {
			if response.Header().Get("Access-Control-Allow-Origin") != origin || response.Header().Get("Access-Control-Allow-Credentials") != "true" || !strings.Contains(response.Header().Get("Access-Control-Allow-Headers"), "X-CSRF-Token") || strings.Contains(response.Header().Get("Access-Control-Expose-Headers"), "X-Session-Reference") {
				t.Fatal("invalid credential CORS")
			}
		} else if response.Header().Get("Access-Control-Allow-Credentials") != "" {
			t.Fatal("untrusted origin can read credential responses")
		}
	}
	for _, path := range []string{"/devices", "/webrtc/ice_config", "/me"} {
		request := httptest.NewRequest("GET", path, nil)
		request.Header.Set("Origin", "https://app.arkkvm.com")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		exposed := strings.Contains(response.Header().Get("Access-Control-Expose-Headers"), "X-Session-Reference")
		if exposed != (path == "/me") {
			t.Fatal("session reference CORS exposure is not scoped to GET /me")
		}
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest("POST", "/webrtc/signaling/session", nil))
	if response.Code != 404 || len(response.Result().Cookies()) != 0 {
		t.Fatal("retired Cookie exchange still available")
	}
}
