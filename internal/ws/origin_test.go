package ws

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"arkkvm.com/arkkvm-cloud/internal/auth"
)

func TestOriginPolicyAcrossCredentials(t *testing.T) {
	e := &ClientEndpoint{AllowedReturnURLs: []string{"https://app.arkkvm.com/ad-login"}}
	e.init()
	for _, credential := range []string{"cookie", "legacy", "mcp"} {
		for _, tc := range []struct {
			name     string
			origins  []string
			metadata string
			allowed  bool
		}{
			{"trusted", []string{"https://app.arkkvm.com"}, "same-site", true},
			{"older browser", []string{"https://app.arkkvm.com"}, "", true},
			{"attacker", []string{"https://attacker.example"}, "", false},
			{"sibling", []string{"https://evil.arkkvm.com"}, "same-site", false},
			{"null", []string{"null"}, "", false},
			{"empty", []string{""}, "", false},
			{"duplicate", []string{"https://app.arkkvm.com", "https://attacker.example"}, "", false},
			{"port", []string{"https://app.arkkvm.com:444"}, "", false},
			{"cross site", []string{"https://app.arkkvm.com"}, "cross-site", false},
			{"missing browser origin", nil, "same-site", false},
			{"native", nil, "", credential != "cookie"},
		} {
			t.Run(credential+"/"+tc.name, func(t *testing.T) {
				r := httptest.NewRequest("GET", "https://api.arkkvm.com/webrtc/signaling/client?id=device", nil)
				if tc.origins != nil {
					r.Header["Origin"] = tc.origins
				}
				if tc.metadata != "" {
					r.Header.Set("Sec-Fetch-Site", tc.metadata)
				}
				switch credential {
				case "cookie":
					r.AddCookie(&http.Cookie{Name: auth.BrowserSessionCookieName, Value: "session"})
				case "legacy":
					r.URL.RawQuery += "&token=session"
				case "mcp":
					r.Header.Set("Authorization", "Bearer mcp")
				}
				_, _, err := e.signalingHandshakeCredential(r)
				accepted := tc.allowed && credential != "legacy"
				if (err == nil) != accepted {
					t.Fatalf("credential accepted=%v want=%v", err == nil, accepted)
				}
				if tc.origins != nil && e.upgrader.CheckOrigin(r) != tc.allowed {
					t.Fatal("upgrader origin policy differs")
				}
				if !accepted {
					// Rejection must precede device lookup, even with credential
					// headers present. This endpoint deliberately has no Hub/store.
					w := httptest.NewRecorder()
					e.ServeHTTP(w, r)
					if w.Code != http.StatusUnauthorized {
						t.Fatalf("handshake rejection status=%d", w.Code)
					}
				}
			})
		}
	}
}

func TestDeviceRejectsBrowserBeforeCredentialLookup(t *testing.T) {
	e := &DeviceEndpoint{} // nil store must never be reached by browser requests.
	e.init()
	for _, header := range []string{"Origin", "Sec-Fetch-Site", "Sec-Fetch-Mode", "Sec-Fetch-Dest"} {
		t.Run(header, func(t *testing.T) {
			r := httptest.NewRequest("GET", "https://api.arkkvm.com/", nil)
			r.Header.Set(header, "https://app.arkkvm.com")
			r.Header.Set("Authorization", "Bearer synthetic-device-secret")
			w := httptest.NewRecorder()
			e.ServeHTTP(w, r)
			if w.Code != http.StatusForbidden || e.upgrader.CheckOrigin(r) {
				t.Fatal("device endpoint accepted browser")
			}
		})
	}
	r := httptest.NewRequest("GET", "https://api.arkkvm.com/", nil)
	if !e.upgrader.CheckOrigin(r) {
		t.Fatal("native device origin rejected")
	}
	w := httptest.NewRecorder()
	e.ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatal("native device skipped authentication")
	}
}
