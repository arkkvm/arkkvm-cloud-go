package handler

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"arkkvm.com/arkkvm-cloud/internal/service"
	"github.com/gin-gonic/gin"
)

// With no services wired, the retired route must still reject requests:
// this guards against accidentally reading device credentials or issuing sessions.
func TestQuickLoginRetiredWithoutServices(t *testing.T) {
	h := &OAuthHandler{}
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/oidc/quick?deviceId=dev-1&secretToken=device-secret", nil)
	c.Request.Header.Set("X-Device-Token", "device-secret")
	h.QuickLogin(c)
	if w.Code != http.StatusGone {
		t.Fatalf("status=%d want=410", w.Code)
	}
}

func TestQuickLoginCannotMintOwnerSession(t *testing.T) {
	h := newOAuthHarness(t, nil)
	h.devices.secret = "device-secret"
	// A legacy false configuration must no longer restore C1.
	h.handler.quickLoginRequireSecret = false
	for _, tc := range []struct {
		name, query, header, value string
		want                       int
	}{
		{"missing", "", "", "", 410},
		{"query rejected", "&secretToken=device-secret", "", "", 410},
		{"wrong header", "", "X-Device-Token", "wrong", 410},
		{"wrong device", "", "X-Device-Token", "device-secret", 410},
		{"header", "", "X-Device-Token", "device-secret", 410},
		{"bearer", "", "Authorization", "Bearer device-secret", 410},
		{"query rejected with header", "&secretToken=device-secret", "X-Device-Token", "device-secret", 410},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := h.srv.URL + "/oidc/quick?deviceId=dev-1" + tc.query
			if tc.name == "wrong device" {
				target = h.srv.URL + "/oidc/quick?deviceId=other"
			}
			req, _ := http.NewRequest(http.MethodGet, target, nil)
			if tc.header != "" {
				req.Header.Set(tc.header, tc.value)
			}
			resp, err := h.srv.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != tc.want {
				t.Fatalf("status=%d want=%d", resp.StatusCode, tc.want)
			}
			body, _ := io.ReadAll(resp.Body)
			if _, _, err := h.tokens.Resolve(req.Context(), string(body)); err == nil {
				t.Fatal("retired endpoint returned a valid account session")
			}

		})
	}
}

func TestGoogleCallbackRejectsMissingOrWrongState(t *testing.T) {
	gp, _ := newGoogleTestProvider(t)
	h := newOAuthHarness(t, []service.OAuthProvider{gp})
	for _, state := range []string{"", "wrong"} {
		auth := h.authorize(t, "google", "returnTo=https://app.example.com/ad-login&deviceId=dev-1")
		resp := h.callback(t, auth, "google", "&state="+state)
		auth.Body.Close()
		resp.Body.Close()
		if resp.StatusCode != 400 || resp.Header.Get("Location") != "" || h.users.got != "" {
			t.Fatal("unbound callback must fail before identity persistence and credential redirect")
		}
	}
}

func TestOAuthInternalErrorsAreNotReturned(t *testing.T) {
	fp := &fakeProvider{name: "github", exchangeErr: errors.New("private-host:3306 password=secret")}
	h := newOAuthHarness(t, []service.OAuthProvider{fp})
	auth := h.authorize(t, "github", "returnTo=https://app.example.com/ad-login")
	defer auth.Body.Close()
	resp := h.callback(t, auth, "github", "&state="+url.QueryEscape(fp.authState))
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if strings.Contains(string(body), "private-host") || strings.Contains(string(body), "secret") {
		t.Fatal("provider error leaked")
	}
}

type errorTransport struct{}

func (errorTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("internal-host:443 password=private-secret")
}

func TestICEErrorIsGeneric(t *testing.T) {
	h := &WebrtcHandler{turn: service.NewTurnService(service.TurnConfig{CloudflareKeyID: "key", Client: &http.Client{Transport: errorTransport{}}})}
	r := gin.New()
	r.POST("/ice", h.IceConfig)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/ice", nil))
	if strings.Contains(w.Body.String(), "internal-host") || strings.Contains(w.Body.String(), "private-secret") || !strings.Contains(w.Body.String(), "failed to obtain ICE configuration") {
		t.Fatalf("unexpected body: %s", w.Body.String())
	}
}

func TestOAuthUserPersistenceErrorIsGeneric(t *testing.T) {
	fp := &fakeProvider{name: "github"}
	h := newOAuthHarness(t, []service.OAuthProvider{fp})
	h.users.err = errors.New("mysql private-host:3306 password=private-secret")
	auth := h.authorize(t, "github", "returnTo=https://app.example.com/ad-login")
	defer auth.Body.Close()
	resp := h.callback(t, auth, "github", "&state="+url.QueryEscape(fp.authState))
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 500 || string(body) != "Unable to complete login" || resp.Header.Get("Location") != "" {
		t.Fatalf("unexpected error response: %d %s", resp.StatusCode, body)
	}
}

func TestOAuthResponsesDoNotCacheOrReferCredentials(t *testing.T) {
	gp, _ := newGoogleTestProvider(t)
	h := newOAuthHarness(t, []service.OAuthProvider{gp})
	resp := h.authorizeAndCallback(t, "google", "returnTo=https://app.example.com/ad-login", "")
	defer resp.Body.Close()
	if resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Fatal("credential redirect must prevent cache and referrer forwarding")
	}
}
