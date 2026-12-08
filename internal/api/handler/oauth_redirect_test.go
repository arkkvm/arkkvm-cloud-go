package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"arkkvm.com/arkkvm-cloud/internal/service"
	"github.com/gin-gonic/gin"
)

func TestOAuthRejectsUnregisteredReturnBeforeAuthorization(t *testing.T) {
	for _, client := range []string{"", "mcp"} {
		t.Run(client, func(t *testing.T) {
			gp, _ := newGoogleTestProvider(t)
			h := newOAuthHarness(t, []service.OAuthProvider{gp})
			form := url.Values{"returnTo": {"https://attacker.example/ad-login"}, "deviceId": {"dev-1"}, "client": {client}, "req": {"binding"}}
			resp := h.authorize(t, "google", form.Encode())
			defer resp.Body.Close()
			if resp.StatusCode != 400 || resp.Header.Get("Location") != "" || len(resp.Cookies()) != 0 || h.users.got != "" {
				t.Fatal("untrusted target reached authorization")
			}
		})
	}
}

func TestOAuthRejectsPreviouslySignedUntrustedCallback(t *testing.T) {
	gp, _ := newGoogleTestProvider(t)
	h := newOAuthHarness(t, []service.OAuthProvider{gp})
	existing, err := h.tokens.Login(context.Background(), 42, "")
	if err != nil {
		t.Fatal(err)
	}
	auth := h.authorize(t, "google", "returnTo=https://app.example.com/ad-login&deviceId=dev-1")
	defer auth.Body.Close()
	cookies := auth.Cookies()
	auth.Header.Del("Set-Cookie")
	for _, cookie := range cookies {
		if cookie.Name != "returnTo" {
			auth.Header.Add("Set-Cookie", cookie.String())
		}
	}
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	h.handler.cookies.Set(c, "returnTo", "https://attacker.example/ad-login")
	for _, value := range w.Header().Values("Set-Cookie") {
		auth.Header.Add("Set-Cookie", value)
	}
	resp := h.callback(t, auth, "google", "&state=unused")
	defer resp.Body.Close()
	if resp.StatusCode != 400 || resp.Header.Get("Location") != "" || h.users.got != "" {
		t.Fatal("signed untrusted callback reached credential issuance")
	}
	if _, _, err := h.tokens.Resolve(context.Background(), existing); err != nil {
		t.Fatal("rejecting callback revoked existing session")
	}
}

func TestOAuthRechecksRegistrationOnCallback(t *testing.T) {
	gp, _ := newGoogleTestProvider(t)
	h := newOAuthHarness(t, []service.OAuthProvider{gp})
	auth := h.authorize(t, "google", "returnTo=https://app.example.com/ad-login")
	defer auth.Body.Close()
	h.handler.allowedReturnURLs = nil
	resp := h.callback(t, auth, "google", "&state=unused")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || resp.Header.Get("Location") != "" {
		t.Fatal("removed registration still accepted")
	}
}

func TestLoopbackCannotReceiveBrowserSession(t *testing.T) {
	gp, _ := newGoogleTestProvider(t)
	h := newOAuthHarness(t, []service.OAuthProvider{gp})
	resp := h.authorize(t, "google", "returnTo=http://127.0.0.1:52190/ad-login&deviceId=dev-1")
	defer resp.Body.Close()
	if resp.StatusCode != 400 {
		t.Fatal("MCP loopback exception escaped into browser login")
	}
}
