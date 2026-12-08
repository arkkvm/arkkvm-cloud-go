package handler

import (
	"crypto/tls"
	"net/http/httptest"
	"testing"

	"arkkvm.com/arkkvm-cloud/internal/pkg"
	"github.com/gin-gonic/gin"
)

func TestOAuthBaseURLTrustedProxy(t *testing.T) {
	policy, err := pkg.NewTrustedProxies([]string{"10.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, peer, proto, host, want string
		enabled, tls, duplicate       bool
	}{
		{name: "trusted nginx preserves legacy callback", peer: "10.0.0.1:123", proto: "https", host: "api-tst.example.com", enabled: true, want: "https://api-tst.example.com"},
		{name: "direct client spoof ignored", peer: "203.0.113.8:123", proto: "https", host: "attacker.example", enabled: true, want: "http://backend.internal:6612"},
		{name: "forwarding disabled", peer: "10.0.0.1:123", proto: "https", host: "api-tst.example.com", want: "http://backend.internal:6612"},
		{name: "direct TLS preserved", peer: "203.0.113.8:123", proto: "http", host: "attacker.example", enabled: true, tls: true, want: "https://backend.internal:6612"},
		{name: "host injection ignored", peer: "10.0.0.1:123", proto: "https", host: "attacker.example/path", enabled: true, want: "https://backend.internal:6612"},
		{name: "duplicate host ignored", peer: "10.0.0.1:123", proto: "https", host: "api-tst.example.com", enabled: true, duplicate: true, want: "https://backend.internal:6612"},
		{name: "invalid protocol ignored", peer: "10.0.0.1:123", proto: "https,http", host: "api-tst.example.com", enabled: true, want: "http://api-tst.example.com"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := &OAuthHandler{trustProxyHeaders: tc.enabled, trustedProxies: policy}
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			c.Request = httptest.NewRequest("GET", "http://backend.internal:6612/oidc/google", nil)
			c.Request.RemoteAddr = tc.peer
			if tc.tls {
				c.Request.TLS = &tls.ConnectionState{}
			}
			c.Request.Header.Set("X-Forwarded-Proto", tc.proto)
			c.Request.Header.Set("X-Forwarded-Host", tc.host)
			c.Request.Header.Set("Forwarded", "proto=https;host=attacker.example")
			if tc.duplicate {
				c.Request.Header.Add("X-Forwarded-Host", "attacker.example")
			}
			if got := h.baseURL(c); got != tc.want {
				t.Fatalf("got %q want %q", got, tc.want)
			}
		})
	}
}
