package api

import (
	"bytes"
	"fmt"
	"log/slog"
	"net/http/httptest"
	"strings"
	"syscall"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestRequestPanicCannotLogCredentials(t *testing.T) {
	for _, tc := range []struct {
		name       string
		value      any
		written    bool
		status     int
		diagnostic bool
	}{
		{"panic", "synthetic-panic-credential", false, 500, true},
		{"broken pipe", fmt.Errorf("synthetic-panic-credential: %w", syscall.EPIPE), false, 200, false},
		{"response started", "synthetic-panic-credential", true, 200, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var outer, safe bytes.Buffer
			r := gin.New()
			r.Use(gin.RecoveryWithWriter(&outer))
			r.GET("/webrtc/signaling/client", requestRecovery(slog.New(slog.NewTextHandler(&safe, nil))), func(c *gin.Context) {
				if tc.written {
					c.String(200, "started")
				}
				panic(tc.value)
			})
			req := httptest.NewRequest("GET", "/webrtc/signaling/client?token=synthetic-query-credential", nil)
			req.Header.Set("Cookie", "synthetic-cookie-credential")
			req.Header.Set("Sec-WebSocket-Protocol", "arkkvm-signaling-v1, arkkvm-auth.synthetic-header-credential")
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)
			if w.Code != tc.status {
				t.Fatalf("status=%d", w.Code)
			}
			if outer.Len() != 0 {
				t.Fatal("outer recovery must not dump request")
			}
			if tc.diagnostic && !strings.Contains(safe.String(), "request panic") {
				t.Fatal("missing safe diagnostic")
			}
			for _, value := range []string{"synthetic-query-credential", "synthetic-header-credential", "synthetic-panic-credential", "synthetic-cookie-credential"} {
				if strings.Contains(safe.String()+outer.String()+w.Body.String(), value) {
					t.Fatal("credential appeared in panic output")
				}
			}
		})
	}
}
