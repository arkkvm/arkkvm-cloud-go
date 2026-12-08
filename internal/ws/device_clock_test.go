package ws

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

type clockDeviceStore struct{}

func (clockDeviceStore) FindBySecretToken(context.Context, string) (string, *string, error) {
	return "clock-device", nil, nil
}
func (clockDeviceStore) UpdateCloudVersion(context.Context, string, string) error { return nil }

func TestDeviceHandshakeSuppliesCloudClockForLegacyAndLeaseDevices(t *testing.T) {
	for _, capability := range []string{"", "lease-v1"} {
		t.Run(capability, func(t *testing.T) {
			log := slog.New(slog.NewTextHandler(io.Discard, nil))
			endpoint := &DeviceEndpoint{Hub: NewHub(log, nil), RealDevice: clockDeviceStore{}, Log: log, Lifetime: context.Background(), Options: Options{SendBuffer: 16, WriteTimeout: time.Second, ReadDeadline: time.Minute, HeartbeatInterval: time.Minute, MaxMessageSize: 4096}}
			endpoint.init()
			server := httptest.NewServer(endpoint)
			defer server.Close()
			headers := http.Header{"Authorization": {"Bearer device-secret"}, "X-Device-Id": {"clock-device"}, "X-Ignore-Ping": {"true"}}
			if capability != "" {
				headers.Set("X-Cloud-Session-Auth", capability)
			}
			before := time.Now().UnixMilli()
			conn, response, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http"), headers)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			stamp, err := strconv.ParseInt(response.Header.Get("X-Cloud-Time-Ms"), 10, 64)
			if err != nil || stamp < before || stamp > time.Now().UnixMilli() {
				t.Fatalf("invalid cloud clock: %d %v", stamp, err)
			}
		})
	}
}
