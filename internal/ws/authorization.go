package ws

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"
)

// The firmware bounds authorization independently of browser/MCP cooperation.
// These are protocol constants, not a fallback to indefinite authorization.
const authorizationCheckInterval = 5 * time.Second

// Firmware caps each lease at 30s. Issue 20s, reserving 10s for device
// clock skew; local monotonic expiry remains bounded even if NTP changes.
const authorizationLeaseTTL = 20 * time.Second

func credentialHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// Revocation is credential-specific: logging out a browser never revokes MCP.
func (h *Hub) RevokeCredential(token string, mcp bool) {
	hash := credentialHash(token)
	for _, client := range h.clients.Snapshot() {
		if client.AuthMCP == mcp && client.CredentialHash == hash {
			client.wsConn.closeUnauthorized()
		}
	}
}

func (e *ClientEndpoint) authorized(ctx context.Context, client *ClientConn, device *DeviceConn, token string) bool {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var userID int64
	var err error
	if client.AuthMCP {
		if e.McpTokens == nil {
			return false
		}
		userID, err = e.McpTokens.Resolve(ctx, token)
	} else {
		userID, _, err = e.Tokens.Resolve(ctx, token)
	}
	if err != nil || userID != client.UserID || e.Hub.Device(client.DeviceID) != device {
		return false
	}
	ok, err := e.Devices.BelongsToUser(ctx, client.DeviceID, userID)
	return err == nil && ok
}

func authorizationFrame(kind, clientID string, expiresAt int64) []byte {
	frame, _ := json.Marshal(struct {
		Type      string `json:"type"`
		ClientID  string `json:"client_id"`
		ExpiresAt int64  `json:"authorizationExpiresAt,omitempty"`
	}{kind, clientID, expiresAt})
	return frame
}

func (e *ClientEndpoint) watchAuthorization(client *ClientConn, device *DeviceConn, token string) {
	ticker := time.NewTicker(authorizationCheckInterval)
	defer ticker.Stop()
	for {
		select {
		case <-client.Done():
			return
		case <-ticker.C:
			if e.Hub.Device(client.DeviceID) != device {
				client.Close()
				return
			}
			// Timestamp before validation so a slow lookup never extends the lease.
			expires := time.Now().Add(authorizationLeaseTTL).UnixMilli()
			if !e.authorized(client.ctx, client, device, token) {
				client.wsConn.closeUnauthorized()
				return
			}
			if client.ctx.Err() != nil {
				return
			}
			if !device.SessionAuthLease {
				continue // Legacy devices retain signaling checks without lease protocol messages.
			}
			if err := device.SendTo(authorizationFrame("session_authorization", client.ClientID, expires)); err != nil {
				client.wsConn.closeUnauthorized()
				return
			}
		}
	}
}
