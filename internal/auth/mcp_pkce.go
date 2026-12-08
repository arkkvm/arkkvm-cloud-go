package auth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"regexp"
)

var verifierPattern = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)

func ValidMcpChallenge(value string) bool {
	b, err := base64.RawURLEncoding.DecodeString(value)
	return err == nil && len(b) == 32 && base64.RawURLEncoding.EncodeToString(b) == value
}

// ExchangeMcpGrant requires S256 proof; old codes without a challenge fail closed.
func (s *TokenService) ExchangeMcpGrant(ctx context.Context, code, req, verifier string) (int64, error) {
	raw, err := consumeScript.Run(ctx, s.rdb, []string{mcpCodeKeyPrefix + code}).Text()
	if err != nil {
		return 0, ErrInvalidToken
	}
	var grant mcpGrant
	if json.Unmarshal([]byte(raw), &grant) != nil || grant.UserID <= 0 || grant.Req != req || !ValidMcpChallenge(grant.Challenge) || !verifierPattern.MatchString(verifier) {
		return 0, ErrInvalidToken
	}
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(challenge), []byte(grant.Challenge)) != 1 {
		return 0, ErrInvalidToken
	}
	return grant.UserID, nil
}
