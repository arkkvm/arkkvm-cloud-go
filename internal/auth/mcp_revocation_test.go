package auth

import (
	"arkkvm.com/arkkvm-cloud/internal/model"
	"context"
	"errors"
	"testing"
	"time"
)

type revokeStore struct{ lookupError, writeError error }

func (s revokeStore) Create(*model.McpToken) error { return nil }
func (s revokeStore) FindActiveByHash(string) (*model.McpToken, error) {
	return &model.McpToken{ID: 1}, s.lookupError
}
func (s revokeStore) TouchLastUsed(int64, time.Time) error { return nil }
func (s revokeStore) Revoke(int64, time.Time) error        { return s.writeError }

func TestMcpRevocationMustNotReportDatabaseFailureAsSuccess(t *testing.T) {
	unavailable := errors.New("storage unavailable")
	for _, tc := range []struct {
		name                  string
		store                 revokeStore
		wantError, wantNotify bool
	}{
		{"lookup failure", revokeStore{lookupError: unavailable}, true, false},
		{"write failure", revokeStore{writeError: unavailable}, true, false},
		{"already revoked", revokeStore{lookupError: model.ErrMcpTokenNotFound}, false, false},
		{"committed revocation", revokeStore{}, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := NewMcpTokenService(tc.store)
			notified := false
			s.OnRevoked = func(string) { notified = true }
			err := s.Revoke(context.Background(), "synthetic-test-credential")
			if (err != nil) != tc.wantError || notified != tc.wantNotify {
				t.Fatal("revocation outcome or notification incorrect")
			}
		})
	}
}
