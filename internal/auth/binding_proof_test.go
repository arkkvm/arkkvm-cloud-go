package auth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

func TestBindingProofAndExpiration(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()
	s := NewTokenService(rdb, "test-secret")
	ctx := context.Background()
	verifier := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	sum := sha256.Sum256([]byte(verifier))
	pending, err := s.CreateBindingRequest(ctx, "device-1", "http://192.168.77.39/ad-login", base64.RawURLEncoding.EncodeToString(sum[:]))
	if err != nil {
		t.Fatal(err)
	}
	mr.FastForward(4 * time.Minute)
	p, err := s.ApproveBinding(ctx, pending, 42)
	if err != nil {
		t.Fatal(err)
	}
	same, err := s.ApproveBinding(ctx, pending, 42)
	if err != nil || same.TempToken != p.TempToken {
		t.Fatal("confirmation retry changed token")
	}
	if _, err := s.ApproveBinding(ctx, pending, 99); err == nil {
		t.Fatal("approval changed owner")
	}
	for _, bad := range []struct{ token, id, proof string }{
		{p.TempToken, pending.RequestID, ""},
		{p.TempToken, pending.RequestID, strings.Repeat("a", 43)},
		{p.TempToken, strings.Repeat("f", 64), verifier},
		{strings.Repeat("e", 64), pending.RequestID, verifier},
	} {
		if _, err := s.ExchangeProtectedPairingToken(ctx, bad.token, bad.id, bad.proof); err == nil {
			t.Fatal("invalid proof accepted")
		}
	}
	first, err := s.ExchangeProtectedPairingToken(ctx, p.TempToken, pending.RequestID, verifier)
	if err != nil || first.Attempted {
		t.Fatal("invalid proof burned valid request")
	}
	retry, err := s.ExchangeProtectedPairingToken(ctx, p.TempToken, pending.RequestID, verifier)
	if err != nil || !retry.Attempted || retry.SecretToken != first.SecretToken {
		t.Fatal("unsafe retry")
	}
	mr.FastForward(time.Minute)
	if _, err := s.BindingRequest(ctx, pending.RequestID); err == nil {
		t.Fatal("request lifetime extended")
	}
	if _, err := s.ExchangeProtectedPairingToken(ctx, p.TempToken, pending.RequestID, verifier); err == nil {
		t.Fatal("expired token accepted")
	}
}

func TestBindingConcurrentExchangeOnlyOneMayCreate(t *testing.T) {
	s := newTestTokenService(t)
	ctx := context.Background()
	verifier := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	sum := sha256.Sum256([]byte(verifier))
	pending, err := s.CreateBindingRequest(ctx, "dev", "http://192.168.1.2/ad-login", base64.RawURLEncoding.EncodeToString(sum[:]))
	if err != nil {
		t.Fatal(err)
	}
	p, err := s.ApproveBinding(ctx, pending, 42)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	results := make(chan *DevicePairing, 12)
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p, err := s.ExchangeProtectedPairingToken(ctx, p.TempToken, pending.RequestID, verifier)
			if err != nil {
				t.Error(err)
				return
			}
			results <- p
		}()
	}
	wg.Wait()
	close(results)
	first := 0
	for result := range results {
		if !result.Attempted {
			first++
		}
		if result.SecretToken != p.SecretToken {
			t.Fatal("credential rotated")
		}
	}
	if first != 1 {
		t.Fatalf("create attempts=%d", first)
	}
}
func TestBindingRateLimitIsolatedAndExpires(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()
	s := NewTokenService(rdb, "test")
	ctx := context.Background()
	for i := 0; i < 30; i++ {
		if !s.AllowBindingRequest(ctx, "source-a") {
			t.Fatal("early limit")
		}
	}
	if s.AllowBindingRequest(ctx, "source-a") || !s.AllowBindingRequest(ctx, "source-b") {
		t.Fatal("rate isolation failed")
	}
	mr.FastForward(time.Minute)
	if !s.AllowBindingRequest(ctx, "source-a") {
		t.Fatal("limit did not expire")
	}
}

func TestBindingStatusRateLimit(t *testing.T) {
	ctx := context.Background()
	rdb := redis.NewClient(&redis.Options{Addr: miniredis.RunT(t).Addr()})
	defer rdb.Close()
	tokens := NewTokenService(rdb, "test-secret")
	for i := 0; i < 60; i++ {
		if !tokens.AllowBindingStatus(ctx, "source-a") {
			t.Fatal("status quota exhausted early")
		}
	}
	if tokens.AllowBindingStatus(ctx, "source-a") {
		t.Fatal("status quota not enforced")
	}
	if !tokens.AllowBindingStatus(ctx, "source-b") {
		t.Fatal("source isolation failed")
	}
	if !tokens.AllowBindingRequest(ctx, "source-a") {
		t.Fatal("status exhausted creation quota")
	}
}
