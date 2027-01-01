package alerts

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestNotifyManualReview(t *testing.T) {
	t.Parallel()

	var (
		mu       sync.Mutex
		received []Payload
		ctHeader string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var p Payload
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			t.Errorf("decode payload: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		ctHeader = r.Header.Get("Content-Type")
		received = append(received, p)
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	fixedNow := time.Unix(1700000000, 0).UTC()
	n := NewNotifier(srv.URL, WithClock(func() time.Time { return fixedNow }))
	n.NotifyManualReview(context.Background(), "claim-123", "crashed before opid persisted")
	n.Close()

	mu.Lock()
	defer mu.Unlock()
	if ctHeader != "application/json" {
		t.Fatalf("Content-Type = %q, want application/json", ctHeader)
	}
	if len(received) != 1 {
		t.Fatalf("received %d payloads, want 1", len(received))
	}
	p := received[0]
	if p.Event != EventManualReview || p.ClaimID != "claim-123" || p.Timestamp != 1700000000 {
		t.Fatalf("unexpected payload: %+v", p)
	}
	if p.Detail != "crashed before opid persisted" {
		t.Fatalf("unexpected detail: %q", p.Detail)
	}
}

func TestLowBalanceRateLimitAndRecoveryReset(t *testing.T) {
	t.Parallel()

	var (
		mu       sync.Mutex
		received []Payload
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var p Payload
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			t.Errorf("decode payload: %v", err)
		}
		mu.Lock()
		received = append(received, p)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	var clockMu sync.Mutex
	now := time.Unix(1700000000, 0).UTC()
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}
	getNow := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}

	n := NewNotifier(srv.URL, WithClock(getNow))
	ctx := context.Background()

	// Threshold 0 disables low-balance alerts.
	n.CheckBalance(ctx, 0, 0)

	// 1. Drop below threshold -> fires alert (including spendableZat == 0).
	n.CheckBalance(ctx, 0, 100_000_000)

	// 2. 30 minutes later still low -> suppressed by 1h rate limit.
	advance(30 * time.Minute)
	n.CheckBalance(ctx, 50_000_000, 100_000_000)

	// 3. Another 31 minutes later (61m total) still low -> fires again.
	advance(31 * time.Minute)
	n.CheckBalance(ctx, 40_000_000, 100_000_000)

	// 4. 5 minutes later balance recovers -> resets cooldown.
	advance(5 * time.Minute)
	n.CheckBalance(ctx, 150_000_000, 100_000_000)

	// 5. 1 minute later drops below threshold again -> fires immediately!
	advance(1 * time.Minute)
	n.CheckBalance(ctx, 80_000_000, 100_000_000)

	n.Close()

	mu.Lock()
	defer mu.Unlock()
	if len(received) != 3 {
		t.Fatalf("received %d low-balance alerts, want 3: %+v", len(received), received)
	}
	if received[0].Event != EventLowBalance || received[0].SpendableZat != 0 || received[0].ThresholdZat != 100_000_000 {
		t.Fatalf("unexpected first alert: %+v", received[0])
	}
	if received[1].SpendableZat != 40_000_000 {
		t.Fatalf("unexpected second alert: %+v", received[1])
	}
	if received[2].SpendableZat != 80_000_000 {
		t.Fatalf("unexpected third alert after recovery: %+v", received[2])
	}
}

func TestNonBlockingAndSecretURLNeverLogged(t *testing.T) {
	t.Parallel()

	if DefaultTimeout != 5*time.Second {
		t.Fatalf("DefaultTimeout = %v, want 5s", DefaultTimeout)
	}

	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, nil))

	secretPath := "/hooks/super-secret-token-xyz123"
	client := &http.Client{Timeout: 100 * time.Millisecond}
	n := NewNotifier(srv.URL+secretPath, WithHTTPClient(client), WithLogger(logger))

	start := time.Now()
	n.NotifyManualReview(context.Background(), "claim-slow", "slow server test")
	elapsed := time.Since(start)
	if elapsed > 50*time.Millisecond {
		t.Fatalf("NotifyManualReview blocked for %v; expected non-blocking", elapsed)
	}

	// Let client timeout fire, then close release and drain.
	time.Sleep(150 * time.Millisecond)
	close(release)
	n.Close()
	n.Close() // idempotent

	logs := logBuf.String()
	if strings.Contains(logs, "super-secret-token-xyz123") || strings.Contains(logs, srv.URL) {
		t.Fatalf("webhook secret URL leaked in logs: %s", logs)
	}
}

func TestNoopEmptyWebhookURL(t *testing.T) {
	t.Parallel()

	n := NewNotifier("")
	n.NotifyManualReview(context.Background(), "c1", "detail")
	n.NotifyLowBalance(context.Background(), 0, 100)
	n.NotifyBalanceRecovered()
	n.Close()
}
