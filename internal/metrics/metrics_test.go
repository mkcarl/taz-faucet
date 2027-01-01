package metrics

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/taz-faucet/taz-faucet/internal/config"
	"github.com/taz-faucet/taz-faucet/internal/storage"
)

func TestNormalizeEndpoint(t *testing.T) {
	cases := map[string]string{
		"/healthz":                         "/healthz",
		"/readyz":                          "/readyz",
		"/api/stats":                       "/api/stats",
		"/api/claim":                       "/api/claim",
		"/api/claim/abcdef0123456789":      "/api/claim/:id",
		"/api/session/start":               "/api/session/start",
		"/api/session/deadbeef":            "/api/session/:id",
		"/api/session/deadbeef/share":      "/api/session/:id/share",
		"/api/unknown":                     "/other",
		"/internal/v1/worker/next":         "/other",
		"/":                                "/spa",
		"/assets/index-12345.js":           "/spa",
	}
	for in, want := range cases {
		if got := NormalizeEndpoint(in); got != want {
			t.Errorf("NormalizeEndpoint(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCollector_ExpositionAndPrivacy(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "metrics.db")
	store, err := storage.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	now := int64(1_800_000_000)
	if err := store.UpsertNodeStatus(ctx, storage.NodeStatus{
		ChainTipHeight:     4_806_500,
		WalletSyncedHeight: 4_806_499,
		TipTime:            now - 42,
		Synced:             true,
		SpendableZat:       2_500_000_000,
		UnconfirmedZat:     100_000_000,
		ReadyNoteCount:     7,
		UpdatedAt:          now - 5,
	}); err != nil {
		t.Fatal(err)
	}

	_, err = store.EnqueueDirectClaim(ctx, storage.DirectClaimParams{
		ID:                 "c1",
		Address:            "tmTest1",
		ReceiverType:       "p2pkh",
		ReceiverKey:        "rk1",
		ClaimIPKey:         "hmac-ip-a",
		AmountZat:          50_000_000,
		CooldownSeconds:    3600,
		DailyCapZat:        1_000_000_000,
		IPv6PrefixDailyMax: 10,
		MaxPendingClaims:   50,
		Now:                now - 100,
	})
	if err != nil {
		t.Fatal(err)
	}

	c := NewCollector()
	// Visitor older than 24h must expire out.
	c.RecordVisitor("hmac-old", now-90_000)
	c.RecordVisitor("hmac-ip-a", now-10)
	c.RecordVisitor("hmac-ip-b", now-5)
	c.RecordRequest("/api/claim/supersecretid123", http.MethodGet, http.StatusOK)
	c.RecordRequest("/api/stats", http.MethodGet, http.StatusOK)

	cfg := config.Config{
		DailyCapZat:               1_000_000_000,
		WorkerPollIntervalSeconds: 15,
	}
	handler := c.Handler(cfg, store, func() int64 { return now })

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /metrics status=%d body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()

	expects := []string{
		"taz_faucet_node_synced 1",
		"taz_faucet_chain_tip_height 4806500",
		"taz_faucet_wallet_synced_height 4806499",
		"taz_faucet_tip_age_seconds 42",
		"taz_faucet_heartbeat_age_seconds 5",
		"taz_faucet_wallet_spendable_taz 25.00000000",
		"taz_faucet_wallet_unconfirmed_taz 1.00000000",
		"taz_faucet_wallet_ready_notes 7",
		"taz_faucet_dispensed_24h_taz 0.50000000",
		"taz_faucet_daily_cap_taz 10.00000000",
		"taz_faucet_remaining_cap_taz 9.50000000",
		`taz_faucet_claims_total{status="queued"} 1`,
		`taz_faucet_claims_24h{status="queued"} 1`,
		"taz_faucet_unique_visitors_24h 2",
		"taz_faucet_unique_claimers_24h 1",
		`taz_faucet_http_requests_total{endpoint="/api/claim/:id",method="GET",status="200"} 1`,
		`taz_faucet_http_requests_total{endpoint="/api/stats",method="GET",status="200"} 1`,
	}
	for _, want := range expects {
		if !strings.Contains(body, want) {
			t.Errorf("missing expected metric line %q in output:\n%s", want, body)
		}
	}

	if strings.Contains(body, "supersecretid123") || strings.Contains(body, "hmac-ip-a") || strings.Contains(body, "hmac-old") {
		t.Fatalf("metrics output leaked raw ID or HMAC key:\n%s", body)
	}

	// Non-/metrics path returns 404.
	rec404 := httptest.NewRecorder()
	handler.ServeHTTP(rec404, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec404.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on non-/metrics path, got %d", rec404.Code)
	}
}
