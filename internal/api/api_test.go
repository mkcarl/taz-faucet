package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/taz-faucet/taz-faucet/internal/config"
	"github.com/taz-faucet/taz-faucet/internal/pow"
	"github.com/taz-faucet/taz-faucet/internal/security"
	"github.com/taz-faucet/taz-faucet/internal/storage"
	"github.com/taz-faucet/taz-faucet/internal/wallet"
)

const testBase58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

func makeTestTMAddress(seed byte) string {
	var payload [22]byte
	payload[0] = 0x1D
	payload[1] = 0x25
	for i := 2; i < 22; i++ {
		payload[i] = seed + byte(i)
	}
	first := sha256.Sum256(payload[:])
	second := sha256.Sum256(first[:])
	var full [26]byte
	copy(full[:22], payload[:])
	copy(full[22:], second[:4])

	var digits []byte
	for _, b := range full {
		carry := int(b)
		for j := 0; j < len(digits); j++ {
			carry += int(digits[j]) << 8
			digits[j] = byte(carry % 58)
			carry /= 58
		}
		for carry > 0 {
			digits = append(digits, byte(carry%58))
			carry /= 58
		}
	}
	var out strings.Builder
	for _, b := range full {
		if b != 0 {
			break
		}
		out.WriteByte('1')
	}
	for i := len(digits) - 1; i >= 0; i-- {
		out.WriteByte(testBase58Alphabet[digits[i]])
	}
	return out.String()
}

type fakeTurnstile struct {
	err error
}

func (f fakeTurnstile) Verify(context.Context, string) error {
	return f.err
}

type faultWallet struct {
	*wallet.MockWallet
	validateErr   error
	validateValid *bool
}

func (f *faultWallet) ValidateAddress(ctx context.Context, addr string) (wallet.AddressValidationResult, error) {
	if f.validateErr != nil {
		return wallet.AddressValidationResult{}, f.validateErr
	}
	if f.validateValid != nil {
		return wallet.AddressValidationResult{Valid: *f.validateValid, Address: addr}, nil
	}
	return f.MockWallet.ValidateAddress(ctx, addr)
}

func newTestConfig(t *testing.T, powEnabled bool) config.Config {
	t.Helper()
	return config.Config{
		AppMode:                   config.ModeAll,
		ListenAddr:                "127.0.0.1:8080",
		DBPath:                    filepath.Join(t.TempDir(), "faucet.db"),
		WalletDriver:              config.WalletDriverMock,
		ShieldedMemo:              "Sent by taz-faucet",
		FixedClaimZat:             10_000_000, // 0.1 TAZ
		PoWEnabled:                powEnabled,
		PoWAlgorithm:              config.PoWAlgorithmSHA256,
		BaseShareWork:             2, // fast for real share solving in tests
		ShareRewardZat:            125_000,
		MaxClaimZat:               20_000_000, // 0.2 TAZ (160 shares)
		MinPayoutZat:              1_000_000,  // 0.01 TAZ (8 shares)
		MinMaxClaimSeconds:        90,
		SessionTTLSeconds:         1800,
		SessionClaimGraceSeconds:  120,
		ClaimCooldownSeconds:      86400,
		DailyCapZat:               1_000_000_000, // 10 TAZ
		IPv6PrefixDailyMaxClaims:  10,
		MaxPendingClaims:          50,
		MaxTipAgeMinutes:          30,
		WorkerPollIntervalSeconds: 15,
		WorkerLeaseSeconds:        60,
		TrustedProxyHeader:        "CF-Connecting-IP",
		TrustedProxyCIDRs: []netip.Prefix{
			netip.MustParsePrefix("127.0.0.1/32"),
			netip.MustParsePrefix("::1/128"),
		},
		IPHMACKey:             bytes.Repeat([]byte{0x11}, 32),
		TurnstileDisabled:     true,
		MockInitialBalanceZat: 1_000_000_000,
		MockReadyNotes:        10,
		MockChainHeight:       3_000_000,
		MockTipAgeSeconds:     5,
	}
}

func openTestStore(t *testing.T, dbPath string) *storage.SQLiteStore {
	t.Helper()
	store, err := storage.OpenSQLite(context.Background(), dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func doReq(t *testing.T, h http.Handler, method, path, clientIP string, body any, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var reader io.Reader
	if body != nil {
		switch v := body.(type) {
		case string:
			reader = strings.NewReader(v)
		case []byte:
			reader = bytes.NewReader(v)
		default:
			raw, err := json.Marshal(v)
			if err != nil {
				t.Fatalf("marshal body: %v", err)
			}
			reader = bytes.NewReader(raw)
		}
	}
	req := httptest.NewRequest(method, path, reader)
	req.RemoteAddr = "127.0.0.1:43210"
	if clientIP != "" {
		req.Header.Set("CF-Connecting-IP", clientIP)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func decodeErrorCode(t *testing.T, rec *httptest.ResponseRecorder) (string, int64) {
	t.Helper()
	var env struct {
		Error struct {
			Code              string `json:"code"`
			Message           string `json:"message"`
			RetryAfterSeconds int64  `json:"retryAfterSeconds"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode error envelope (status %d, body %q): %v", rec.Code, rec.Body.String(), err)
	}
	return env.Error.Code, env.Error.RetryAfterSeconds
}

func solvePoWNonce(t *testing.T, algo, challengeHex string, work uint64) string {
	t.Helper()
	for n := uint64(0); n < 1_000_000; n++ {
		ok, err := pow.VerifyShare(algo, challengeHex, n, work)
		if err != nil {
			t.Fatalf("VerifyShare: %v", err)
		}
		if ok {
			return strconv.FormatUint(n, 10)
		}
	}
	t.Fatalf("failed to solve PoW for work=%d", work)
	return ""
}

func TestHealthzReadyzStatsAndSPA(t *testing.T) {
	cfg := newTestConfig(t, false)
	store := openTestStore(t, cfg.DBPath)
	now := int64(1_700_000_000)
	h := NewPublicHandler(ServerDependencies{
		Config: cfg,
		Queue:  store,
		Wallet: wallet.NewMockWallet(cfg),
		Clock:  func() int64 { return now },
	})

	// /healthz requires no proxy header and has security headers + no-store
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.RemoteAddr = "198.51.100.10:9999"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /healthz: got %d, want 200", rec.Code)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected Cache-Control: no-store, got %q", rec.Header().Get("Cache-Control"))
	}
	if rec.Header().Get("Content-Security-Policy") == "" {
		t.Fatal("expected Content-Security-Policy header on /healthz")
	}

	// /readyz before node_status initialized -> 503
	rec = doReq(t, h, http.MethodGet, "/readyz", "", nil, nil)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET /readyz uninitialized: got %d, want 503", rec.Code)
	}

	// /readyz when synced and fresh -> 200
	err := store.UpsertNodeStatus(context.Background(), storage.NodeStatus{
		ChainTipHeight:     3_000_000,
		WalletSyncedHeight: 3_000_000,
		TipTime:            now - 10,
		Synced:             true,
		SpendableZat:       500_000_000,
		ReadyNoteCount:     5,
		UpdatedAt:          now - 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	rec = doReq(t, h, http.MethodGet, "/readyz", "", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /readyz synced: got %d (%s), want 200", rec.Code, rec.Body.String())
	}

	// /readyz when stale (> max(60, 3*15) = 60s) -> 503
	now += 70
	rec = doReq(t, h, http.MethodGet, "/readyz", "", nil, nil)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET /readyz stale: got %d, want 503", rec.Code)
	}
	now -= 70

	// /readyz when unsynced -> 503
	_ = store.UpsertNodeStatus(context.Background(), storage.NodeStatus{
		Synced:    false,
		LastError: "syncing blocks",
		UpdatedAt: now,
	})
	rec = doReq(t, h, http.MethodGet, "/readyz", "", nil, nil)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET /readyz unsynced: got %d, want 503", rec.Code)
	}

	// Restore synced for /api/stats
	_ = store.UpsertNodeStatus(context.Background(), storage.NodeStatus{
		ChainTipHeight:     3_000_000,
		WalletSyncedHeight: 3_000_000,
		TipTime:            now - 5,
		Synced:             true,
		SpendableZat:       500_000_000,
		ReadyNoteCount:     5,
		UpdatedAt:          now,
	})

	rec = doReq(t, h, http.MethodGet, "/api/stats", "203.0.113.5", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/stats: got %d (%s)", rec.Code, rec.Body.String())
	}
	var stats StatsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &stats); err != nil {
		t.Fatalf("decode /api/stats: %v", err)
	}
	if stats.FixedClaimTaz != "0.10000000" || stats.MaxClaimTaz != "0.20000000" || stats.SpendableTaz != "5.00000000" {
		t.Fatalf("unexpected fixed-point TAZ strings: %+v", stats)
	}
	if !stats.Synced || stats.ReadyNoteCount != 5 || stats.MaxShares != 160 {
		t.Fatalf("unexpected /api/stats fields: %+v", stats)
	}

	// Embedded SPA & assets CSP check
	rec = doReq(t, h, http.MethodGet, "/", "", nil, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "<html") {
		t.Fatalf("GET /: got %d, body=%q", rec.Code, rec.Body.String())
	}
	csp := rec.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "worker-src 'self'") || strings.Contains(csp, "'wasm-unsafe-eval'") {
		t.Fatalf("unexpected sha256 CSP: %q", csp)
	}

	// Client route falls back to index.html
	rec = doReq(t, h, http.MethodGet, "/claim/status", "", nil, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "<html") {
		t.Fatalf("GET client route: got %d", rec.Code)
	}

	// wasm_exec.js & argon2id.wasm carry SecurityHeaders
	for _, p := range []string{"/wasm_exec.js", "/argon2id.wasm"} {
		rec = doReq(t, h, http.MethodGet, p, "", nil, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: got %d", p, rec.Code)
		}
		if rec.Header().Get("Content-Security-Policy") == "" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("missing security headers on %s", p)
		}
	}

	// Missing assets & /api/* & /internal/* must NOT fall back to index.html
	for _, p := range []string{"/assets/does-not-exist.js", "/missing.wasm", "/missing.css", "/missing.xml", "/internal/v1/node-status"} {
		rec = doReq(t, h, http.MethodGet, p, "", nil, nil)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("GET %s: got %d, want 404", p, rec.Code)
		}
	}
	rec = doReq(t, h, http.MethodGet, "/api/unknown", "203.0.113.5", nil, nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET /api/unknown: got %d, want 404", rec.Code)
	}

	// SEO static assets served with expected Content-Types when present in DistFS.
	seoAssets := []struct {
		path string
		ct   string
		body string
	}{
		{"/robots.txt", "text/plain", "Sitemap: https://taz-faucet.mkcarl.com/sitemap.xml"},
		{"/sitemap.xml", "application/xml", "https://taz-faucet.mkcarl.com/"},
		{"/favicon.svg", "image/svg+xml", "<svg"},
		{"/og-image.png", "image/png", "PNG"},
	}
	for _, a := range seoAssets {
		rec = doReq(t, h, http.MethodGet, a.path, "", nil, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: got %d, want 200", a.path, rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, a.ct) {
			t.Fatalf("GET %s: Content-Type=%q, want substring %q", a.path, ct, a.ct)
		}
		if !strings.Contains(rec.Body.String(), a.body) {
			t.Fatalf("GET %s: body missing %q", a.path, a.body)
		}
	}

	// Argon2id CSP includes 'wasm-unsafe-eval'
	cfgArgon := newTestConfig(t, true)
	cfgArgon.PoWAlgorithm = config.PoWAlgorithmArgon2id
	hArgon := NewPublicHandler(ServerDependencies{Config: cfgArgon, Queue: store})
	rec = doReq(t, hArgon, http.MethodGet, "/wasm_exec.js", "", nil, nil)
	if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "'wasm-unsafe-eval'") {
		t.Fatalf("expected wasm-unsafe-eval in argon2id CSP: %q", rec.Header().Get("Content-Security-Policy"))
	}
}

func TestProxyAndInputGuards(t *testing.T) {
	cfg := newTestConfig(t, false)
	store := openTestStore(t, cfg.DBPath)
	h := NewPublicHandler(ServerDependencies{Config: cfg, Queue: store})

	// Untrusted proxy remote addr -> 403 proxy_untrusted
	req := httptest.NewRequest(http.MethodGet, "/api/stats", nil)
	req.RemoteAddr = "198.51.100.99:1234"
	req.Header.Set("CF-Connecting-IP", "203.0.113.10")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("untrusted proxy: got %d, want 403", rec.Code)
	}
	if code, _ := decodeErrorCode(t, rec); code != "proxy_untrusted" {
		t.Fatalf("got code %q, want proxy_untrusted", code)
	}

	// Missing CF-Connecting-IP -> 400 invalid_client_ip
	rec = doReq(t, h, http.MethodGet, "/api/stats", "", nil, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("missing client ip: got %d, want 400", rec.Code)
	}
	if code, _ := decodeErrorCode(t, rec); code != "invalid_client_ip" {
		t.Fatalf("got code %q, want invalid_client_ip", code)
	}

	// Malformed CF-Connecting-IP -> 400 invalid_client_ip
	rec = doReq(t, h, http.MethodGet, "/api/stats", "not-an-ip", nil, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad client ip: got %d, want 400", rec.Code)
	}

	// Wrong Content-Type -> 415 unsupported_media_type
	rec = doReq(t, h, http.MethodPost, "/api/claim", "203.0.113.10", `{"address":"x"}`, map[string]string{"Content-Type": "text/plain"})
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("wrong content-type: got %d, want 415", rec.Code)
	}
	if code, _ := decodeErrorCode(t, rec); code != "unsupported_media_type" {
		t.Fatalf("got code %q, want unsupported_media_type", code)
	}

	// Oversized JSON (>4096 bytes) -> 413 payload_too_large
	bigBody := `{"address":"` + strings.Repeat("a", 5000) + `"}`
	rec = doReq(t, h, http.MethodPost, "/api/claim", "203.0.113.10", bigBody, nil)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body: got %d, want 413", rec.Code)
	}
	if code, _ := decodeErrorCode(t, rec); code != "payload_too_large" {
		t.Fatalf("got code %q, want payload_too_large", code)
	}

	// Unknown JSON field -> 400 invalid_request
	rec = doReq(t, h, http.MethodPost, "/api/claim", "203.0.113.11", `{"address":"tmBsTi2xWTjUdEXnuTceL7fecEQKeWaPDJd","extra":1}`, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown field: got %d, want 400", rec.Code)
	}
	if code, _ := decodeErrorCode(t, rec); code != "invalid_request" {
		t.Fatalf("got code %q, want invalid_request", code)
	}
}

func TestM1DirectClaimFlow(t *testing.T) {
	cfg := newTestConfig(t, false)
	cfg.TurnstileDisabled = false
	cfg.TurnstileSiteKey = "site"
	cfg.TurnstileSecretKey = "secret"
	store := openTestStore(t, cfg.DBPath)
	now := int64(1_700_000_000)

	var wakeups atomic.Int32
	fw := &faultWallet{MockWallet: wallet.NewMockWallet(cfg)}

	// 1. Turnstile fail-closed check
	hFailTurnstile := NewPublicHandler(ServerDependencies{
		Config:    cfg,
		Queue:     store,
		Wallet:    fw,
		Turnstile: fakeTurnstile{err: security.ErrTurnstileFailed},
		Clock:     func() int64 { return now },
	})
	addr1 := makeTestTMAddress(1)
	rec := doReq(t, hFailTurnstile, http.MethodPost, "/api/claim", "203.0.113.1", map[string]string{"address": addr1, "turnstileToken": "bad"}, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("turnstile failed: got %d, want 403", rec.Code)
	}
	if code, _ := decodeErrorCode(t, rec); code != "turnstile_failed" {
		t.Fatalf("got %q, want turnstile_failed", code)
	}

	// Main handler with passing turnstile
	h := NewPublicHandler(ServerDependencies{
		Config:    cfg,
		Queue:     store,
		Wallet:    fw,
		Turnstile: security.NoopVerifier{},
		WakeupFn:  func() { wakeups.Add(1) },
		Clock:     func() int64 { return now },
	})

	// 2. /api/session/* returns 404 when POW_ENABLED=false
	for _, tc := range []struct{ m, p string }{
		{http.MethodPost, "/api/session/start"},
		{http.MethodGet, "/api/session/abc"},
		{http.MethodPost, "/api/session/abc/share"},
	} {
		rec = doReq(t, h, tc.m, tc.p, "203.0.113.2", map[string]string{}, nil)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s %s with POW_ENABLED=false: got %d, want 404", tc.m, tc.p, rec.Code)
		}
	}

	// 3. Invalid address -> 400 invalid_address
	rec = doReq(t, h, http.MethodPost, "/api/claim", "203.0.113.3", map[string]string{"address": "t1InvalidMainnet", "turnstileToken": "ok"}, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid address: got %d, want 400", rec.Code)
	}
	if code, _ := decodeErrorCode(t, rec); code != "invalid_address" {
		t.Fatalf("got %q, want invalid_address", code)
	}

	// 4. Wallet RPC error on ValidateAddress -> 503 wallet_unavailable
	fw.validateErr = errors.New("rpc timeout")
	rec = doReq(t, h, http.MethodPost, "/api/claim", "203.0.113.3", map[string]string{"address": addr1, "turnstileToken": "ok"}, nil)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("wallet error: got %d, want 503", rec.Code)
	}
	if code, _ := decodeErrorCode(t, rec); code != "wallet_unavailable" {
		t.Fatalf("got %q, want wallet_unavailable", code)
	}
	fw.validateErr = nil

	// 5. Valid direct claim -> 202 + wakeup + GET /api/claim/:id
	rec = doReq(t, h, http.MethodPost, "/api/claim", "203.0.113.10", map[string]string{"address": addr1, "turnstileToken": "ok"}, nil)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("valid claim: got %d (%s), want 202", rec.Code, rec.Body.String())
	}
	var created ClaimCreateResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.ClaimID == "" || created.Status != storage.ClaimStatusQueued || created.AmountZat != cfg.FixedClaimZat || created.AmountTaz != "0.10000000" {
		t.Fatalf("unexpected claim create response: %+v", created)
	}
	if wakeups.Load() != 1 {
		t.Fatalf("expected 1 wakeup call, got %d", wakeups.Load())
	}

	rec = doReq(t, h, http.MethodGet, "/api/claim/"+created.ClaimID, "203.0.113.10", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/claim/:id: got %d", rec.Code)
	}
	var statusResp ClaimStatusResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &statusResp)
	if statusResp.ClaimID != created.ClaimID || statusResp.AmountTaz != "0.10000000" {
		t.Fatalf("unexpected claim status: %+v", statusResp)
	}

	// Missing claim -> 404
	rec = doReq(t, h, http.MethodGet, "/api/claim/does-not-exist", "203.0.113.10", nil, nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing claim: got %d, want 404", rec.Code)
	}

	// 6. Cooldown active -> 429 cooldown_active + retryAfterSeconds
	addr2 := makeTestTMAddress(2)
	rec = doReq(t, h, http.MethodPost, "/api/claim", "203.0.113.10", map[string]string{"address": addr2, "turnstileToken": "ok"}, nil)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("cooldown claim: got %d, want 429", rec.Code)
	}
	code, retry := decodeErrorCode(t, rec)
	if code != "cooldown_active" || retry <= 0 {
		t.Fatalf("expected cooldown_active with retryAfter>0, got code=%q retry=%d", code, retry)
	}

	// 7. Cap exhausted without burning cooldown
	cfgLowCap := newTestConfig(t, false)
	cfgLowCap.DailyCapZat = cfgLowCap.FixedClaimZat // 1 claim exhausts cap
	storeLow := openTestStore(t, cfgLowCap.DBPath)
	hLow := NewPublicHandler(ServerDependencies{Config: cfgLowCap, Queue: storeLow, Clock: func() int64 { return now }})

	rec = doReq(t, hLow, http.MethodPost, "/api/claim", "203.0.113.20", map[string]string{"address": addr1}, nil)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("first claim: got %d", rec.Code)
	}
	// Second user hits cap_exhausted
	rec = doReq(t, hLow, http.MethodPost, "/api/claim", "203.0.113.21", map[string]string{"address": addr2}, nil)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("cap exhausted: got %d, want 429", rec.Code)
	}
	if code, _ := decodeErrorCode(t, rec); code != "cap_exhausted" {
		t.Fatalf("got %q, want cap_exhausted", code)
	}
	// Advance clock by 86401s (past cap window, though still within hypothetically longer cooldown if we test)
	// Verify addr2/203.0.113.21 was NOT put on cooldown by the rejected cap_exhausted request!
	now += 86401
	rec = doReq(t, hLow, http.MethodPost, "/api/claim", "203.0.113.21", map[string]string{"address": addr2}, nil)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected rejected cap_exhausted not to burn cooldown, got %d (%s)", rec.Code, rec.Body.String())
	}
}

func TestM2PoWFlowEdgeCases(t *testing.T) {
	cfg := newTestConfig(t, true)
	cfg.BaseShareWork = 2
	cfg.MinPayoutZat = 250_000 // 2 shares
	cfg.MaxClaimZat = 500_000  // 4 shares
	cfg.MinMaxClaimSeconds = 100
	cfg.DailyCapZat = 2_000_000 // 2M zat cap
	store := openTestStore(t, cfg.DBPath)
	now := int64(1_700_000_000)

	var wakeups atomic.Int32
	h := NewPublicHandler(ServerDependencies{
		Config:   cfg,
		Queue:    store,
		Wallet:   wallet.NewMockWallet(cfg),
		WakeupFn: func() { wakeups.Add(1) },
		Clock:    func() int64 { return now },
	})

	// 1. Sessionless POST /api/claim -> 403 pow_required
	addr1 := makeTestTMAddress(10)
	rec := doReq(t, h, http.MethodPost, "/api/claim", "203.0.113.30", map[string]string{"address": addr1, "turnstileToken": "ok"}, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("sessionless claim: got %d, want 403", rec.Code)
	}
	if code, _ := decodeErrorCode(t, rec); code != "pow_required" {
		t.Fatalf("got %q, want pow_required", code)
	}

	// 2. Start PoW session
	rec = doReq(t, h, http.MethodPost, "/api/session/start", "203.0.113.31", map[string]string{"address": addr1}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("start session: got %d (%s), want 201", rec.Code, rec.Body.String())
	}
	var startResp SessionStartResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &startResp)
	if startResp.SessionID == "" || startResp.SessionToken == "" || startResp.Work < 2 {
		t.Fatalf("unexpected start session response: %+v", startResp)
	}

	// Resume session via GET /api/session/:id (wrong token -> 401, right token -> 200)
	rec = doReq(t, h, http.MethodGet, "/api/session/"+startResp.SessionID, "203.0.113.31", nil, map[string]string{"X-Session-Token": "wrong"})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token GET session: got %d, want 401", rec.Code)
	}
	rec = doReq(t, h, http.MethodGet, "/api/session/"+startResp.SessionID, "203.0.113.31", nil, map[string]string{"X-Session-Token": startResp.SessionToken})
	if rec.Code != http.StatusOK {
		t.Fatalf("GET session: got %d (%s)", rec.Code, rec.Body.String())
	}

	// 3. Submit invalid nonce / invalid challenge / invalid pow
	rec = doReq(t, h, http.MethodPost, "/api/session/"+startResp.SessionID+"/share", "203.0.113.31",
		map[string]string{"challengeHex": startResp.ChallengeHex, "nonce": "abc"},
		map[string]string{"X-Session-Token": startResp.SessionToken})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid nonce: got %d, want 400", rec.Code)
	}

	// Solve share 1
	nonce1 := solvePoWNonce(t, startResp.PoWAlgorithm, startResp.ChallengeHex, startResp.Work)
	rec = doReq(t, h, http.MethodPost, "/api/session/"+startResp.SessionID+"/share", "203.0.113.31",
		map[string]string{"challengeHex": startResp.ChallengeHex, "nonce": nonce1},
		map[string]string{"X-Session-Token": startResp.SessionToken})
	if rec.Code != http.StatusOK {
		t.Fatalf("submit share 1: got %d (%s)", rec.Code, rec.Body.String())
	}
	var share1 ShareSubmitResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &share1)
	if !share1.Accepted || share1.AcceptedShares != 1 || share1.AccumulatedZat != 125_000 {
		t.Fatalf("unexpected share 1 response: %+v", share1)
	}

	// Replay share 1 -> 409 duplicate_share
	rec = doReq(t, h, http.MethodPost, "/api/session/"+startResp.SessionID+"/share", "203.0.113.31",
		map[string]string{"challengeHex": startResp.ChallengeHex, "nonce": nonce1},
		map[string]string{"X-Session-Token": startResp.SessionToken})
	if rec.Code != http.StatusConflict {
		t.Fatalf("replay share: got %d, want 409", rec.Code)
	}
	if code, _ := decodeErrorCode(t, rec); code != "duplicate_share" {
		t.Fatalf("got %q, want duplicate_share", code)
	}

	// Solve share 2
	nonce2 := solvePoWNonce(t, startResp.PoWAlgorithm, share1.NextChallengeHex, share1.NextWork)
	rec = doReq(t, h, http.MethodPost, "/api/session/"+startResp.SessionID+"/share", "203.0.113.31",
		map[string]string{"challengeHex": share1.NextChallengeHex, "nonce": nonce2},
		map[string]string{"X-Session-Token": startResp.SessionToken})
	if rec.Code != http.StatusOK {
		t.Fatalf("submit share 2: got %d (%s)", rec.Code, rec.Body.String())
	}

	// 4. Time floor active at elapsed=0 -> 429 time_floor_active with retryAfterSeconds (does NOT burn cooldown)
	rec = doReq(t, h, http.MethodPost, "/api/claim", "203.0.113.31",
		map[string]string{"sessionId": startResp.SessionID},
		map[string]string{"X-Session-Token": startResp.SessionToken})
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("time floor claim: got %d (%s), want 429", rec.Code, rec.Body.String())
	}
	if code, retry := decodeErrorCode(t, rec); code != "time_floor_active" || retry <= 0 {
		t.Fatalf("expected time_floor_active with retry>0, got code=%q retry=%d", code, retry)
	}

	// Advance clock by 60s -> timeAllowed = (500_000 * 60)/100 = 300_000 >= accumulated 250_000
	now += 60

	// 5. Cross-IP / CGNAT anti-griefing: IP B owning its own active session cannot claim IP A's session -> 409 session_conflict
	addr2 := makeTestTMAddress(11)
	rec = doReq(t, h, http.MethodPost, "/api/session/start", "203.0.113.32", map[string]string{"address": addr2}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("start session B: got %d", rec.Code)
	}
	rec = doReq(t, h, http.MethodPost, "/api/claim", "203.0.113.32",
		map[string]string{"sessionId": startResp.SessionID},
		map[string]string{"X-Session-Token": startResp.SessionToken})
	if rec.Code != http.StatusConflict {
		t.Fatalf("cross-IP hijack claim: got %d, want 409", rec.Code)
	}
	if code, _ := decodeErrorCode(t, rec); code != "session_conflict" {
		t.Fatalf("got %q, want session_conflict", code)
	}

	// Claim session A from IP C (no active session on IP C) -> succeeds, and puts BOTH startIP (31) and claimIP (33) on cooldown!
	rec = doReq(t, h, http.MethodPost, "/api/claim", "203.0.113.33",
		map[string]string{"sessionId": startResp.SessionID},
		map[string]string{"X-Session-Token": startResp.SessionToken})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("claim session A: got %d (%s), want 202", rec.Code, rec.Body.String())
	}

	// Verify both startIP (.31) and claimIP (.33) are on cooldown
	addr3 := makeTestTMAddress(12)
	rec = doReq(t, h, http.MethodPost, "/api/session/start", "203.0.113.31", map[string]string{"address": addr3}, nil)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("start_ip_key cooldown: got %d, want 429", rec.Code)
	}
	rec = doReq(t, h, http.MethodPost, "/api/session/start", "203.0.113.33", map[string]string{"address": addr3}, nil)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("claim_ip_key cooldown: got %d, want 429", rec.Code)
	}
}

func TestM2PrevWorkGraceKeyRotationAndIPv6Cap(t *testing.T) {
	// Test prev_work_until grace and IPv6 /48 cap + key rotation
	cfg := newTestConfig(t, true)
	cfg.BaseShareWork = 4
	cfg.MaxClaimZat = 4_000_000 // 32 shares -> share 17+ ramps work up
	cfg.MinPayoutZat = 125_000
	cfg.ShareRewardZat = 125_000
	cfg.DailyCapZat = 10_000_000
	cfg.MinMaxClaimSeconds = 0
	cfg.IPv6PrefixDailyMaxClaims = 1
	store := openTestStore(t, cfg.DBPath)
	now := int64(1_700_000_000)

	// Start a session directly via store with PrevWork=2, CurrentWork=1<<30 (impossible without solving), PrevWorkUntil=now+10
	// to test prev_work_until grace deterministically via HTTP POST /share!
	sessToken := "tok-prev-work-test-0123456789abcdef"
	ch, _ := pow.GenerateChallengeHex()
	sessID := "sess-prev-work"
	_, err := store.StartSession(context.Background(), storage.StartSessionParams{
		ID:                 sessID,
		TokenHash:          storage.HashSessionToken(sessToken),
		Address:            makeTestTMAddress(20),
		ReceiverType:       "p2pkh",
		ReceiverKey:        "rk1",
		StartIPKey:         security.ComputeIPKey(cfg.IPHMACKey, netip.MustParseAddr("2001:db8:abcd::1")),
		StartIPPrefixKey:   security.ComputeIPv6PrefixKey(cfg.IPHMACKey, netip.MustParseAddr("2001:db8:abcd::1")),
		PoWAlgo:            config.PoWAlgorithmSHA256,
		ChallengeHex:       ch,
		InitialWork:        2,
		MaxPayoutZat:       cfg.MaxClaimZat,
		MinPayoutZat:       cfg.MinPayoutZat,
		SessionTTLSeconds:  1800,
		GraceSeconds:       120,
		CooldownSeconds:    86400,
		DailyCapZat:        cfg.DailyCapZat,
		IPv6PrefixDailyMax: cfg.IPv6PrefixDailyMaxClaims,
		MaxPendingClaims:   50,
		Now:                now,
	})
	if err != nil {
		t.Fatal(err)
	}

	h := NewPublicHandler(ServerDependencies{
		Config: cfg,
		Queue:  store,
		Clock:  func() int64 { return now },
	})

	// Manually simulate a difficulty increase via SubmitShare NextWorkFn so PrevWork=2, CurrentWork=100000, PrevWorkUntil=now+10
	nonce := solvePoWNonce(t, config.PoWAlgorithmSHA256, ch, 2)
	nextCh, _ := pow.GenerateChallengeHex()
	res, err := store.SubmitShare(context.Background(), storage.SubmitShareParams{
		SessionID:            sessID,
		SessionToken:         sessToken,
		ChallengeHex:         ch,
		NonceHex:             fmt.Sprintf("%016x", mustParseUint(t, nonce)),
		NextChallengeHex:     nextCh,
		ShareRewardZat:       cfg.ShareRewardZat,
		MaxShares:            32,
		DailyCapZat:          cfg.DailyCapZat,
		SessionTTLSeconds:    1800,
		PrevWorkGraceSeconds: 10,
		Now:                  now,
		VerifiedWork:         2,
		NextWorkFn:           func(int64, int) uint64 { return 1_000_000_000 },
	})
	if err != nil {
		t.Fatal(err)
	}

	// Find a nonce valid for prevWork=2 (which fails work=1_000_000_000 with overwhelming probability)
	var prevOnlyNonce string
	for n := uint64(0); n < 10000; n++ {
		ok2, _ := pow.VerifyShare(config.PoWAlgorithmSHA256, res.NextChallengeHex, n, 2)
		okHard, _ := pow.VerifyShare(config.PoWAlgorithmSHA256, res.NextChallengeHex, n, 1_000_000_000)
		if ok2 && !okHard {
			prevOnlyNonce = strconv.FormatUint(n, 10)
			break
		}
	}
	if prevOnlyNonce == "" {
		t.Fatal("failed to find nonce valid only at prevWork=2")
	}

	// Within 10s grace -> accepted!
	now += 5
	rec := doReq(t, h, http.MethodPost, "/api/session/"+sessID+"/share", "2001:db8:abcd::2",
		map[string]string{"challengeHex": res.NextChallengeHex, "nonce": prevOnlyNonce},
		map[string]string{"X-Session-Token": sessToken})
	if rec.Code != http.StatusOK {
		t.Fatalf("prev_work within grace: got %d (%s), want 200", rec.Code, rec.Body.String())
	}

	// Rotate IPHMACKey -> claim from same IPv6 address under rotated key should NOT 409 even if another session exists
	cfgRotated := cfg
	cfgRotated.IPHMACPrevKey = cfg.IPHMACKey
	cfgRotated.IPHMACKey = bytes.Repeat([]byte{0x22}, 32)
	hRotated := NewPublicHandler(ServerDependencies{
		Config: cfgRotated,
		Queue:  store,
		Clock:  func() int64 { return now },
	})
	rec = doReq(t, hRotated, http.MethodPost, "/api/claim", "2001:db8:abcd::1",
		map[string]string{"sessionId": sessID},
		map[string]string{"X-Session-Token": sessToken})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("rotated key claim: got %d (%s), want 202", rec.Code, rec.Body.String())
	}

	// Different IPv6 host in same /48 prefix hits IPv6 /48 cap (max=1) -> 429 ipv6_prefix_cap
	rec = doReq(t, hRotated, http.MethodPost, "/api/session/start", "2001:db8:abcd::99",
		map[string]string{"address": makeTestTMAddress(21)}, nil)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("ipv6 /48 cap: got %d (%s), want 429", rec.Code, rec.Body.String())
	}
	if code, _ := decodeErrorCode(t, rec); code != "ipv6_prefix_cap" {
		t.Fatalf("got %q, want ipv6_prefix_cap", code)
	}
}

func TestM2CapExhaustedBelowMinPayoutWithoutCooldown(t *testing.T) {
	cfg := newTestConfig(t, true)
	cfg.MinPayoutZat = 250_000
	cfg.MaxClaimZat = 500_000
	cfg.ShareRewardZat = 125_000
	cfg.DailyCapZat = 500_000
	cfg.MinMaxClaimSeconds = 0
	store := openTestStore(t, cfg.DBPath)
	now := int64(1_700_000_000)

	h := NewPublicHandler(ServerDependencies{Config: cfg, Queue: store, Clock: func() int64 { return now }})

	// Start session for user 1
	rec := doReq(t, h, http.MethodPost, "/api/session/start", "203.0.113.40", map[string]string{"address": makeTestTMAddress(30)}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("start session: got %d", rec.Code)
	}
	var s1 SessionStartResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &s1)

	// Consume 400_000 zat of daily cap via another claim, leaving 100_000 < MinPayoutZat (250_000)
	_, err := store.EnqueueDirectClaim(context.Background(), storage.DirectClaimParams{
		ID:               "consume-cap",
		Address:          makeTestTMAddress(31),
		ReceiverType:     "p2pkh",
		ReceiverKey:      "rk-other",
		ClaimIPKey:       "ip-other",
		AmountZat:        400_000,
		CooldownSeconds:  86400,
		DailyCapZat:      cfg.DailyCapZat,
		MaxPendingClaims: 50,
		Now:              now,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Claiming session 1 fails with 429 cap_exhausted and does NOT burn cooldown
	// First solve 2 shares so accumulated >= MinPayoutZat
	ch := s1.ChallengeHex
	work := s1.Work
	for i := 0; i < 2; i++ {
		n := solvePoWNonce(t, s1.PoWAlgorithm, ch, work)
		rec = doReq(t, h, http.MethodPost, "/api/session/"+s1.SessionID+"/share", "203.0.113.40",
			map[string]string{"challengeHex": ch, "nonce": n},
			map[string]string{"X-Session-Token": s1.SessionToken})
		if rec.Code != http.StatusOK {
			t.Fatalf("share %d: got %d", i, rec.Code)
		}
		var sr ShareSubmitResponse
		_ = json.Unmarshal(rec.Body.Bytes(), &sr)
		ch = sr.NextChallengeHex
		work = sr.NextWork
	}

	rec = doReq(t, h, http.MethodPost, "/api/claim", "203.0.113.40",
		map[string]string{"sessionId": s1.SessionID},
		map[string]string{"X-Session-Token": s1.SessionToken})
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("cap exhausted claim: got %d (%s), want 429", rec.Code, rec.Body.String())
	}
	if code, _ := decodeErrorCode(t, rec); code != "cap_exhausted" {
		t.Fatalf("got %q, want cap_exhausted", code)
	}
}

func TestM3InternalAPIAndLeaseFencing(t *testing.T) {
	cfg := newTestConfig(t, false)
	store := openTestStore(t, cfg.DBPath)
	now := int64(1_700_000_000)

	const authToken = "super-secret-internal-token-32-chars!!"
	ih := NewInternalHandler(store, authToken, func() int64 { return now })

	// 1. Missing or invalid auth -> 401 unauthorized
	for _, hdr := range []string{"", "Basic abc", "Bearer wrong-token"} {
		req := httptest.NewRequest(http.MethodGet, "/internal/v1/node-status", nil)
		if hdr != "" {
			req.Header.Set("Authorization", hdr)
		}
		rec := httptest.NewRecorder()
		ih.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("auth %q: got %d, want 401", hdr, rec.Code)
		}
	}

	// 2. Wire RemoteClaimQueue against httptest.Server
	srv := httptest.NewServer(ih)
	defer srv.Close()

	rq, err := storage.NewRemoteClaimQueue(srv.URL, authToken, srv.Client())
	if err != nil {
		t.Fatal(err)
	}

	// Upsert & get node status
	wantSt := storage.NodeStatus{
		ChainTipHeight:     3_000_000,
		WalletSyncedHeight: 3_000_000,
		TipTime:            now - 5,
		Synced:             true,
		SpendableZat:       500_000_000,
		ReadyNoteCount:     5,
		UpdatedAt:          now,
	}
	if err := rq.UpsertNodeStatus(context.Background(), wantSt); err != nil {
		t.Fatalf("UpsertNodeStatus: %v", err)
	}
	gotSt, err := rq.GetNodeStatus(context.Background())
	if err != nil || !gotSt.Synced || gotSt.SpendableZat != wantSt.SpendableZat {
		t.Fatalf("GetNodeStatus: got %+v, err=%v", gotSt, err)
	}

	// Enqueue claim and acquire via remote queue
	_, err = store.EnqueueDirectClaim(context.Background(), storage.DirectClaimParams{
		ID:               "claim-m3-1",
		Address:          makeTestTMAddress(40),
		ReceiverType:     "p2pkh",
		ReceiverKey:      "rk-m3",
		ClaimIPKey:       "ip-m3",
		AmountZat:        cfg.FixedClaimZat,
		CooldownSeconds:  86400,
		DailyCapZat:      cfg.DailyCapZat,
		MaxPendingClaims: 50,
		Now:              now,
	})
	if err != nil {
		t.Fatal(err)
	}

	hasPending, err := rq.HasPendingOrSendingClaims(context.Background())
	if err != nil || !hasPending {
		t.Fatalf("HasPendingOrSendingClaims: got %v, err=%v", hasPending, err)
	}

	c1, err := rq.AcquireNextClaim(context.Background(), "worker-1", 60, now)
	if err != nil || c1 == nil || c1.LeaseEpoch != 1 {
		t.Fatalf("AcquireNextClaim: got %+v, err=%v", c1, err)
	}

	// AcquireExpiredSending MUST ignore startup=true when lease is unexpired!
	expired, err := rq.AcquireExpiredSending(context.Background(), "worker-2", 60, now+10, true)
	if err != nil {
		t.Fatalf("AcquireExpiredSending unexpired: %v", err)
	}
	if expired != nil {
		t.Fatalf("expected nil when lease_expires_at (%d) > now (%d) even with startup=true, got %+v", c1.LeaseExpiresAt, now+10, expired)
	}

	// Advance past lease expiry -> worker-2 takes over lease (epoch=2)
	expired, err = rq.AcquireExpiredSending(context.Background(), "worker-2", 60, now+61, false)
	if err != nil || expired == nil || expired.LeaseEpoch != 2 || expired.LeaseOwner != "worker-2" {
		t.Fatalf("AcquireExpiredSending expired: got %+v, err=%v", expired, err)
	}

	// Stale worker-1 fencing rejection -> ErrStaleLease (from 409 stale_lease)
	err = rq.RecordOpID(context.Background(), c1.Lease(), "op-stale", now+62)
	if !errors.Is(err, storage.ErrStaleLease) {
		t.Fatalf("expected ErrStaleLease for worker-1, got %v", err)
	}

	// Active worker-2 extends lease, requeues, re-acquires, marks failed, and tests manual_review + active_sending
	if err := rq.ExtendLease(context.Background(), expired.Lease(), 60, now+62); err != nil {
		t.Fatalf("ExtendLease worker-2: %v", err)
	}
	if err := rq.RecordOpID(context.Background(), expired.Lease(), "op-valid", now+63); err != nil {
		t.Fatalf("RecordOpID worker-2: %v", err)
	}
	if err := rq.MarkSent(context.Background(), expired.Lease(), "txid-valid", now+64); err != nil {
		t.Fatalf("MarkSent worker-2: %v", err)
	}

	// Second claim to cover RequeueClaim, active_sending, MarkManualReview, and MarkFailed
	_, err = store.EnqueueDirectClaim(context.Background(), storage.DirectClaimParams{
		ID:               "claim-m3-2",
		Address:          makeTestTMAddress(41),
		ReceiverType:     "p2pkh",
		ReceiverKey:      "rk-m3-2",
		ClaimIPKey:       "ip-m3-2",
		AmountZat:        cfg.FixedClaimZat,
		CooldownSeconds:  86400,
		DailyCapZat:      cfg.DailyCapZat,
		MaxPendingClaims: 50,
		Now:              now + 65,
	})
	if err != nil {
		t.Fatal(err)
	}
	c2, err := rq.AcquireNextClaim(context.Background(), "worker-2", 60, now+65)
	if err != nil || c2 == nil {
		t.Fatalf("AcquireNextClaim c2: %+v, err=%v", c2, err)
	}
	// Another acquire while sending -> ErrActiveSending (409 active_sending)
	if _, err := rq.AcquireNextClaim(context.Background(), "worker-3", 60, now+66); !errors.Is(err, storage.ErrActiveSending) {
		t.Fatalf("expected ErrActiveSending, got %v", err)
	}
	if err := rq.RequeueClaim(context.Background(), c2.Lease(), now+70, true, "transient", now+67); err != nil {
		t.Fatalf("RequeueClaim: %v", err)
	}
	c2, err = rq.AcquireNextClaim(context.Background(), "worker-2", 60, now+70)
	if err != nil || c2 == nil {
		t.Fatalf("re-acquire c2: %+v, err=%v", c2, err)
	}
	if err := rq.MarkManualReview(context.Background(), c2.Lease(), "ambiguous", now+71); err != nil {
		t.Fatalf("MarkManualReview: %v", err)
	}

	_, err = store.EnqueueDirectClaim(context.Background(), storage.DirectClaimParams{
		ID:               "claim-m3-3",
		Address:          makeTestTMAddress(42),
		ReceiverType:     "p2pkh",
		ReceiverKey:      "rk-m3-3",
		ClaimIPKey:       "ip-m3-3",
		AmountZat:        cfg.FixedClaimZat,
		CooldownSeconds:  86400,
		DailyCapZat:      cfg.DailyCapZat,
		MaxPendingClaims: 50,
		Now:              now + 72,
	})
	if err != nil {
		t.Fatal(err)
	}
	c3, err := rq.AcquireNextClaim(context.Background(), "worker-2", 60, now+72)
	if err != nil || c3 == nil {
		t.Fatalf("AcquireNextClaim c3: %+v, err=%v", c3, err)
	}
	if err := rq.MarkFailed(context.Background(), c3.Lease(), "rejected", now+73); err != nil {
		t.Fatalf("MarkFailed: %v", err)
	}
}

func mustParseUint(t *testing.T, s string) uint64 {
	t.Helper()
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestRateLimitsExpiryConflictsAndQueueFull(t *testing.T) {
	// 1. Rate limits: ipGetLimiter (burst 30), ipPostLimiter (burst 10), sessionShareLimiter (burst 15 across IPs)
	cfg := newTestConfig(t, true)
	cfg.MinMaxClaimSeconds = 0
	cfg.MaxPendingClaims = 2
	store := openTestStore(t, cfg.DBPath)
	now := int64(1_700_000_000)

	h := NewPublicHandler(ServerDependencies{
		Config: cfg,
		Queue:  store,
		Wallet: nil, // verify --mode=api with nil Wallet works
		Clock:  func() int64 { return now },
	})

	// ipGetLimiter allows 30 requests then 429 rate_limited
	for i := 0; i < 30; i++ {
		rec := doReq(t, h, http.MethodGet, "/api/stats", "203.0.113.80", nil, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /api/stats #%d: got %d", i, rec.Code)
		}
	}
	rec := doReq(t, h, http.MethodGet, "/api/stats", "203.0.113.80", nil, nil)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("GET /api/stats #31: got %d, want 429", rec.Code)
	}
	if code, retry := decodeErrorCode(t, rec); code != "rate_limited" || retry <= 0 {
		t.Fatalf("expected rate_limited with retry>0, got %q (%d)", code, retry)
	}

	// ipPostLimiter allows 10 requests then 429 rate_limited
	for i := 0; i < 10; i++ {
		rec := doReq(t, h, http.MethodPost, "/api/claim", "203.0.113.81", map[string]string{}, nil)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("POST /api/claim #%d: got %d, want 403 pow_required", i, rec.Code)
		}
	}
	rec = doReq(t, h, http.MethodPost, "/api/claim", "203.0.113.81", map[string]string{}, nil)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("POST /api/claim #11: got %d, want 429", rec.Code)
	}
	if code, _ := decodeErrorCode(t, rec); code != "rate_limited" {
		t.Fatalf("expected rate_limited, got %q", code)
	}

	// 2. Start session, duplicate receiver -> 409 session_conflict, below_min_payout, sessionShareLimiter across IPs
	addr := makeTestTMAddress(60)
	rec = doReq(t, h, http.MethodPost, "/api/session/start", "203.0.113.82", map[string]string{"address": addr}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("start session: got %d (%s)", rec.Code, rec.Body.String())
	}
	var s1 SessionStartResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &s1)

	// Duplicate active session for same receiver -> 409 session_conflict
	rec = doReq(t, h, http.MethodPost, "/api/session/start", "203.0.113.83", map[string]string{"address": addr}, nil)
	if rec.Code != http.StatusConflict {
		t.Fatalf("duplicate receiver session: got %d, want 409", rec.Code)
	}
	if code, _ := decodeErrorCode(t, rec); code != "session_conflict" {
		t.Fatalf("got %q, want session_conflict", code)
	}

	// Claim with 0 shares -> 400 below_min_payout
	rec = doReq(t, h, http.MethodPost, "/api/claim", "203.0.113.82",
		map[string]string{"sessionId": s1.SessionID},
		map[string]string{"X-Session-Token": s1.SessionToken})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("below_min_payout: got %d (%s), want 400", rec.Code, rec.Body.String())
	}
	if code, _ := decodeErrorCode(t, rec); code != "below_min_payout" {
		t.Fatalf("got %q, want below_min_payout", code)
	}

	// sessionShareLimiter (burst 15 across distinct IPs)
	for i := 0; i < 15; i++ {
		ip := fmt.Sprintf("203.0.114.%d", i+1)
		rec = doReq(t, h, http.MethodPost, "/api/session/"+s1.SessionID+"/share", ip,
			map[string]string{"challengeHex": s1.ChallengeHex, "nonce": "bad"},
			map[string]string{"X-Session-Token": s1.SessionToken})
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("share #%d: got %d, want 400 invalid_nonce", i, rec.Code)
		}
	}
	rec = doReq(t, h, http.MethodPost, "/api/session/"+s1.SessionID+"/share", "203.0.114.99",
		map[string]string{"challengeHex": s1.ChallengeHex, "nonce": "bad"},
		map[string]string{"X-Session-Token": s1.SessionToken})
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("sessionShareLimiter #16: got %d, want 429", rec.Code)
	}
	if code, _ := decodeErrorCode(t, rec); code != "rate_limited" {
		t.Fatalf("got %q, want rate_limited", code)
	}

	// 3. Session expiry on /share (past expiresAt) and on /claim (past expiresAt + grace)
	addrExp := makeTestTMAddress(61)
	rec = doReq(t, h, http.MethodPost, "/api/session/start", "203.0.113.84", map[string]string{"address": addrExp}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("start session exp: got %d", rec.Code)
	}
	var sExp SessionStartResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &sExp)

	// Advance past SessionTTLSeconds (1800) but within grace (120)
	now += 1805
	nonceExp := solvePoWNonce(t, sExp.PoWAlgorithm, sExp.ChallengeHex, sExp.Work)
	rec = doReq(t, h, http.MethodPost, "/api/session/"+sExp.SessionID+"/share", "203.0.113.84",
		map[string]string{"challengeHex": sExp.ChallengeHex, "nonce": nonceExp},
		map[string]string{"X-Session-Token": sExp.SessionToken})
	if rec.Code != http.StatusGone {
		t.Fatalf("expired /share: got %d (%s), want 410", rec.Code, rec.Body.String())
	}
	if code, _ := decodeErrorCode(t, rec); code != "session_expired" {
		t.Fatalf("got %q, want session_expired", code)
	}

	// Advance past grace as well
	now += 200
	rec = doReq(t, h, http.MethodPost, "/api/claim", "203.0.113.84",
		map[string]string{"sessionId": sExp.SessionID},
		map[string]string{"X-Session-Token": sExp.SessionToken})
	if rec.Code != http.StatusGone {
		t.Fatalf("expired /claim: got %d (%s), want 410", rec.Code, rec.Body.String())
	}

	// 4. Queue full -> 503 queue_full
	cfgM1 := newTestConfig(t, false)
	cfgM1.MaxPendingClaims = 1
	storeM1 := openTestStore(t, cfgM1.DBPath)
	hM1 := NewPublicHandler(ServerDependencies{Config: cfgM1, Queue: storeM1, Clock: func() int64 { return now }})

	rec = doReq(t, hM1, http.MethodPost, "/api/claim", "203.0.113.90", map[string]string{"address": makeTestTMAddress(70)}, nil)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("first M1 claim: got %d", rec.Code)
	}
	rec = doReq(t, hM1, http.MethodPost, "/api/claim", "203.0.113.91", map[string]string{"address": makeTestTMAddress(71)}, nil)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("queue full: got %d (%s), want 503", rec.Code, rec.Body.String())
	}
	if code, _ := decodeErrorCode(t, rec); code != "queue_full" {
		t.Fatalf("got %q, want queue_full", code)
	}
}
