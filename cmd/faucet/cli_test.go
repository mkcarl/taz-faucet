package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/taz-faucet/taz-faucet/internal/api"
	"github.com/taz-faucet/taz-faucet/internal/config"
	"github.com/taz-faucet/taz-faucet/internal/security"
	"github.com/taz-faucet/taz-faucet/internal/storage"
	"github.com/taz-faucet/taz-faucet/internal/zcash"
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

func mapGetenv(env map[string]string) func(string) string {
	return func(k string) string {
		return env[k]
	}
}

func allocFreeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("alloc free port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func TestBackupCLI_SnapshotAndErrorCases(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "faucet.db")
	missingDB := filepath.Join(tmpDir, "does_not_exist.db")
	outPath := filepath.Join(tmpDir, "backups", "snap.db")

	// Missing source DB must fail cleanly and NOT initialize an empty DB file.
	var outBuf, errBuf bytes.Buffer
	err := run(ctx, []string{"backup", "--out", outPath}, mapGetenv(map[string]string{"DB_PATH": missingDB}), &outBuf, &errBuf)
	if err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("expected missing DB error, got: %v", err)
	}
	if _, statErr := os.Stat(missingDB); !os.IsNotExist(statErr) {
		t.Fatalf("backup must not create missing source DB %q", missingDB)
	}

	// Missing --out flag must fail.
	if err := run(ctx, []string{"backup"}, mapGetenv(map[string]string{"DB_PATH": dbPath}), &outBuf, &errBuf); err == nil {
		t.Fatal("expected error when --out is omitted")
	}

	// Create populated SQLite DB.
	store, err := storage.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	addr := makeTestTMAddress(1)
	parsed, err := zcash.ValidateTestnetAddress(addr)
	if err != nil {
		t.Fatalf("ValidateTestnetAddress: %v", err)
	}
	claim, err := store.EnqueueDirectClaim(ctx, storage.DirectClaimParams{
		ID:                 "claim-backup-1",
		Address:            parsed.Normalized,
		ReceiverType:       string(parsed.PaidReceiverType),
		ReceiverKey:        "recv-backup-1",
		ClaimIPKey:         "ip-backup-1",
		AmountZat:          10_000_000,
		CooldownSeconds:    86400,
		DailyCapZat:        1_000_000_000,
		IPv6PrefixDailyMax: 10,
		MaxPendingClaims:   50,
		Now:                time.Now().Unix(),
	})
	if err != nil {
		t.Fatalf("EnqueueDirectClaim: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("store.Close: %v", err)
	}

	// Successful backup without IP_HMAC_KEY / Turnstile / RPC env vars.
	outBuf.Reset()
	errBuf.Reset()
	if err := run(ctx, []string{"backup", "--out", outPath}, mapGetenv(map[string]string{"DB_PATH": dbPath}), &outBuf, &errBuf); err != nil {
		t.Fatalf("faucet backup failed: %v", err)
	}

	var res backupOutput
	if err := json.Unmarshal(outBuf.Bytes(), &res); err != nil {
		t.Fatalf("decode backup output: %v (raw=%q)", err, outBuf.String())
	}
	if res.SizeBytes <= 0 || res.OutPath != outPath {
		t.Fatalf("unexpected backupOutput: %+v", res)
	}

	// Verify snapshot opens cleanly and contains the claim.
	snapStore, err := storage.OpenSQLite(ctx, outPath)
	if err != nil {
		t.Fatalf("OpenSQLite(snapshot): %v", err)
	}
	defer snapStore.Close()

	got, err := snapStore.GetClaim(ctx, claim.ID)
	if err != nil {
		t.Fatalf("GetClaim from snapshot: %v", err)
	}
	if got.Address != parsed.Normalized || got.AmountZat != claim.AmountZat {
		t.Fatalf("snapshot claim mismatch: got %+v want %+v", got, claim)
	}

	// Backing up again to an existing --out path must fail cleanly.
	if err := run(ctx, []string{"backup", "--out", outPath}, mapGetenv(map[string]string{"DB_PATH": dbPath}), &outBuf, &errBuf); err == nil {
		t.Fatal("expected error when --out already exists")
	}
}

func TestReconcileCLI_RoundTrips(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "faucet.db")
	env := mapGetenv(map[string]string{"DB_PATH": dbPath})

	var outBuf, errBuf bytes.Buffer
	if err := run(ctx, []string{"reconcile", "list"}, env, &outBuf, &errBuf); err == nil {
		t.Fatal("expected reconcile on missing DB to fail")
	}

	store, err := storage.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}

	now := time.Now().Unix()
	addr1 := makeTestTMAddress(11)
	addr2 := makeTestTMAddress(22)

	c1, err := store.EnqueueDirectClaim(ctx, storage.DirectClaimParams{
		ID:                 "claim-rec-1",
		Address:            addr1,
		ReceiverType:       "p2pkh",
		ReceiverKey:        "rk-1",
		ClaimIPKey:         "ipk-1",
		AmountZat:          10_000_000,
		CooldownSeconds:    86400,
		DailyCapZat:        1_000_000_000,
		IPv6PrefixDailyMax: 10,
		MaxPendingClaims:   50,
		Now:                now,
	})
	if err != nil {
		t.Fatalf("EnqueueDirectClaim c1: %v", err)
	}
	leased1, err := store.AcquireNextClaim(ctx, "w1", 60, now)
	if err != nil || leased1 == nil {
		t.Fatalf("AcquireNextClaim c1: claim=%v err=%v", leased1, err)
	}
	if err := store.MarkManualReview(ctx, leased1.Lease(), "ambiguous rpc timeout", now+1); err != nil {
		t.Fatalf("MarkManualReview c1: %v", err)
	}

	c2, err := store.EnqueueDirectClaim(ctx, storage.DirectClaimParams{
		ID:                 "claim-rec-2",
		Address:            addr2,
		ReceiverType:       "p2pkh",
		ReceiverKey:        "rk-2",
		ClaimIPKey:         "ipk-2",
		AmountZat:          10_000_000,
		CooldownSeconds:    86400,
		DailyCapZat:        1_000_000_000,
		IPv6PrefixDailyMax: 10,
		MaxPendingClaims:   50,
		Now:                now,
	})
	if err != nil {
		t.Fatalf("EnqueueDirectClaim c2: %v", err)
	}
	leased2, err := store.AcquireNextClaim(ctx, "w1", 1, now-100) // already expired sending lease
	if err != nil || leased2 == nil {
		t.Fatalf("AcquireNextClaim c2: claim=%v err=%v", leased2, err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("store.Close: %v", err)
	}

	// 1. reconcile list --status=manual_review
	outBuf.Reset()
	if err := run(ctx, []string{"reconcile", "list", "--status=manual_review"}, env, &outBuf, &errBuf); err != nil {
		t.Fatalf("reconcile list manual_review: %v", err)
	}
	var listed []storage.Claim
	if err := json.Unmarshal(outBuf.Bytes(), &listed); err != nil {
		t.Fatalf("decode reconcile list: %v", err)
	}
	if len(listed) != 1 || listed[0].ID != c1.ID {
		t.Fatalf("expected 1 manual_review claim (%s), got %+v", c1.ID, listed)
	}

	// 2. reconcile list --status=sending
	outBuf.Reset()
	if err := run(ctx, []string{"reconcile", "list", "--status=sending"}, env, &outBuf, &errBuf); err != nil {
		t.Fatalf("reconcile list sending: %v", err)
	}
	listed = nil
	if err := json.Unmarshal(outBuf.Bytes(), &listed); err != nil {
		t.Fatalf("decode reconcile list sending: %v", err)
	}
	if len(listed) != 1 || listed[0].ID != c2.ID {
		t.Fatalf("expected 1 sending claim (%s), got %+v", c2.ID, listed)
	}

	// 3. reconcile mark-sent on c1
	outBuf.Reset()
	if err := run(ctx, []string{"reconcile", "mark-sent", "--id", c1.ID, "--txid", "txid-manual-1", "--opid", "opid-manual-1", "--note", "verified on-chain"}, env, &outBuf, &errBuf); err != nil {
		t.Fatalf("reconcile mark-sent: %v", err)
	}
	var actRes reconcileActionResult
	if err := json.Unmarshal(outBuf.Bytes(), &actRes); err != nil {
		t.Fatalf("decode mark-sent output: %v", err)
	}
	if !actRes.OK || actRes.Status != storage.ClaimStatusSent || actRes.TxID != "txid-manual-1" {
		t.Fatalf("unexpected mark-sent output: %+v", actRes)
	}

	// 4. reconcile mark-failed on expired sending c2
	outBuf.Reset()
	if err := run(ctx, []string{"reconcile", "mark-failed", "--id", c2.ID, "--reason", "never broadcast", "--note", "checked zallet"}, env, &outBuf, &errBuf); err != nil {
		t.Fatalf("reconcile mark-failed: %v", err)
	}
	actRes = reconcileActionResult{}
	if err := json.Unmarshal(outBuf.Bytes(), &actRes); err != nil {
		t.Fatalf("decode mark-failed output: %v", err)
	}
	if !actRes.OK || actRes.Status != storage.ClaimStatusFailed || actRes.Reason != "never broadcast" {
		t.Fatalf("unexpected mark-failed output: %+v", actRes)
	}

	// Verify final DB states and cli:reconcile audit events.
	verifyStore, err := storage.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite verify: %v", err)
	}
	defer verifyStore.Close()

	got1, err := verifyStore.GetClaim(ctx, c1.ID)
	if err != nil || got1.Status != storage.ClaimStatusSent || got1.TxID != "txid-manual-1" || got1.OpID != "opid-manual-1" {
		t.Fatalf("unexpected c1 after reconcile: %+v err=%v", got1, err)
	}
	ev1, err := verifyStore.GetClaimEvents(ctx, c1.ID)
	if err != nil || len(ev1) == 0 || ev1[len(ev1)-1].Actor != "cli:reconcile" {
		t.Fatalf("expected cli:reconcile event for c1, got %+v err=%v", ev1, err)
	}

	got2, err := verifyStore.GetClaim(ctx, c2.ID)
	if err != nil || got2.Status != storage.ClaimStatusFailed || got2.LastError != "never broadcast" {
		t.Fatalf("unexpected c2 after reconcile: %+v err=%v", got2, err)
	}
	ev2, err := verifyStore.GetClaimEvents(ctx, c2.ID)
	if err != nil || len(ev2) == 0 || ev2[len(ev2)-1].Actor != "cli:reconcile" {
		t.Fatalf("expected cli:reconcile event for c2, got %+v err=%v", ev2, err)
	}

	// Invalid subcommand / missing required flags must return errors.
	if err := run(ctx, []string{"reconcile", "unknown"}, env, &outBuf, &errBuf); err == nil {
		t.Fatal("expected error for unknown reconcile subcommand")
	}
	if err := run(ctx, []string{"reconcile", "mark-sent", "--id", c1.ID}, env, &outBuf, &errBuf); err == nil {
		t.Fatal("expected error when --txid missing")
	}
	if err := run(ctx, []string{"reconcile", "mark-failed", "--id", c1.ID}, env, &outBuf, &errBuf); err == nil {
		t.Fatal("expected error when --reason missing")
	}
}

func TestHealthcheckCLI(t *testing.T) {
	ctx := context.Background()

	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer okSrv.Close()

	okAddr := strings.TrimPrefix(okSrv.URL, "http://")
	var outBuf, errBuf bytes.Buffer
	if err := run(ctx, []string{"healthcheck"}, mapGetenv(map[string]string{"LISTEN_ADDR": okAddr}), &outBuf, &errBuf); err != nil {
		t.Fatalf("expected healthcheck 200 to succeed, got: %v", err)
	}

	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer failSrv.Close()

	failAddr := strings.TrimPrefix(failSrv.URL, "http://")
	if err := run(ctx, []string{"healthcheck"}, mapGetenv(map[string]string{"LISTEN_ADDR": failAddr}), &outBuf, &errBuf); err == nil {
		t.Fatal("expected healthcheck 503 to fail")
	}

	if got := normalizeLoopbackTarget(":8080"); got != "127.0.0.1:8080" {
		t.Fatalf("normalizeLoopbackTarget(:8080) = %q", got)
	}
	if got := normalizeLoopbackTarget("0.0.0.0:8080"); got != "127.0.0.1:8080" {
		t.Fatalf("normalizeLoopbackTarget(0.0.0.0:8080) = %q", got)
	}
	if got := normalizeLoopbackTarget("[::]:8080"); got != "[::1]:8080" {
		t.Fatalf("normalizeLoopbackTarget([::]:8080) = %q", got)
	}
}

func TestModeAll_EndToEnd(t *testing.T) {
	tmpDir := t.TempDir()
	listenAddr := allocFreeAddr(t)
	baseURL := "http://" + listenAddr

	env := map[string]string{
		"APP_MODE":                     "all",
		"LISTEN_ADDR":                  listenAddr,
		"DB_PATH":                      filepath.Join(tmpDir, "faucet.db"),
		"WALLET_DRIVER":                "mock",
		"MOCK_SEND_DELAY_MS":           "10",
		"POW_ENABLED":                  "false",
		"TURNSTILE_DISABLED":           "true",
		"TRUSTED_PROXY_HEADER":         "CF-Connecting-IP",
		"TRUSTED_PROXY_CIDRS":          "127.0.0.1/32,::1/128",
		"IP_HMAC_KEY":                  strings.Repeat("ab", 32),
		"WORKER_POLL_INTERVAL_SECONDS": "1",
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		var outBuf, errBuf bytes.Buffer
		errCh <- run(ctx, []string{"--mode=all"}, mapGetenv(env), &outBuf, &errBuf)
	}()

	waitForHTTPStatus(t, baseURL+"/healthz", nil, http.StatusOK)
	waitForHTTPStatus(t, baseURL+"/readyz", nil, http.StatusOK)

	// Verify GET /api/stats without proxy header fails closed (400 invalid_client_ip).
	respNoHdr := doHTTP(t, http.MethodGet, baseURL+"/api/stats", nil, nil)
	_ = respNoHdr.Body.Close()
	if respNoHdr.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 without CF-Connecting-IP, got %d", respNoHdr.StatusCode)
	}

	// Verify GET /api/stats with CF-Connecting-IP succeeds and returns expected config.
	headers := map[string]string{"CF-Connecting-IP": "203.0.113.42"}
	statsResp := doHTTP(t, http.MethodGet, baseURL+"/api/stats", headers, nil)
	defer statsResp.Body.Close()
	if statsResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/stats status=%d", statsResp.StatusCode)
	}
	var stats api.StatsResponse
	if err := json.NewDecoder(statsResp.Body).Decode(&stats); err != nil {
		t.Fatalf("decode stats: %v", err)
	}
	if stats.PoWEnabled || !stats.Synced || stats.FixedClaimTaz != "0.10000000" {
		t.Fatalf("unexpected stats response: %+v", stats)
	}

	// Submit M1 claim via POST /api/claim.
	claimReqBody, _ := json.Marshal(map[string]string{
		"address": makeTestTMAddress(77),
	})
	claimResp := doHTTP(t, http.MethodPost, baseURL+"/api/claim", headers, claimReqBody)
	defer claimResp.Body.Close()
	if claimResp.StatusCode != http.StatusAccepted {
		raw, _ := io.ReadAll(claimResp.Body)
		t.Fatalf("POST /api/claim status=%d body=%s", claimResp.StatusCode, string(raw))
	}
	var created api.ClaimCreateResponse
	if err := json.NewDecoder(claimResp.Body).Decode(&created); err != nil {
		t.Fatalf("decode claim create: %v", err)
	}
	if created.ClaimID == "" || created.AmountZat != 10_000_000 {
		t.Fatalf("unexpected ClaimCreateResponse: %+v", created)
	}

	// Poll GET /api/claim/:id until worker sends payout via MockWallet.
	finalClaim := waitForClaimSent(t, baseURL, created.ClaimID, headers)
	if finalClaim.TxID == "" || finalClaim.AmountTaz != "0.10000000" {
		t.Fatalf("unexpected final claim status: %+v", finalClaim)
	}

	// Graceful shutdown.
	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("run(--mode=all) returned error on shutdown: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for --mode=all graceful shutdown")
	}
}

func TestModeSplitHost_APIAndWorkerEndToEnd(t *testing.T) {
	tmpDir := t.TempDir()
	pubAddr := allocFreeAddr(t)
	intAddr := allocFreeAddr(t)
	pubURL := "http://" + pubAddr
	internalToken := strings.Repeat("s3cr3t!", 6) // 42 chars >= 32

	apiEnv := map[string]string{
		"APP_MODE":                     "api",
		"LISTEN_ADDR":                  pubAddr,
		"INTERNAL_LISTEN_ADDR":         intAddr,
		"INTERNAL_AUTH_TOKEN":          internalToken,
		"DB_PATH":                      filepath.Join(tmpDir, "faucet.db"),
		"POW_ENABLED":                  "false",
		"TURNSTILE_DISABLED":           "true",
		"TRUSTED_PROXY_HEADER":         "CF-Connecting-IP",
		"TRUSTED_PROXY_CIDRS":          "127.0.0.1/32,::1/128",
		"IP_HMAC_KEY":                  strings.Repeat("cd", 32),
		"WORKER_POLL_INTERVAL_SECONDS": "1",
	}

	// Worker deliberately omits DB_PATH, IP_HMAC_KEY, and TURNSTILE_* to verify split-host isolation.
	workerEnv := map[string]string{
		"APP_MODE":                     "worker",
		"INTERNAL_LISTEN_ADDR":         intAddr,
		"INTERNAL_AUTH_TOKEN":          internalToken,
		"WALLET_DRIVER":                "mock",
		"MOCK_SEND_DELAY_MS":           "10",
		"WORKER_POLL_INTERVAL_SECONDS": "1",
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	apiErrCh := make(chan error, 1)
	go func() {
		var outBuf, errBuf bytes.Buffer
		apiErrCh <- run(ctx, []string{"--mode=api"}, mapGetenv(apiEnv), &outBuf, &errBuf)
	}()

	waitForHTTPStatus(t, pubURL+"/healthz", nil, http.StatusOK)

	// Verify /internal/v1/node-status rejects unauthenticated requests with 401.
	unauthResp := doHTTP(t, http.MethodGet, "http://"+intAddr+"/internal/v1/node-status", nil, nil)
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 from internal API without Bearer token, got %d", unauthResp.StatusCode)
	}

	workerErrCh := make(chan error, 1)
	go func() {
		var outBuf, errBuf bytes.Buffer
		workerErrCh <- run(ctx, []string{"--mode=worker"}, mapGetenv(workerEnv), &outBuf, &errBuf)
	}()

	// Wait until remote worker heartbeat updates node_status on API host.
	waitForHTTPStatus(t, pubURL+"/readyz", nil, http.StatusOK)

	headers := map[string]string{"CF-Connecting-IP": "198.51.100.77"}
	claimReqBody, _ := json.Marshal(map[string]string{
		"address": makeTestTMAddress(99),
	})
	claimResp := doHTTP(t, http.MethodPost, pubURL+"/api/claim", headers, claimReqBody)
	defer claimResp.Body.Close()
	if claimResp.StatusCode != http.StatusAccepted {
		raw, _ := io.ReadAll(claimResp.Body)
		t.Fatalf("POST /api/claim status=%d body=%s", claimResp.StatusCode, string(raw))
	}
	var created api.ClaimCreateResponse
	if err := json.NewDecoder(claimResp.Body).Decode(&created); err != nil {
		t.Fatalf("decode claim create: %v", err)
	}

	finalClaim := waitForClaimSent(t, pubURL, created.ClaimID, headers)
	if finalClaim.TxID == "" {
		t.Fatalf("expected non-empty txid for split-host claim: %+v", finalClaim)
	}

	// Verify embedded SPA is also served with strict security headers.
	spaResp := doHTTP(t, http.MethodGet, pubURL+"/", nil, nil)
	defer spaResp.Body.Close()
	if spaResp.StatusCode != http.StatusOK {
		t.Fatalf("GET / status=%d", spaResp.StatusCode)
	}
	csp := spaResp.Header.Get("Content-Security-Policy")
	if !strings.Contains(csp, "worker-src 'self'") {
		t.Fatalf("expected strict CSP worker-src 'self', got %q", csp)
	}

	cancel()
	for i := 0; i < 2; i++ {
		select {
		case err := <-apiErrCh:
			if err != nil {
				t.Fatalf("run(--mode=api) returned error: %v", err)
			}
			apiErrCh = nil
		case err := <-workerErrCh:
			if err != nil && !strings.Contains(err.Error(), context.Canceled.Error()) {
				t.Fatalf("run(--mode=worker) returned error: %v", err)
			}
			workerErrCh = nil
		case <-time.After(10 * time.Second):
			t.Fatal("timed out waiting for split-host graceful shutdown")
		}
	}
}

func waitForHTTPStatus(t *testing.T, url string, headers map[string]string, wantStatus int) {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	client := &http.Client{Timeout: 1 * time.Second}
	for time.Now().Before(deadline) {
		req, _ := http.NewRequest(http.MethodGet, url, nil)
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == wantStatus {
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s to return %d", url, wantStatus)
}

func waitForClaimSent(t *testing.T, baseURL, claimID string, headers map[string]string) api.ClaimStatusResponse {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		resp := doHTTP(t, http.MethodGet, baseURL+"/api/claim/"+claimID, headers, nil)
		var st api.ClaimStatusResponse
		err := json.NewDecoder(resp.Body).Decode(&st)
		_ = resp.Body.Close()
		if err == nil && resp.StatusCode == http.StatusOK {
			if st.Status == storage.ClaimStatusSent {
				return st
			}
			if st.Status == storage.ClaimStatusFailed || st.Status == storage.ClaimStatusManualReview {
				t.Fatalf("claim %s entered terminal non-sent status %q: %s", claimID, st.Status, st.LastError)
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for claim %s to reach status=sent", claimID)
	return api.ClaimStatusResponse{}
}

func doHTTP(t *testing.T, method, url string, headers map[string]string, body []byte) *http.Response {
	t.Helper()
	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, url, bodyReader)
	if err != nil {
		t.Fatalf("NewRequest(%s %s): %v", method, url, err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("http %s %s: %v", method, url, err)
	}
	return resp
}

// Keep unused-import guards satisfied if security/config are only checked for types.
var (
	_ = config.ModeAll
	_ = security.ErrInvalidClientIP
	_ = fmt.Sprintf
)
