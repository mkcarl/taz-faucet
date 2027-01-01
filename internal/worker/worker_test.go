package worker

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/taz-faucet/taz-faucet/internal/alerts"
	"github.com/taz-faucet/taz-faucet/internal/config"
	"github.com/taz-faucet/taz-faucet/internal/storage"
	"github.com/taz-faucet/taz-faucet/internal/wallet"
	"github.com/taz-faucet/taz-faucet/internal/zcash"
)

func testConfig(t *testing.T, dbPath string) config.Config {
	t.Helper()
	return config.Config{
		AppMode:                   config.ModeAll,
		DBPath:                    dbPath,
		WalletDriver:              config.WalletDriverMock,
		ShieldedMemo:              "Sent by taz-faucet",
		ShieldedMemoHex:           hex.EncodeToString([]byte("Sent by taz-faucet")),
		FixedClaimZat:             10_000_000, // 0.1 TAZ
		MaxClaimZat:               20_000_000, // 0.2 TAZ
		MinPayoutZat:              1_000_000,
		DailyCapZat:               1_000_000_000,
		IPv6PrefixDailyMaxClaims:  10,
		MaxPendingClaims:          50,
		ClaimCooldownSeconds:      86400,
		MaxTipAgeMinutes:          30,
		WorkerPollIntervalSeconds: 15,
		WorkerLeaseSeconds:        60,
		AutoSplitNotes:            false,
		AutoSplitMinNotes:         5,
		AutoSplitTargetNotes:      10,
		HotWalletLowAlertZat:      100_000_000, // 1.0 TAZ
		MockInitialBalanceZat:     1_000_000_000,
		MockReadyNotes:            10,
		MockSendDelayMS:           0,
		MockChainHeight:           3_000_000,
		MockTipAgeSeconds:         5,
	}
}

func openTestStore(t *testing.T) (*storage.SQLiteStore, string) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "faucet.db")
	store, err := storage.OpenSQLite(context.Background(), dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	t.Cleanup(func() {
		_ = store.Close()
	})
	return store, dbPath
}

func validTestnetSaplingAddr(t *testing.T) string {
	t.Helper()
	// Use a deterministic valid testnet P2PKH or Sapling? Actually zcash.ValidateTestnetAddress
	// is used by MockWallet.ValidateAddress! Let's build a real valid Sapling address or P2PKH address,
	// or call a small helper using base58check? Wait: base58CheckEncode is unexported in zcash.
	// Let's generate/use a known valid testnet address from zcash test vectors or standard testnet tm address.
	// tmBsTi2xWTjUdEXnuTceL7fecEQKeWaPDJd is a classic Zcash testnet P2PKH address, let's verify via ValidateTestnetAddress,
	// or let's construct one if needed. Wait - let's check vectors_test.go or use a verified address!
	addr := "tmBsTi2xWTjUdEXnuTceL7fecEQKeWaPDJd"
	if _, err := zcash.ValidateTestnetAddress(addr); err == nil {
		return addr
	}
	t.Fatalf("built-in test address %q is invalid", addr)
	return ""
}

func randomHexKey(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

func enqueueClaim(t *testing.T, store *storage.SQLiteStore, addr string, amountZat int64, now int64) storage.Claim {
	t.Helper()
	rKey := randomHexKey(t)
	ipKey := randomHexKey(t)
	c, err := store.EnqueueDirectClaim(context.Background(), storage.DirectClaimParams{
		Address:            addr,
		ReceiverType:       string(zcash.ReceiverP2PKH),
		ReceiverKey:        rKey,
		ClaimIPKey:         ipKey,
		AmountZat:          amountZat,
		CooldownSeconds:    86400,
		DailyCapZat:        1_000_000_000,
		IPv6PrefixDailyMax: 10,
		MaxPendingClaims:   50,
		Now:                now,
	})
	if err != nil {
		t.Fatalf("EnqueueDirectClaim: %v", err)
	}
	return c
}

type webhookRecorder struct {
	mu       sync.Mutex
	payloads []alerts.Payload
	server   *httptest.Server
	notifyCh chan alerts.Payload
}

func newWebhookRecorder(t *testing.T) *webhookRecorder {
	t.Helper()
	rec := &webhookRecorder{
		notifyCh: make(chan alerts.Payload, 32),
	}
	rec.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p alerts.Payload
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		rec.mu.Lock()
		rec.payloads = append(rec.payloads, p)
		rec.mu.Unlock()
		select {
		case rec.notifyCh <- p:
		default:
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(rec.server.Close)
	return rec
}

func (r *webhookRecorder) waitForEvent(t *testing.T, event alerts.Event) alerts.Payload {
	t.Helper()
	deadline := time.After(3 * time.Second)
	for {
		select {
		case p := <-r.notifyCh:
			if p.Event == event {
				return p
			}
		case <-deadline:
			t.Fatalf("timed out waiting for webhook event %q", event)
			return alerts.Payload{}
		}
	}
}

func (r *webhookRecorder) list() []alerts.Payload {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]alerts.Payload, len(r.payloads))
	copy(out, r.payloads)
	return out
}

func syncHeartbeatNow(t *testing.T, cfg config.Config, store *storage.SQLiteStore, mw *wallet.MockWallet, notifier *alerts.Notifier, now int64) storage.NodeStatus {
	t.Helper()
	hb := NewHeartbeat(cfg, store, mw, notifier, WithHeartbeatClock(func() int64 { return now }))
	st, err := hb.RunOnce(context.Background())
	if err != nil {
		t.Fatalf("Heartbeat.RunOnce: %v", err)
	}
	return st
}

// --- Crash-Injection Boundary Tests (all 4 boundaries) ---

func TestCrashBoundary1_PreSend(t *testing.T) {
	store, dbPath := openTestStore(t)
	cfg := testConfig(t, dbPath)
	mw := wallet.NewMockWallet(cfg)
	addr := validTestnetSaplingAddr(t)

	now := time.Now().Unix()
	st := syncHeartbeatNow(t, cfg, store, mw, nil, now)
	if !st.Synced {
		t.Fatalf("expected synced node status, got %+v", st)
	}

	// Subcase A: transient pre_send fault -> claim is requeued cleanly and succeeds after recovery.
	claim1 := enqueueClaim(t, store, addr, cfg.FixedClaimZat, now)
	mw.SetFaultHook(wallet.FaultPreSend, func() error {
		return errors.Join(wallet.ErrTransientInsufficientFunds, errors.New("injected transient pre_send"))
	})

	w := NewWorker(cfg, store, mw, nil, "worker-1",
		WithOpPollInterval(5*time.Millisecond),
		WithClock(func() int64 { return now }),
	)
	if err := w.ProcessOnce(context.Background()); err != nil {
		t.Fatalf("ProcessOnce transient pre_send: %v", err)
	}

	got1, err := store.GetClaim(context.Background(), claim1.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got1.Status != storage.ClaimStatusQueued || got1.AttemptCount != 1 {
		t.Fatalf("expected queued with attempt_count=1 after transient pre_send, got status=%s attempt=%d", got1.Status, got1.AttemptCount)
	}
	if mw.OperationCount() != 0 {
		t.Fatalf("expected 0 wallet operations on pre_send fault, got %d", mw.OperationCount())
	}

	// Clear fault and advance clock past backoff; claim1 now sends cleanly.
	mw.SetFaultHook(wallet.FaultPreSend, nil)
	nowAfterBackoff := got1.NextAttemptAt
	w2 := NewWorker(cfg, store, mw, nil, "worker-1",
		WithOpPollInterval(5*time.Millisecond),
		WithClock(func() int64 { return nowAfterBackoff }),
	)
	if err := w2.ProcessOnce(context.Background()); err != nil {
		t.Fatalf("ProcessOnce after pre_send recovery: %v", err)
	}
	got1, _ = store.GetClaim(context.Background(), claim1.ID)
	if got1.Status != storage.ClaimStatusSent || got1.TxID == "" {
		t.Fatalf("expected claim1 sent after fault cleared, got %+v", got1)
	}

	// Subcase B: permanent pre_send fault -> claim2 marked failed, claim3 unblocked.
	claim2 := enqueueClaim(t, store, addr, cfg.FixedClaimZat, nowAfterBackoff+1)
	claim3 := enqueueClaim(t, store, addr, cfg.FixedClaimZat, nowAfterBackoff+2)
	mw.SetFaultMode(string(wallet.FaultPreSend))

	if err := w2.ProcessOnce(context.Background()); err != nil {
		t.Fatalf("ProcessOnce permanent pre_send: %v", err)
	}
	got2, _ := store.GetClaim(context.Background(), claim2.ID)
	if got2.Status != storage.ClaimStatusFailed {
		t.Fatalf("expected claim2 failed on permanent pre_send, got %s", got2.Status)
	}

	mw.SetFaultMode("")
	if err := w2.ProcessOnce(context.Background()); err != nil {
		t.Fatalf("ProcessOnce claim3: %v", err)
	}
	got3, _ := store.GetClaim(context.Background(), claim3.ID)
	if got3.Status != storage.ClaimStatusSent {
		t.Fatalf("expected claim3 sent, got %s", got3.Status)
	}
}

func TestCrashBoundary2_PostOpIDPrePersist(t *testing.T) {
	store, dbPath := openTestStore(t)
	cfg := testConfig(t, dbPath)
	rec := newWebhookRecorder(t)
	notifier := alerts.NewNotifier(rec.server.URL)
	defer notifier.Close()

	mw := wallet.NewMockWallet(cfg)
	addr := validTestnetSaplingAddr(t)
	now := time.Now().Unix()
	syncHeartbeatNow(t, cfg, store, mw, notifier, now)

	claim1 := enqueueClaim(t, store, addr, cfg.FixedClaimZat, now)
	claim2 := enqueueClaim(t, store, addr, cfg.FixedClaimZat, now+1)

	// Simulate worker crash right after MockWallet executes SendClaim (creating opid)
	// but before RecordOpID persists it in SQLite.
	ctxCrash, cancelCrash := context.WithCancel(context.Background())
	mw.SetFaultHook(wallet.FaultPostOpIDPrePersist, func() error {
		cancelCrash()
		return context.Canceled
	})

	w1 := NewWorker(cfg, store, mw, notifier, "worker-crashed",
		WithOpPollInterval(5*time.Millisecond),
		WithClock(func() int64 { return now }),
	)
	err := w1.ProcessOnce(ctxCrash)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on simulated crash, got %v", err)
	}

	// Verify wallet created 1 operation, but SQLite claim1 is still sending with empty opid.
	if mw.OperationCount() != 1 {
		t.Fatalf("expected 1 wallet operation created, got %d", mw.OperationCount())
	}
	stuck, _ := store.GetClaim(context.Background(), claim1.ID)
	if stuck.Status != storage.ClaimStatusSending || stuck.OpID != "" {
		t.Fatalf("expected claim1 stuck in sending with empty opid, got status=%s opid=%q", stuck.Status, stuck.OpID)
	}

	// Clear crash hook and run startup recovery -> claim1 must move to manual_review + webhook alert,
	// releasing idx_claims_one_sending so claim2 is unblocked!
	mw.SetFaultHook(wallet.FaultPostOpIDPrePersist, nil)
	recovered, err := RecoverStaleSending(context.Background(), store, mw, notifier, "worker-recovered", cfg.WorkerLeaseSeconds, now+2, true)
	if err != nil {
		t.Fatalf("RecoverStaleSending: %v", err)
	}
	if !recovered {
		t.Fatal("expected RecoverStaleSending to recover claim1")
	}

	alert := rec.waitForEvent(t, alerts.EventManualReview)
	if alert.ClaimID != claim1.ID {
		t.Fatalf("expected alert for claim1 %s, got %s", claim1.ID, alert.ClaimID)
	}

	got1, _ := store.GetClaim(context.Background(), claim1.ID)
	if got1.Status != storage.ClaimStatusManualReview {
		t.Fatalf("expected claim1 status=manual_review, got %s", got1.Status)
	}

	// Now claim2 must be processed cleanly!
	w2 := NewWorker(cfg, store, mw, notifier, "worker-recovered",
		WithOpPollInterval(5*time.Millisecond),
		WithClock(func() int64 { return now + 3 }),
	)
	if err := w2.ProcessOnce(context.Background()); err != nil {
		t.Fatalf("ProcessOnce claim2: %v", err)
	}
	got2, _ := store.GetClaim(context.Background(), claim2.ID)
	if got2.Status != storage.ClaimStatusSent || got2.TxID == "" {
		t.Fatalf("expected claim2 sent after claim1 moved to manual_review, got %+v", got2)
	}
}

func TestCrashBoundary3_PostSuccessPreCommit(t *testing.T) {
	store, dbPath := openTestStore(t)
	cfg := testConfig(t, dbPath)
	mw := wallet.NewMockWallet(cfg)
	addr := validTestnetSaplingAddr(t)
	now := time.Now().Unix()
	syncHeartbeatNow(t, cfg, store, mw, nil, now)

	claim1 := enqueueClaim(t, store, addr, cfg.FixedClaimZat, now)

	// Simulate crash inside GetOperationStatus after OpStatusSuccess is ready, before MarkSent.
	ctxCrash, cancelCrash := context.WithCancel(context.Background())
	mw.SetFaultHook(wallet.FaultPostSuccessPreCommit, func() error {
		cancelCrash()
		return context.Canceled
	})

	w1 := NewWorker(cfg, store, mw, nil, "worker-crashed",
		WithOpPollInterval(5*time.Millisecond),
		WithClock(func() int64 { return now }),
	)
	err := w1.ProcessOnce(ctxCrash)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	stuck, _ := store.GetClaim(context.Background(), claim1.ID)
	if stuck.Status != storage.ClaimStatusSending || stuck.OpID == "" || stuck.TxID != "" {
		t.Fatalf("expected claim1 sending with opid persisted and empty txid, got %+v", stuck)
	}

	// Clear crash hook and run startup recovery.
	mw.SetFaultHook(wallet.FaultPostSuccessPreCommit, nil)
	recovered, err := RecoverStaleSending(context.Background(), store, mw, nil, "worker-recovered", cfg.WorkerLeaseSeconds, now+5, true)
	if err != nil {
		t.Fatalf("RecoverStaleSending: %v", err)
	}
	if !recovered {
		t.Fatal("expected recovery of claim1")
	}

	got1, _ := store.GetClaim(context.Background(), claim1.ID)
	if got1.Status != storage.ClaimStatusSent || got1.TxID == "" {
		t.Fatalf("expected claim1 sent with txid after recovery, got %+v", got1)
	}

	// Verify GetOperationResult was called by recovery (MockWallet deletes op on GetOperationResult).
	opAfter, err := mw.GetOperationStatus(context.Background(), stuck.OpID)
	if err != nil {
		t.Fatalf("GetOperationStatus after recovery: %v", err)
	}
	if opAfter.Status != wallet.OpStatusNotFound {
		t.Fatalf("expected opid %s cleared by GetOperationResult, got status=%s", stuck.OpID, opAfter.Status)
	}
}

func TestCrashBoundary4_PostCommitPreOpResult(t *testing.T) {
	store, dbPath := openTestStore(t)
	cfg := testConfig(t, dbPath)
	mw := wallet.NewMockWallet(cfg)
	addr := validTestnetSaplingAddr(t)
	now := time.Now().Unix()
	syncHeartbeatNow(t, cfg, store, mw, nil, now)

	claim1 := enqueueClaim(t, store, addr, cfg.FixedClaimZat, now)
	claim2 := enqueueClaim(t, store, addr, cfg.FixedClaimZat, now+1)

	// Simulate crash/failure inside GetOperationResult AFTER MarkSent commits to SQLite.
	mw.SetFaultHook(wallet.FaultPostCommitPreOpResult, func() error {
		return errors.New("simulated crash before GetOperationResult")
	})

	w := NewWorker(cfg, store, mw, nil, "worker-1",
		WithOpPollInterval(5*time.Millisecond),
		WithClock(func() int64 { return now }),
	)
	if err := w.ProcessOnce(context.Background()); err != nil {
		t.Fatalf("ProcessOnce claim1: %v", err)
	}

	got1, _ := store.GetClaim(context.Background(), claim1.ID)
	if got1.Status != storage.ClaimStatusSent || got1.TxID == "" {
		t.Fatalf("expected claim1 already committed as sent, got %+v", got1)
	}

	// Subsequent run must be completely unblocked and send claim2.
	mw.SetFaultHook(wallet.FaultPostCommitPreOpResult, nil)
	if err := w.ProcessOnce(context.Background()); err != nil {
		t.Fatalf("ProcessOnce claim2: %v", err)
	}
	got2, _ := store.GetClaim(context.Background(), claim2.ID)
	if got2.Status != storage.ClaimStatusSent || got2.TxID == "" {
		t.Fatalf("expected claim2 sent, got %+v", got2)
	}
}

// --- Unconfirmed Change & Transient Insufficient Funds Tests ---

func TestUnconfirmedChange_DoesNotIncrementAttemptCount(t *testing.T) {
	store, dbPath := openTestStore(t)
	cfg := testConfig(t, dbPath)
	mw := wallet.NewMockWallet(cfg)
	// Spendable is below required (10_025_000), but spendable + unconfirmed >= required.
	mw.SetBalances(5_000_000, 15_000_000, 0)

	addr := validTestnetSaplingAddr(t)
	now := time.Now().Unix()
	syncHeartbeatNow(t, cfg, store, mw, nil, now)

	claim := enqueueClaim(t, store, addr, cfg.FixedClaimZat, now)

	w := NewWorker(cfg, store, mw, nil, "worker-1",
		WithOpPollInterval(5*time.Millisecond),
		WithClock(func() int64 { return now }),
	)
	if err := w.ProcessOnce(context.Background()); err != nil {
		t.Fatalf("ProcessOnce: %v", err)
	}

	got, _ := store.GetClaim(context.Background(), claim.ID)
	if got.Status != storage.ClaimStatusQueued {
		t.Fatalf("expected queued status, got %s", got.Status)
	}
	if got.AttemptCount != 0 {
		t.Fatalf("expected attempt_count=0 on unconfirmed change requeue, got %d", got.AttemptCount)
	}
	if got.NextAttemptAt != now+30 {
		t.Fatalf("expected next_attempt_at=%d, got %d", now+30, got.NextAttemptAt)
	}
	if got.LastError != "waiting for unconfirmed change" {
		t.Fatalf("unexpected last_error %q", got.LastError)
	}

	// Confirm pending funds and advance past next_attempt_at.
	mw.ConfirmPending()
	w2 := NewWorker(cfg, store, mw, nil, "worker-1",
		WithOpPollInterval(5*time.Millisecond),
		WithClock(func() int64 { return now + 31 }),
	)
	if err := w2.ProcessOnce(context.Background()); err != nil {
		t.Fatalf("ProcessOnce after confirm: %v", err)
	}
	got, _ = store.GetClaim(context.Background(), claim.ID)
	if got.Status != storage.ClaimStatusSent || got.TxID == "" {
		t.Fatalf("expected claim sent after confirmation, got %+v", got)
	}
}

func TestTransientInsufficientFunds_BackoffAndLowAlert(t *testing.T) {
	store, dbPath := openTestStore(t)
	cfg := testConfig(t, dbPath)
	rec := newWebhookRecorder(t)
	notifier := alerts.NewNotifier(rec.server.URL)
	defer notifier.Close()

	mw := wallet.NewMockWallet(cfg)
	mw.SetBalances(1_000_000, 0, 0) // insufficient (< 10_025_000) and no unconfirmed

	addr := validTestnetSaplingAddr(t)
	now := time.Now().Unix()
	// Run heartbeat first with sufficient balance, or skip alert check on heartbeat by checking alert during worker.
	st := storage.NodeStatus{
		ChainTipHeight:     3_000_000,
		WalletSyncedHeight: 3_000_000,
		TipTime:            now,
		Synced:             true,
		UpdatedAt:          now,
	}
	if err := store.UpsertNodeStatus(context.Background(), st); err != nil {
		t.Fatal(err)
	}

	claim := enqueueClaim(t, store, addr, cfg.FixedClaimZat, now)

	// Attempt 0 -> backoff = min(300, 60*(0+1)) = 60s, attempt_count becomes 1.
	w := NewWorker(cfg, store, mw, notifier, "worker-1",
		WithOpPollInterval(5*time.Millisecond),
		WithClock(func() int64 { return now }),
	)
	if err := w.ProcessOnce(context.Background()); err != nil {
		t.Fatalf("ProcessOnce #1: %v", err)
	}
	got, _ := store.GetClaim(context.Background(), claim.ID)
	if got.Status != storage.ClaimStatusQueued || got.AttemptCount != 1 || got.NextAttemptAt != now+60 {
		t.Fatalf("unexpected state after attempt 1: %+v", got)
	}

	alert := rec.waitForEvent(t, alerts.EventLowBalance)
	if alert.SpendableZat != 1_000_000 || alert.ThresholdZat != cfg.HotWalletLowAlertZat {
		t.Fatalf("unexpected low_balance payload: %+v", alert)
	}

	// Attempt 1 at now+60 -> backoff = min(300, 60*(1+1)) = 120s, attempt_count becomes 2.
	w2 := NewWorker(cfg, store, mw, notifier, "worker-1",
		WithOpPollInterval(5*time.Millisecond),
		WithClock(func() int64 { return now + 60 }),
	)
	if err := w2.ProcessOnce(context.Background()); err != nil {
		t.Fatalf("ProcessOnce #2: %v", err)
	}
	got, _ = store.GetClaim(context.Background(), claim.ID)
	if got.Status != storage.ClaimStatusQueued || got.AttemptCount != 2 || got.NextAttemptAt != now+60+120 {
		t.Fatalf("unexpected state after attempt 2: %+v", got)
	}
}

// --- Heartbeat Sync & Low-Balance Alert Tests ---

func TestHeartbeat_SyncLogicAndLowBalanceAlerts(t *testing.T) {
	store, dbPath := openTestStore(t)
	cfg := testConfig(t, dbPath)
	cfg.MaxTipAgeMinutes = 30
	cfg.HotWalletLowAlertZat = 100_000_000 // 1 TAZ

	rec := newWebhookRecorder(t)
	notifier := alerts.NewNotifier(rec.server.URL, alerts.WithCooldown(1*time.Hour))
	defer notifier.Close()

	mw := wallet.NewMockWallet(cfg)
	now := int64(1_700_000_000)

	// Case 1: Synced at exact boundary (walletHeight == tip - 2, tipAge == 30m).
	mw.SetChainState(3_000_000, 2_999_998, now-30*60)
	mw.SetBalances(200_000_000, 0, 5)
	hb := NewHeartbeat(cfg, store, mw, notifier, WithHeartbeatClock(func() int64 { return now }))
	st, err := hb.RunOnce(context.Background())
	if err != nil {
		t.Fatalf("RunOnce boundary synced: %v", err)
	}
	if !st.Synced {
		t.Fatalf("expected Synced=true at boundary (tip-2, 30m age), got %+v", st)
	}

	// Case 2: Wallet behind by 3 blocks -> Synced=false.
	mw.SetChainState(3_000_000, 2_999_997, now)
	st, err = hb.RunOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.Synced {
		t.Fatalf("expected Synced=false when wallet height is tip-3, got %+v", st)
	}

	// Case 3: Tip age exceeds MaxTipAgeMinutes*60 -> Synced=false.
	mw.SetChainState(3_000_000, 3_000_000, now-(30*60+1))
	st, err = hb.RunOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.Synced {
		t.Fatalf("expected Synced=false when tip age exceeds MaxTipAgeMinutes, got %+v", st)
	}

	// Case 4: Low balance triggers alert, recovery resets cooldown, dropping again fires second alert.
	mw.SetChainState(3_000_000, 3_000_000, now)
	mw.SetBalances(50_000_000, 0, 1) // < 1 TAZ
	if _, err := hb.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	rec.waitForEvent(t, alerts.EventLowBalance)

	// Still low -> rate-limited (no immediate second alert).
	if _, err := hb.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}

	// Recover balance >= threshold -> NotifyBalanceRecovered resets cooldown.
	mw.SetBalances(150_000_000, 0, 5)
	if _, err := hb.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}

	// Drop below threshold again -> fires second alert immediately!
	mw.SetBalances(40_000_000, 0, 1)
	if _, err := hb.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	rec.waitForEvent(t, alerts.EventLowBalance)

	if got := len(rec.list()); got != 2 {
		t.Fatalf("expected exactly 2 low_balance alerts (with recovery reset in between), got %d", got)
	}

	// Verify node_status persisted in SQLite.
	persisted, err := store.GetNodeStatus(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !persisted.Synced || persisted.SpendableZat != 40_000_000 {
		t.Fatalf("unexpected persisted node_status: %+v", persisted)
	}
}

// --- M1.5 AutoSplitNotes Tests ---

func TestAutoSplitNotes_IdleOnlyAndDustExclusion(t *testing.T) {
	store, dbPath := openTestStore(t)
	cfg := testConfig(t, dbPath)
	cfg.AutoSplitNotes = true
	cfg.AutoSplitMinNotes = 5
	cfg.AutoSplitTargetNotes = 10
	cfg.MaxClaimZat = 20_000_000 // noteSize = 20_025_000

	mw := wallet.NewMockWallet(cfg)
	// Start with 500_000_000 zat (5 TAZ) across 0 ready notes (mock creates 24_999-zat dust chunks!).
	// Because dust (< 25_000 zat) is excluded from ready_note_count, ready_note_count == 0.
	mw.SetBalances(500_000_000, 0, 0)

	now := time.Now().Unix()
	st := syncHeartbeatNow(t, cfg, store, mw, nil, now)
	if st.ReadyNoteCount != 0 {
		t.Fatalf("expected ready_note_count=0 when wallet holds only dust (<25_000 zat), got %d", st.ReadyNoteCount)
	}

	// Queue a delayed claim (next_attempt_at > now) -> worker is NOT idle, so AutoSplitNotes MUST skip!
	addr := validTestnetSaplingAddr(t)
	claim := enqueueClaim(t, store, addr, cfg.FixedClaimZat, now)
	// Acquire and requeue with future next_attempt_at so HasPendingOrSendingClaims == true while AcquireNextClaim == nil.
	leased, err := store.AcquireNextClaim(context.Background(), "helper", 60, now)
	if err != nil || leased == nil {
		t.Fatalf("AcquireNextClaim: %v", err)
	}
	if err := store.RequeueClaim(context.Background(), leased.Lease(), now+600, false, "delayed", now); err != nil {
		t.Fatalf("RequeueClaim: %v", err)
	}

	w := NewWorker(cfg, store, mw, nil, "worker-1",
		WithOpPollInterval(5*time.Millisecond),
		WithClock(func() int64 { return now }),
	)
	if err := w.ProcessOnce(context.Background()); err != nil {
		t.Fatalf("ProcessOnce with pending delayed claim: %v", err)
	}
	if mw.OperationCount() != 0 {
		t.Fatalf("expected AutoSplitNotes to skip while pending claim exists, got %d ops", mw.OperationCount())
	}

	// Resolve the pending claim so queue becomes idle.
	leased2, err := store.AcquireNextClaim(context.Background(), "helper", 60, now+601)
	if err != nil || leased2 == nil {
		t.Fatalf("AcquireNextClaim #2: %v", err)
	}
	if err := store.MarkFailed(context.Background(), leased2.Lease(), "test cleanup", now+601); err != nil {
		t.Fatal(err)
	}
	_ = claim

	// Now queue is idle and ready_note_count == 0 < 5 -> AutoSplitNotes should split 10 notes of 20_025_000 zat!
	if err := w.ProcessOnce(context.Background()); err != nil {
		t.Fatalf("ProcessOnce idle split: %v", err)
	}
	if mw.OperationCount() != 1 {
		t.Fatalf("expected 1 split operation, got %d", mw.OperationCount())
	}

	noteSize := cfg.MaxClaimZat + wallet.DustThresholdZat
	bal, err := mw.GetWalletStatus(context.Background(), noteSize)
	if err != nil {
		t.Fatal(err)
	}
	if bal.ReadyNoteCount != 10 {
		t.Fatalf("expected ReadyNoteCount=10 of size >= %d after split, got %d", noteSize, bal.ReadyNoteCount)
	}
}

// --- Additional Recovery & Lease Fencing Tests ---

type customWallet struct {
	*wallet.MockWallet
	validateFn  func(ctx context.Context, addr string) (wallet.AddressValidationResult, error)
	opStatusFn  func(ctx context.Context, opid string) (wallet.OperationStatus, error)
	opResultFn  func(ctx context.Context, opid string) (wallet.OperationStatus, error)
	sendClaimFn func(ctx context.Context, req wallet.SendClaimRequest) (string, error)
}

func (c *customWallet) ValidateAddress(ctx context.Context, addr string) (wallet.AddressValidationResult, error) {
	if c.validateFn != nil {
		return c.validateFn(ctx, addr)
	}
	return c.MockWallet.ValidateAddress(ctx, addr)
}

func (c *customWallet) GetOperationStatus(ctx context.Context, opid string) (wallet.OperationStatus, error) {
	if c.opStatusFn != nil {
		return c.opStatusFn(ctx, opid)
	}
	return c.MockWallet.GetOperationStatus(ctx, opid)
}

func (c *customWallet) GetOperationResult(ctx context.Context, opid string) (wallet.OperationStatus, error) {
	if c.opResultFn != nil {
		return c.opResultFn(ctx, opid)
	}
	return c.MockWallet.GetOperationResult(ctx, opid)
}

func (c *customWallet) SendClaim(ctx context.Context, req wallet.SendClaimRequest) (string, error) {
	if c.sendClaimFn != nil {
		return c.sendClaimFn(ctx, req)
	}
	return c.MockWallet.SendClaim(ctx, req)
}

func TestRecovery_OpStatusNotFound_And_OpStatusFailed(t *testing.T) {
	store, dbPath := openTestStore(t)
	cfg := testConfig(t, dbPath)
	rec := newWebhookRecorder(t)
	notifier := alerts.NewNotifier(rec.server.URL)
	defer notifier.Close()

	mw := wallet.NewMockWallet(cfg)
	cw := &customWallet{MockWallet: mw}

	addr := validTestnetSaplingAddr(t)
	now := time.Now().Unix()
	syncHeartbeatNow(t, cfg, store, mw, notifier, now)

	// Case 1: OpStatusNotFound in recovery -> manual_review + webhook alert, unblocking claim2.
	claim1 := enqueueClaim(t, store, addr, cfg.FixedClaimZat, now)
	leased1, err := store.AcquireNextClaim(context.Background(), "dead-worker", 60, now)
	if err != nil || leased1 == nil {
		t.Fatal(err)
	}
	if err := store.RecordOpID(context.Background(), leased1.Lease(), "opid-missing-after-restart", now); err != nil {
		t.Fatal(err)
	}

	recovered, err := RecoverStaleSending(context.Background(), store, cw, notifier, "recover-worker", 60, now+1, true)
	if err != nil || !recovered {
		t.Fatalf("RecoverStaleSending OpStatusNotFound: recovered=%v err=%v", recovered, err)
	}
	got1, _ := store.GetClaim(context.Background(), claim1.ID)
	if got1.Status != storage.ClaimStatusManualReview {
		t.Fatalf("expected manual_review on OpStatusNotFound, got %s", got1.Status)
	}
	rec.waitForEvent(t, alerts.EventManualReview)

	// Case 2: OpStatusFailed with permanent rejection -> MarkFailed + GetOperationResult called.
	claim2 := enqueueClaim(t, store, addr, cfg.FixedClaimZat, now+2)
	leased2, err := store.AcquireNextClaim(context.Background(), "dead-worker", 60, now+2)
	if err != nil || leased2 == nil {
		t.Fatal(err)
	}
	if err := store.RecordOpID(context.Background(), leased2.Lease(), "opid-perm-failed", now+2); err != nil {
		t.Fatal(err)
	}

	var opResultCalled atomic.Bool
	cw.opStatusFn = func(ctx context.Context, opid string) (wallet.OperationStatus, error) {
		return wallet.OperationStatus{
			OpID:   opid,
			Status: wallet.OpStatusFailed,
			Error:  "invalid destination address checksum",
		}, nil
	}
	cw.opResultFn = func(ctx context.Context, opid string) (wallet.OperationStatus, error) {
		opResultCalled.Store(true)
		return wallet.OperationStatus{OpID: opid, Status: wallet.OpStatusFailed}, nil
	}

	recovered, err = RecoverStaleSending(context.Background(), store, cw, notifier, "recover-worker", 60, now+3, true)
	if err != nil || !recovered {
		t.Fatalf("RecoverStaleSending OpStatusFailed: recovered=%v err=%v", recovered, err)
	}
	got2, _ := store.GetClaim(context.Background(), claim2.ID)
	if got2.Status != storage.ClaimStatusFailed {
		t.Fatalf("expected failed on permanent OpStatusFailed, got %s", got2.Status)
	}
	if !opResultCalled.Load() {
		t.Fatal("expected best-effort GetOperationResult to be called after OpStatusFailed")
	}
}

func TestLeaseExtension_CancelsOnErrStaleLease(t *testing.T) {
	store, dbPath := openTestStore(t)
	cfg := testConfig(t, dbPath)
	cfg.WorkerLeaseSeconds = 10

	mw := wallet.NewMockWallet(cfg)
	opStarted := make(chan struct{})
	opCanceled := make(chan struct{})
	cw := &customWallet{
		MockWallet: mw,
		sendClaimFn: func(ctx context.Context, req wallet.SendClaimRequest) (string, error) {
			close(opStarted)
			<-ctx.Done()
			close(opCanceled)
			return "", ctx.Err()
		},
	}

	addr := validTestnetSaplingAddr(t)
	now := time.Now().Unix()
	syncHeartbeatNow(t, cfg, store, mw, nil, now)
	claim := enqueueClaim(t, store, addr, cfg.FixedClaimZat, now)

	w := NewWorker(cfg, store, cw, nil, "worker-old",
		WithOpPollInterval(5*time.Millisecond),
		WithLeaseRenewInterval(20*time.Millisecond),
		WithClock(func() int64 { return now }),
	)

	done := make(chan error, 1)
	go func() {
		done <- w.ProcessOnce(context.Background())
	}()

	<-opStarted
	// Steal lease as a new worker after lease expiry (simulating split-host fencing takeover).
	taken, err := store.AcquireExpiredSending(context.Background(), "worker-new", 60, now+100, false)
	if err != nil || taken == nil || taken.ID != claim.ID {
		t.Fatalf("AcquireExpiredSending takeover: taken=%+v err=%v", taken, err)
	}

	// Old worker's ExtendLease will see ErrStaleLease and immediately cancel opCtx.
	select {
	case <-opCanceled:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for opCtx cancellation on ErrStaleLease")
	}

	err = <-done
	if !errors.Is(err, storage.ErrStaleLease) {
		t.Fatalf("expected ErrStaleLease from old worker, got %v", err)
	}
}

func TestWorker_RunAndNotifyWakeup(t *testing.T) {
	store, dbPath := openTestStore(t)
	cfg := testConfig(t, dbPath)
	cfg.WorkerPollIntervalSeconds = 60 // long fallback ticker to prove Notify() wakes immediately

	mw := wallet.NewMockWallet(cfg)
	addr := validTestnetSaplingAddr(t)
	now := time.Now().Unix()
	syncHeartbeatNow(t, cfg, store, mw, nil, now)

	w := NewWorker(cfg, store, mw, nil, "worker-daemon",
		WithOpPollInterval(5*time.Millisecond),
		WithPollInterval(60*time.Second),
	)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	runDone := make(chan error, 1)
	go func() {
		runDone <- w.Run(ctx)
	}()

	claim := enqueueClaim(t, store, addr, cfg.FixedClaimZat, now)
	w.Notify()

	deadline := time.After(2 * time.Second)
	for {
		got, err := store.GetClaim(context.Background(), claim.ID)
		if err == nil && got.Status == storage.ClaimStatusSent && got.TxID != "" {
			break
		}
		select {
		case <-deadline:
			t.Fatalf("timed out waiting for claim %s to be sent via Notify()", claim.ID)
		default:
			time.Sleep(10 * time.Millisecond)
		}
	}

	cancel()
	if err := <-runDone; !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from Run, got %v", err)
	}
}

func TestValidateAddress_ErrorRequeuesAndInvalidMarksFailed(t *testing.T) {
	store, dbPath := openTestStore(t)
	cfg := testConfig(t, dbPath)
	mw := wallet.NewMockWallet(cfg)
	cw := &customWallet{MockWallet: mw}

	addr := validTestnetSaplingAddr(t)
	now := time.Now().Unix()
	syncHeartbeatNow(t, cfg, store, mw, nil, now)

	// 1. Transient RPC error during ValidateAddress -> requeued cleanly without incrementing attempt_count.
	claim1 := enqueueClaim(t, store, addr, cfg.FixedClaimZat, now)
	cw.validateFn = func(ctx context.Context, addr string) (wallet.AddressValidationResult, error) {
		return wallet.AddressValidationResult{}, errors.New("dial tcp: connection refused")
	}

	w := NewWorker(cfg, store, cw, nil, "worker-1",
		WithOpPollInterval(5*time.Millisecond),
		WithClock(func() int64 { return now }),
	)
	if err := w.ProcessOnce(context.Background()); err != nil {
		t.Fatalf("ProcessOnce validate rpc error: %v", err)
	}
	got1, _ := store.GetClaim(context.Background(), claim1.ID)
	if got1.Status != storage.ClaimStatusQueued || got1.AttemptCount != 0 || got1.NextAttemptAt != now+30 {
		t.Fatalf("expected queued with attempt_count=0 after ValidateAddress RPC error, got %+v", got1)
	}

	// 2. ValidateAddress returns Valid=false -> marked failed.
	cw.validateFn = func(ctx context.Context, addr string) (wallet.AddressValidationResult, error) {
		return wallet.AddressValidationResult{Valid: false, Address: addr}, nil
	}
	w2 := NewWorker(cfg, store, cw, nil, "worker-1",
		WithOpPollInterval(5*time.Millisecond),
		WithClock(func() int64 { return now + 31 }),
	)
	if err := w2.ProcessOnce(context.Background()); err != nil {
		t.Fatalf("ProcessOnce invalid address: %v", err)
	}
	got1, _ = store.GetClaim(context.Background(), claim1.ID)
	if got1.Status != storage.ClaimStatusFailed {
		t.Fatalf("expected failed when ValidateAddress returns Valid=false, got %s", got1.Status)
	}
}

func TestRecovery_ExecutingPollsToSuccess_And_ExpiredLeaseFilter(t *testing.T) {
	store, dbPath := openTestStore(t)
	cfg := testConfig(t, dbPath)
	mw := wallet.NewMockWallet(cfg)
	cw := &customWallet{MockWallet: mw}

	addr := validTestnetSaplingAddr(t)
	now := time.Now().Unix()
	syncHeartbeatNow(t, cfg, store, mw, nil, now)

	claim := enqueueClaim(t, store, addr, cfg.FixedClaimZat, now)
	leased, err := store.AcquireNextClaim(context.Background(), "worker-old", 60, now)
	if err != nil || leased == nil {
		t.Fatal(err)
	}
	if err := store.RecordOpID(context.Background(), leased.Lease(), "opid-still-executing", now); err != nil {
		t.Fatal(err)
	}

	// startup=false with unexpired lease (now+10 < now+60) must NOT steal the lease.
	recovered, err := RecoverStaleSending(context.Background(), store, cw, nil, "worker-new", 60, now+10, false)
	if err != nil || recovered {
		t.Fatalf("expected unexpired lease not to be stolen, recovered=%v err=%v", recovered, err)
	}

	// Simulate executing for 2 polls then succeeding with txid.
	var polls atomic.Int32
	var opResultCalled atomic.Bool
	cw.opStatusFn = func(ctx context.Context, opid string) (wallet.OperationStatus, error) {
		if polls.Add(1) < 3 {
			return wallet.OperationStatus{OpID: opid, Status: wallet.OpStatusExecuting}, nil
		}
		return wallet.OperationStatus{OpID: opid, Status: wallet.OpStatusSuccess, TxID: "txid-recovered-001"}, nil
	}
	cw.opResultFn = func(ctx context.Context, opid string) (wallet.OperationStatus, error) {
		opResultCalled.Store(true)
		return wallet.OperationStatus{OpID: opid, Status: wallet.OpStatusSuccess, TxID: "txid-recovered-001"}, nil
	}

	// startup=false after lease expiry (now+61 >= now+60) recovers and polls to MarkSent!
	recovered, err = recoverStaleSending(
		context.Background(),
		store,
		cw,
		nil,
		"worker-new",
		60,
		func() int64 { return now + 61 },
		false,
		5*time.Millisecond,
		0,
		nil,
	)
	if err != nil || !recovered {
		t.Fatalf("expected expired sending claim recovery, recovered=%v err=%v", recovered, err)
	}

	got, _ := store.GetClaim(context.Background(), claim.ID)
	if got.Status != storage.ClaimStatusSent || got.TxID != "txid-recovered-001" {
		t.Fatalf("expected claim sent with recovered txid, got %+v", got)
	}
	if !opResultCalled.Load() {
		t.Fatal("expected GetOperationResult to be called after recovery MarkSent")
	}
}

func TestAutoSplitNotes_AffordableCapAndMinimumTwo(t *testing.T) {
	store, dbPath := openTestStore(t)
	cfg := testConfig(t, dbPath)
	cfg.AutoSplitNotes = true
	cfg.AutoSplitMinNotes = 5
	cfg.AutoSplitTargetNotes = 10
	cfg.MaxClaimZat = 20_000_000 // noteSize = 20_025_000

	mw := wallet.NewMockWallet(cfg)
	// Affordable = (65_000_000 - 50_000) / 20_025_000 = 3 notes (< needed=10, >= 2).
	mw.SetBalances(65_000_000, 0, 0)

	now := time.Now().Unix()
	st := syncHeartbeatNow(t, cfg, store, mw, nil, now)

	if err := MaybeSplitNotes(context.Background(), cfg, store, mw, st, 5*time.Millisecond, nil); err != nil {
		t.Fatalf("MaybeSplitNotes affordable cap: %v", err)
	}

	noteSize := cfg.MaxClaimZat + wallet.DustThresholdZat
	bal, err := mw.GetWalletStatus(context.Background(), noteSize)
	if err != nil {
		t.Fatal(err)
	}
	if bal.ReadyNoteCount != 3 {
		t.Fatalf("expected 3 split ready notes, got %d", bal.ReadyNoteCount)
	}

	// Now set balance too small for 2 notes -> must NOT call SplitNotes.
	opsBefore := mw.OperationCount()
	mw.SetBalances(30_000_000, 0, 0)
	if err := MaybeSplitNotes(context.Background(), cfg, store, mw, st, 5*time.Millisecond, nil); err != nil {
		t.Fatalf("MaybeSplitNotes < 2 affordable: %v", err)
	}
	if mw.OperationCount() != opsBefore {
		t.Fatalf("expected no split when affordable < 2, got %d ops", mw.OperationCount()-opsBefore)
	}
}
