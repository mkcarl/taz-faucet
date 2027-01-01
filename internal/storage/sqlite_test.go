package storage

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
)

func openTestStore(t *testing.T) (*SQLiteStore, string) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "faucet.db")
	store, err := OpenSQLite(context.Background(), dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	t.Cleanup(func() {
		_ = store.Close()
	})
	return store, dbPath
}

func TestOpenSQLite_PragmasAndStrictSchema(t *testing.T) {
	store, _ := openTestStore(t)
	ctx := context.Background()

	if err := verifyWriterPragmas(ctx, store.writer); err != nil {
		t.Fatalf("writer pragmas: %v", err)
	}
	if err := verifyReaderPragmas(ctx, store.reader); err != nil {
		t.Fatalf("reader pragmas: %v", err)
	}

	// Reader pool must reject writes (query_only=ON + mode=ro).
	if _, err := store.reader.ExecContext(ctx, `INSERT INTO node_status(id) VALUES (1)`); err == nil {
		t.Fatal("expected reader pool write to fail")
	}

	// STRICT schema must reject wrong affinity value in INTEGER column.
	_, err := store.writer.ExecContext(ctx, `
		INSERT INTO claims (
			id, address, receiver_type, receiver_key, claim_ip_key, amount_zat, status, created_at, updated_at
		) VALUES ('c1', 'tmAddr', 'p2pkh', 'rk1', 'ip1', 'not-an-integer', 'queued', 100, 100)
	`)
	if err == nil {
		t.Fatal("expected STRICT table to reject non-integer amount_zat")
	}

	// Verify schema_migrations recorded v1.
	var version int
	if err := store.reader.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&version); err != nil {
		t.Fatalf("query schema_migrations: %v", err)
	}
	if version != 1 {
		t.Fatalf("expected schema version 1, got %d", version)
	}

	// Verify idx_claims_one_sending enforces at most one sending claim.
	_, err = store.writer.ExecContext(ctx, `
		INSERT INTO claims (id, address, receiver_type, receiver_key, claim_ip_key, amount_zat, status, created_at, updated_at)
		VALUES ('s1', 'tm1', 'p2pkh', 'r1', 'i1', 1000, 'sending', 100, 100)
	`)
	if err != nil {
		t.Fatalf("insert first sending claim: %v", err)
	}
	_, err = store.writer.ExecContext(ctx, `
		INSERT INTO claims (id, address, receiver_type, receiver_key, claim_ip_key, amount_zat, status, created_at, updated_at)
		VALUES ('s2', 'tm2', 'p2pkh', 'r2', 'i2', 1000, 'sending', 101, 101)
	`)
	if !isUniqueConstraintErr(err, "claims.status") {
		t.Fatalf("expected unique constraint error on idx_claims_one_sending, got %v", err)
	}
}

func TestConcurrency_BeginImmediateAndOneSending(t *testing.T) {
	store, _ := openTestStore(t)
	ctx := context.Background()

	const producers = 24
	const acquirers = 8
	var wg sync.WaitGroup
	var enqueueErrs atomic.Int64
	var acquireErrs atomic.Int64
	var acquiredCount atomic.Int64

	for i := 0; i < producers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, err := store.EnqueueDirectClaim(ctx, DirectClaimParams{
				ID:                 fmt.Sprintf("claim-%02d", idx),
				Address:            fmt.Sprintf("tmAddr%02d", idx),
				ReceiverType:       "p2pkh",
				ReceiverKey:        fmt.Sprintf("rk-%02d", idx),
				ClaimIPKey:         fmt.Sprintf("ip-%02d", idx),
				AmountZat:          10_000_000,
				CooldownSeconds:    86400,
				DailyCapZat:        1_000_000_000,
				IPv6PrefixDailyMax: 10,
				MaxPendingClaims:   50,
				Now:                1000 + int64(idx),
			})
			if err != nil {
				enqueueErrs.Add(1)
				t.Errorf("EnqueueDirectClaim(%d) unexpected err: %v", idx, err)
			}
		}(i)
	}

	for i := 0; i < acquirers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			c, err := store.AcquireNextClaim(ctx, fmt.Sprintf("w-%d", idx), 60, 2000)
			if err != nil {
				if !errors.Is(err, ErrActiveSending) {
					acquireErrs.Add(1)
					t.Errorf("AcquireNextClaim(%d) unexpected err: %v", idx, err)
				}
				return
			}
			if c != nil {
				acquiredCount.Add(1)
			}
		}(i)
	}

	wg.Wait()

	if enqueueErrs.Load() != 0 || acquireErrs.Load() != 0 {
		t.Fatalf("unexpected errors: enqueue=%d acquire=%d", enqueueErrs.Load(), acquireErrs.Load())
	}

	snap, err := store.GetStatsSnapshot(ctx, 2000, 1_000_000_000)
	if err != nil {
		t.Fatalf("GetStatsSnapshot: %v", err)
	}
	if snap.SendingClaims > 1 {
		t.Fatalf("idx_claims_one_sending violated: sending=%d", snap.SendingClaims)
	}
	if snap.PendingClaims != producers {
		t.Fatalf("expected %d pending claims, got %d", producers, snap.PendingClaims)
	}
	if acquiredCount.Load() > 1 {
		t.Fatalf("expected at most 1 concurrently acquired sending claim, got %d", acquiredCount.Load())
	}
}

func TestDirectClaim_CooldownCapPrefixAndQueueDepth(t *testing.T) {
	store, _ := openTestStore(t)
	ctx := context.Background()
	now := int64(1_700_000_000)

	// Enqueue 1st claim.
	c1, err := store.EnqueueDirectClaim(ctx, DirectClaimParams{
		ID:                 "c1",
		Address:            "tmAddr1",
		ReceiverType:       "p2pkh",
		ReceiverKey:        "rk-cur-1",
		ReceiverKeys:       []string{"rk-cur-1", "rk-prev-1"},
		ClaimIPKey:         "ip-cur-1",
		IPKeys:             []string{"ip-cur-1", "ip-prev-1"},
		ClaimIPPrefixKey:   "pfx-cur-1",
		PrefixKeys:         []string{"pfx-cur-1", "pfx-prev-1"},
		AmountZat:          10_000_000,
		CooldownSeconds:    3600,
		DailyCapZat:        25_000_000,
		IPv6PrefixDailyMax: 2,
		MaxPendingClaims:   3,
		Now:                now,
	})
	if err != nil {
		t.Fatalf("c1: %v", err)
	}
	if c1.Status != ClaimStatusQueued {
		t.Fatalf("expected queued, got %q", c1.Status)
	}

	// Cooldown hit via rotated IP_HMAC_PREV_KEY.
	_, err = store.EnqueueDirectClaim(ctx, DirectClaimParams{
		ID:                 "c-cd-ip",
		Address:            "tmAddr2",
		ReceiverType:       "p2pkh",
		ReceiverKey:        "rk-2",
		ClaimIPKey:         "ip-new-key",
		IPKeys:             []string{"ip-new-key", "ip-cur-1"},
		AmountZat:          10_000_000,
		CooldownSeconds:    3600,
		DailyCapZat:        25_000_000,
		IPv6PrefixDailyMax: 2,
		MaxPendingClaims:   3,
		Now:                now + 100,
	})
	if !errors.Is(err, ErrCooldownActive) {
		t.Fatalf("expected ErrCooldownActive via IPKeys, got %v", err)
	}
	if RetryAfter(err) != 3500 {
		t.Fatalf("expected RetryAfter=3500, got %d", RetryAfter(err))
	}

	// Cooldown hit via ReceiverKeys.
	_, err = store.EnqueueDirectClaim(ctx, DirectClaimParams{
		ID:                 "c-cd-rk",
		Address:            "tmAddr1",
		ReceiverType:       "p2pkh",
		ReceiverKey:        "rk-new-key",
		ReceiverKeys:       []string{"rk-new-key", "rk-cur-1"},
		ClaimIPKey:         "ip-other",
		AmountZat:          10_000_000,
		CooldownSeconds:    3600,
		DailyCapZat:        25_000_000,
		IPv6PrefixDailyMax: 2,
		MaxPendingClaims:   3,
		Now:                now + 200,
	})
	if !errors.Is(err, ErrCooldownActive) {
		t.Fatalf("expected ErrCooldownActive via ReceiverKeys, got %v", err)
	}

	// Second claim sharing same IPv6 /48 prefix succeeds (limit=2).
	_, err = store.EnqueueDirectClaim(ctx, DirectClaimParams{
		ID:                 "c2",
		Address:            "tmAddr2",
		ReceiverType:       "p2pkh",
		ReceiverKey:        "rk-2",
		ClaimIPKey:         "ip-2",
		ClaimIPPrefixKey:   "pfx-cur-1",
		PrefixKeys:         []string{"pfx-cur-1"},
		AmountZat:          10_000_000,
		CooldownSeconds:    3600,
		DailyCapZat:        25_000_000,
		IPv6PrefixDailyMax: 2,
		MaxPendingClaims:   3,
		Now:                now + 300,
	})
	if err != nil {
		t.Fatalf("c2: %v", err)
	}

	// 3rd claim on same IPv6 /48 prefix fails with ErrIPv6PrefixCap (remaining cap is 5M, so pass AmountZat=5M).
	_, err = store.EnqueueDirectClaim(ctx, DirectClaimParams{
		ID:                 "c-pfx",
		Address:            "tmAddr3",
		ReceiverType:       "p2pkh",
		ReceiverKey:        "rk-3",
		ClaimIPKey:         "ip-3",
		ClaimIPPrefixKey:   "pfx-new",
		PrefixKeys:         []string{"pfx-new", "pfx-cur-1"},
		AmountZat:          5_000_000,
		CooldownSeconds:    3600,
		DailyCapZat:        25_000_000,
		IPv6PrefixDailyMax: 2,
		MaxPendingClaims:   3,
		Now:                now + 400,
	})
	if !errors.Is(err, ErrIPv6PrefixCap) {
		t.Fatalf("expected ErrIPv6PrefixCap, got %v", err)
	}

	// Daily cap exhausted when requesting 10M with only 5M remaining.
	_, err = store.EnqueueDirectClaim(ctx, DirectClaimParams{
		ID:                 "c-cap",
		Address:            "tmAddr3",
		ReceiverType:       "p2pkh",
		ReceiverKey:        "rk-3",
		ClaimIPKey:         "ip-3",
		AmountZat:          10_000_000,
		CooldownSeconds:    3600,
		DailyCapZat:        25_000_000,
		IPv6PrefixDailyMax: 10,
		MaxPendingClaims:   3,
		Now:                now + 400,
	})
	if !errors.Is(err, ErrCapExhausted) {
		t.Fatalf("expected ErrCapExhausted, got %v", err)
	}

	// Enqueue 3rd pending claim (within higher cap) -> then 4th hits ErrPendingQueueFull.
	_, err = store.EnqueueDirectClaim(ctx, DirectClaimParams{
		ID:                 "c3",
		Address:            "tmAddr3",
		ReceiverType:       "p2pkh",
		ReceiverKey:        "rk-3",
		ClaimIPKey:         "ip-3",
		AmountZat:          5_000_000,
		CooldownSeconds:    3600,
		DailyCapZat:        100_000_000,
		IPv6PrefixDailyMax: 10,
		MaxPendingClaims:   3,
		Now:                now + 400,
	})
	if err != nil {
		t.Fatalf("c3: %v", err)
	}

	_, err = store.EnqueueDirectClaim(ctx, DirectClaimParams{
		ID:                 "c4",
		Address:            "tmAddr4",
		ReceiverType:       "p2pkh",
		ReceiverKey:        "rk-4",
		ClaimIPKey:         "ip-4",
		AmountZat:          5_000_000,
		CooldownSeconds:    3600,
		DailyCapZat:        100_000_000,
		IPv6PrefixDailyMax: 10,
		MaxPendingClaims:   3,
		Now:                now + 500,
	})
	if !errors.Is(err, ErrPendingQueueFull) {
		t.Fatalf("expected ErrPendingQueueFull, got %v", err)
	}

	// Transition c3 to failed and verify failed claims do NOT count against cap or cooldown.
	leased, err := store.AcquireNextClaim(ctx, "w1", 60, now+600)
	if err != nil || leased == nil || leased.ID != "c1" {
		t.Fatalf("acquire c1: leased=%v err=%v", leased, err)
	}
	if err := store.MarkFailed(ctx, leased.Lease(), "invalid address", now+601); err != nil {
		t.Fatalf("MarkFailed c1: %v", err)
	}
	// Now c1's IP/receiver can claim again and its 10M is freed from rolling 24h cap!
	_, err = store.EnqueueDirectClaim(ctx, DirectClaimParams{
		ID:                 "c1-retry",
		Address:            "tmAddr1",
		ReceiverType:       "p2pkh",
		ReceiverKey:        "rk-cur-1",
		ClaimIPKey:         "ip-cur-1",
		AmountZat:          10_000_000,
		CooldownSeconds:    3600,
		DailyCapZat:        25_000_000,
		IPv6PrefixDailyMax: 10,
		MaxPendingClaims:   5,
		Now:                now + 602,
	})
	if err != nil {
		t.Fatalf("expected failed claim not to hold cooldown/cap, got %v", err)
	}
}

func TestPoWSession_StartSubmitShareAndClaim(t *testing.T) {
	store, _ := openTestStore(t)
	ctx := context.Background()
	now := int64(1_700_000_000)

	token1 := "secret-token-1"
	sess1, err := store.StartSession(ctx, StartSessionParams{
		ID:                 "sess-1",
		TokenHash:          HashSessionToken(token1),
		Address:            "utest1abc",
		ReceiverType:       "orchard",
		ReceiverKey:        "rk-1",
		StartIPKey:         "ip-1",
		StartIPPrefixKey:   "pfx-1",
		PoWAlgo:            "sha256-v1",
		ChallengeHex:       "ch-0",
		InitialWork:        100,
		MaxPayoutZat:       20_000_000,
		MinPayoutZat:       1_000_000,
		SessionTTLSeconds:  1800,
		GraceSeconds:       120,
		CooldownSeconds:    86400,
		DailyCapZat:        1_000_000_000,
		IPv6PrefixDailyMax: 10,
		MaxPendingClaims:   50,
		Now:                now,
	})
	if err != nil {
		t.Fatalf("StartSession: %v", err)
	}

	// Duplicate active session for same receiver_key -> ErrSessionConflict.
	_, err = store.StartSession(ctx, StartSessionParams{
		ID:                 "sess-dup",
		TokenHash:          HashSessionToken("tok2"),
		Address:            "utest1abc",
		ReceiverType:       "orchard",
		ReceiverKey:        "rk-new",
		ReceiverKeys:       []string{"rk-new", "rk-1"},
		StartIPKey:         "ip-2",
		PoWAlgo:            "sha256-v1",
		InitialWork:        100,
		MaxPayoutZat:       20_000_000,
		MinPayoutZat:       1_000_000,
		SessionTTLSeconds:  1800,
		GraceSeconds:       120,
		CooldownSeconds:    86400,
		DailyCapZat:        1_000_000_000,
		IPv6PrefixDailyMax: 10,
		MaxPendingClaims:   50,
		Now:                now + 5,
	})
	if !errors.Is(err, ErrSessionConflict) {
		t.Fatalf("expected ErrSessionConflict, got %v", err)
	}

	// Wrong token on SubmitShare -> ErrUnauthorized.
	_, err = store.SubmitShare(ctx, SubmitShareParams{
		SessionID:         sess1.ID,
		SessionToken:      "wrong-token",
		ChallengeHex:      "ch-0",
		NonceHex:          "1",
		NextChallengeHex:  "ch-1",
		ShareRewardZat:    500_000,
		MaxShares:         40,
		DailyCapZat:       1_000_000_000,
		SessionTTLSeconds: 1800,
		VerifiedWork:      100,
		Now:               now + 2,
	})
	if !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized, got %v", err)
	}

	// Submit share 1 increasing work from 100 -> 200 (sets prev_work=100, prev_work_until = now+12).
	res1, err := store.SubmitShare(ctx, SubmitShareParams{
		SessionID:         sess1.ID,
		SessionToken:      token1,
		ChallengeHex:      "ch-0",
		NonceHex:          "10",
		NextChallengeHex:  "ch-1",
		ShareRewardZat:    500_000,
		MaxShares:         40,
		DailyCapZat:       1_000_000_000,
		SessionTTLSeconds: 1800,
		VerifiedWork:      100,
		Now:               now + 2,
		NextWorkFn: func(used24hZat int64, nextShareIndex int) uint64 {
			return 200
		},
	})
	if err != nil {
		t.Fatalf("SubmitShare 1: %v", err)
	}
	if res1.NextWork != 200 || res1.AcceptedShares != 1 || res1.AccumulatedZat != 500_000 {
		t.Fatalf("unexpected res1: %+v", res1)
	}

	// Replay ch-0 -> ErrReplayShare.
	_, err = store.SubmitShare(ctx, SubmitShareParams{
		SessionID:         sess1.ID,
		SessionToken:      token1,
		ChallengeHex:      "ch-0",
		NonceHex:          "10",
		NextChallengeHex:  "ch-2",
		ShareRewardZat:    500_000,
		MaxShares:         40,
		DailyCapZat:       1_000_000_000,
		SessionTTLSeconds: 1800,
		VerifiedWork:      100,
		Now:               now + 3,
	})
	if !errors.Is(err, ErrReplayShare) {
		t.Fatalf("expected ErrReplayShare, got %v", err)
	}

	// Invalid unseen challenge -> ErrInvalidChallenge.
	_, err = store.SubmitShare(ctx, SubmitShareParams{
		SessionID:         sess1.ID,
		SessionToken:      token1,
		ChallengeHex:      "ch-bogus",
		NonceHex:          "10",
		NextChallengeHex:  "ch-2",
		ShareRewardZat:    500_000,
		MaxShares:         40,
		DailyCapZat:       1_000_000_000,
		SessionTTLSeconds: 1800,
		VerifiedWork:      200,
		Now:               now + 3,
	})
	if !errors.Is(err, ErrInvalidChallenge) {
		t.Fatalf("expected ErrInvalidChallenge, got %v", err)
	}

	// Submit share 2 using prev_work=100 within 10s grace window (now+5 <= now+12).
	res2, err := store.SubmitShare(ctx, SubmitShareParams{
		SessionID:         sess1.ID,
		SessionToken:      token1,
		ChallengeHex:      "ch-1",
		NonceHex:          "20",
		NextChallengeHex:  "ch-2",
		ShareRewardZat:    500_000,
		MaxShares:         40,
		DailyCapZat:       1_000_000_000,
		SessionTTLSeconds: 1800,
		VerifiedWork:      100,
		Now:               now + 5,
		NextWorkFn: func(used24hZat int64, nextShareIndex int) uint64 {
			return 200
		},
	})
	if err != nil {
		t.Fatalf("SubmitShare 2 with prev_work grace: %v", err)
	}
	if !res2.UsedPrevWork || res2.AccumulatedZat != 1_000_000 {
		t.Fatalf("unexpected res2: %+v", res2)
	}

	// Past prev_work_until (now+15 > now+12), prev_work=100 must be rejected.
	_, err = store.SubmitShare(ctx, SubmitShareParams{
		SessionID:         sess1.ID,
		SessionToken:      token1,
		ChallengeHex:      "ch-2",
		NonceHex:          "30",
		NextChallengeHex:  "ch-3",
		ShareRewardZat:    500_000,
		MaxShares:         40,
		DailyCapZat:       1_000_000_000,
		SessionTTLSeconds: 1800,
		VerifiedWork:      100,
		Now:               now + 15,
	})
	if !errors.Is(err, ErrInvalidPoW) {
		t.Fatalf("expected ErrInvalidPoW after prev_work grace, got %v", err)
	}

	// Add 1 more share (accumulated=1_500_000) via VerifyShareFn callback.
	_, err = store.SubmitShare(ctx, SubmitShareParams{
		SessionID:         sess1.ID,
		SessionToken:      token1,
		ChallengeHex:      "ch-2",
		NonceHex:          "31",
		NextChallengeHex:  "ch-3",
		ShareRewardZat:    10_000_000, // total 11_000_000
		MaxShares:         40,
		DailyCapZat:       1_000_000_000,
		SessionTTLSeconds: 1800,
		Now:               now + 15,
		VerifyShareFn: func(challengeHex, nonceHex string, work uint64) bool {
			return challengeHex == "ch-2" && nonceHex == "31" && work == 200
		},
	})
	if err != nil {
		t.Fatalf("SubmitShare 3: %v", err)
	}

	// Time-floor active check: at elapsed=2s with MinMaxClaimSeconds=90, MaxClaim=20M -> allowed=444_444 < 1_000_000.
	_, err = store.ClaimSession(ctx, ClaimSessionParams{
		ClaimID:            "claim-early",
		SessionID:          sess1.ID,
		SessionToken:       token1,
		ClaimIPKey:         "ip-1",
		IPKeys:             []string{"ip-1"},
		ClaimIPPrefixKey:   "pfx-1",
		PrefixKeys:         []string{"pfx-1"},
		GraceSeconds:       120,
		CooldownSeconds:    86400,
		DailyCapZat:        1_000_000_000,
		MaxClaimZat:        20_000_000,
		MinPayoutZat:       1_000_000,
		MinMaxClaimSeconds: 90,
		IPv6PrefixDailyMax: 10,
		MaxPendingClaims:   50,
		Now:                now + 2,
	})
	if !errors.Is(err, ErrTimeFloorActive) {
		t.Fatalf("expected ErrTimeFloorActive, got %v", err)
	}
	if RetryAfter(err) < 1 {
		t.Fatalf("expected RetryAfter >= 1, got %d", RetryAfter(err))
	}

	// Start a second active session on ip-2 for cross-IP anti-griefing test.
	_, err = store.StartSession(ctx, StartSessionParams{
		ID:                 "sess-2",
		TokenHash:          HashSessionToken("tok-2"),
		Address:            "utest1xyz",
		ReceiverType:       "orchard",
		ReceiverKey:        "rk-2",
		StartIPKey:         "ip-2",
		PoWAlgo:            "sha256-v1",
		ChallengeHex:       "ch-s2",
		InitialWork:        100,
		MaxPayoutZat:       20_000_000,
		MinPayoutZat:       1_000_000,
		SessionTTLSeconds:  1800,
		GraceSeconds:       120,
		CooldownSeconds:    86400,
		DailyCapZat:        1_000_000_000,
		IPv6PrefixDailyMax: 10,
		MaxPendingClaims:   50,
		Now:                now + 20,
	})
	if err != nil {
		t.Fatalf("StartSession sess-2: %v", err)
	}

	// Claiming sess-1 from ip-2 (which already owns sess-2) must fail with ErrSessionConflict!
	_, err = store.ClaimSession(ctx, ClaimSessionParams{
		ClaimID:            "claim-grief",
		SessionID:          sess1.ID,
		SessionToken:       token1,
		ClaimIPKey:         "ip-2",
		IPKeys:             []string{"ip-2"},
		GraceSeconds:       120,
		CooldownSeconds:    86400,
		DailyCapZat:        1_000_000_000,
		MaxClaimZat:        20_000_000,
		MinPayoutZat:       1_000_000,
		MinMaxClaimSeconds: 90,
		IPv6PrefixDailyMax: 10,
		MaxPendingClaims:   50,
		Now:                now + 45,
	})
	if !errors.Is(err, ErrSessionConflict) {
		t.Fatalf("expected ErrSessionConflict for cross-IP CGNAT anti-griefing, got %v", err)
	}

	// Claiming sess-1 from rotated ip-1 (where IPKeys includes old ip-1) at elapsed=45s (half of 90s -> timeAllowed=10_000_000)
	// clamps payout from 11_000_000 to 10_000_000!
	claim, err := store.ClaimSession(ctx, ClaimSessionParams{
		ClaimID:            "claim-1",
		SessionID:          sess1.ID,
		SessionToken:       token1,
		ClaimIPKey:         "ip-1-rotated",
		IPKeys:             []string{"ip-1-rotated", "ip-1"},
		ClaimIPPrefixKey:   "pfx-1",
		PrefixKeys:         []string{"pfx-1"},
		GraceSeconds:       120,
		CooldownSeconds:    86400,
		DailyCapZat:        1_000_000_000,
		MaxClaimZat:        20_000_000,
		MinPayoutZat:       1_000_000,
		MinMaxClaimSeconds: 90,
		IPv6PrefixDailyMax: 10,
		MaxPendingClaims:   50,
		Now:                now + 45,
	})
	if err != nil {
		t.Fatalf("ClaimSession: %v", err)
	}
	if claim.AmountZat != 10_000_000 || claim.StartIPKey != "ip-1" || claim.ClaimIPKey != "ip-1-rotated" {
		t.Fatalf("unexpected claimed result: %+v", claim)
	}

	// Verify sess-2 expires lazily after expires_at + grace and can then be replaced.
	sess2, err := store.GetSession(ctx, "sess-2")
	if err != nil {
		t.Fatalf("GetSession sess-2: %v", err)
	}
	pastGrace := sess2.ExpiresAt + 121
	_, err = store.SubmitShare(ctx, SubmitShareParams{
		SessionID:         "sess-2",
		SessionToken:      "tok-2",
		ChallengeHex:      "ch-s2",
		NonceHex:          "1",
		ShareRewardZat:    500_000,
		MaxShares:         40,
		DailyCapZat:       1_000_000_000,
		SessionTTLSeconds: 1800,
		VerifiedWork:      100,
		Now:               pastGrace,
	})
	if !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("expected ErrSessionExpired, got %v", err)
	}
	sess2After, err := store.GetSession(ctx, "sess-2")
	if err != nil {
		t.Fatalf("GetSession sess-2 after expiry: %v", err)
	}
	if sess2After.Status != SessionStatusExpired {
		t.Fatalf("expected lazy status='expired', got %q", sess2After.Status)
	}
}

func TestReconcile_MarkSentAndMarkFailed(t *testing.T) {
	store, _ := openTestStore(t)
	ctx := context.Background()
	now := int64(1_700_000_000)

	for i, id := range []string{"mr-1", "mr-2", "exp-1"} {
		_, err := store.EnqueueDirectClaim(ctx, DirectClaimParams{
			ID:                 id,
			Address:            fmt.Sprintf("tmAddr%d", i),
			ReceiverType:       "p2pkh",
			ReceiverKey:        fmt.Sprintf("rk-%d", i),
			ClaimIPKey:         fmt.Sprintf("ip-%d", i),
			AmountZat:          10_000_000,
			CooldownSeconds:    86400,
			DailyCapZat:        1_000_000_000,
			IPv6PrefixDailyMax: 10,
			MaxPendingClaims:   50,
			Now:                now + int64(i),
		})
		if err != nil {
			t.Fatalf("enqueue %s: %v", id, err)
		}
	}

	// Move mr-1 and mr-2 to manual_review; leave exp-1 in sending with expired lease.
	c1, _ := store.AcquireNextClaim(ctx, "w1", 60, now+10)
	if err := store.MarkManualReview(ctx, c1.Lease(), "ambiguous crash", now+11); err != nil {
		t.Fatalf("MarkManualReview mr-1: %v", err)
	}
	c2, _ := store.AcquireNextClaim(ctx, "w1", 60, now+12)
	if err := store.MarkManualReview(ctx, c2.Lease(), "opid vanished", now+13); err != nil {
		t.Fatalf("MarkManualReview mr-2: %v", err)
	}
	c3, _ := store.AcquireNextClaim(ctx, "w1", 60, now+14)

	mrList, err := store.ListClaims(ctx, ClaimStatusManualReview, 50)
	if err != nil {
		t.Fatalf("ListClaims manual_review: %v", err)
	}
	if len(mrList) != 2 {
		t.Fatalf("expected 2 manual_review claims, got %d", len(mrList))
	}

	// Unexpired sending claim cannot be reconciled yet.
	if err := store.ReconcileMarkSent(ctx, c3.ID, "tx-early", "", "", now+20); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("expected ErrInvalidTransition on unexpired sending, got %v", err)
	}

	// Reconcile mr-1 -> sent.
	if err := store.ReconcileMarkSent(ctx, "mr-1", "txid-reconciled-1", "opid-1", "confirmed in explorer", now+100); err != nil {
		t.Fatalf("ReconcileMarkSent: %v", err)
	}
	got1, _ := store.GetClaim(ctx, "mr-1")
	if got1.Status != ClaimStatusSent || got1.TxID != "txid-reconciled-1" || got1.OpID != "opid-1" {
		t.Fatalf("unexpected mr-1 after reconcile: %+v", got1)
	}

	// Reconcile mr-2 -> failed.
	if err := store.ReconcileMarkFailed(ctx, "mr-2", "op vanished", "checked zallet", now+101); err != nil {
		t.Fatalf("ReconcileMarkFailed: %v", err)
	}
	got2, _ := store.GetClaim(ctx, "mr-2")
	if got2.Status != ClaimStatusFailed || got2.LastError != "op vanished" {
		t.Fatalf("unexpected mr-2 after reconcile: %+v", got2)
	}

	// Expired sending claim exp-1 can be reconciled -> sent.
	if err := store.ReconcileMarkSent(ctx, c3.ID, "txid-exp-1", "", "", c3.LeaseExpiresAt+1); err != nil {
		t.Fatalf("ReconcileMarkSent expired sending: %v", err)
	}

	// Verify claim_events recorded actor="cli:reconcile".
	events, err := store.GetClaimEvents(ctx, "mr-1")
	if err != nil {
		t.Fatalf("GetClaimEvents: %v", err)
	}
	lastEv := events[len(events)-1]
	if lastEv.Actor != "cli:reconcile" || lastEv.ToStatus != ClaimStatusSent {
		t.Fatalf("expected cli:reconcile sent event, got %+v", lastEv)
	}
}

func TestBackup_VacuumInto(t *testing.T) {
	store, dbPath := openTestStore(t)
	ctx := context.Background()
	now := int64(1_700_000_000)

	if err := store.UpsertNodeStatus(ctx, NodeStatus{
		ChainTipHeight:     3000100,
		WalletSyncedHeight: 3000100,
		TipTime:            now - 5,
		Synced:             true,
		SpendableZat:       500_000_000,
		ReadyNoteCount:     10,
		UpdatedAt:          now,
	}); err != nil {
		t.Fatalf("UpsertNodeStatus: %v", err)
	}

	_, err := store.EnqueueDirectClaim(ctx, DirectClaimParams{
		ID:                 "backup-claim-1",
		Address:            "tmBackupAddr",
		ReceiverType:       "p2pkh",
		ReceiverKey:        "rk-b1",
		ClaimIPKey:         "ip-b1",
		AmountZat:          10_000_000,
		CooldownSeconds:    86400,
		DailyCapZat:        1_000_000_000,
		IPv6PrefixDailyMax: 10,
		MaxPendingClaims:   50,
		Now:                now,
	})
	if err != nil {
		t.Fatalf("EnqueueDirectClaim: %v", err)
	}

	backupDir := t.TempDir()
	dest1 := filepath.Join(backupDir, "nested", "snapshot1.db")
	if err := store.Backup(ctx, dest1); err != nil {
		t.Fatalf("store.Backup: %v", err)
	}
	// Overwriting existing backup file must fail.
	if err := store.Backup(ctx, dest1); err == nil {
		t.Fatal("expected error when backup destination already exists")
	}

	// BackupDatabase on non-existent source must fail without creating empty DB.
	missingDB := filepath.Join(t.TempDir(), "does-not-exist.db")
	if err := BackupDatabase(ctx, missingDB, filepath.Join(backupDir, "bad.db")); err == nil {
		t.Fatal("expected BackupDatabase to fail on missing source")
	}

	dest2 := filepath.Join(backupDir, "snapshot2.db")
	if err := BackupDatabase(ctx, dbPath, dest2); err != nil {
		t.Fatalf("BackupDatabase: %v", err)
	}

	// Open snapshot independently and verify intact data.
	snapStore, err := OpenSQLite(ctx, dest1)
	if err != nil {
		t.Fatalf("OpenSQLite on backup snapshot: %v", err)
	}
	defer snapStore.Close()

	gotClaim, err := snapStore.GetClaim(ctx, "backup-claim-1")
	if err != nil {
		t.Fatalf("GetClaim from snapshot: %v", err)
	}
	if gotClaim.Address != "tmBackupAddr" || gotClaim.AmountZat != 10_000_000 {
		t.Fatalf("unexpected claim in snapshot: %+v", gotClaim)
	}
	gotStatus, err := snapStore.GetNodeStatus(ctx)
	if err != nil {
		t.Fatalf("GetNodeStatus from snapshot: %v", err)
	}
	if !gotStatus.Synced || gotStatus.ChainTipHeight != 3000100 {
		t.Fatalf("unexpected node_status in snapshot: %+v", gotStatus)
	}
}

func TestRequeueClaim_ClearsOpID(t *testing.T) {
	store, _ := openTestStore(t)
	ctx := context.Background()
	now := int64(1_700_000_000)

	_, err := store.EnqueueDirectClaim(ctx, DirectClaimParams{
		ID:                 "req-opid-1",
		Address:            "tmRequeueAddr",
		ReceiverType:       "p2pkh",
		ReceiverKey:        "rk-req-1",
		ClaimIPKey:         "ip-req-1",
		AmountZat:          10_000_000,
		CooldownSeconds:    86400,
		DailyCapZat:        1_000_000_000,
		IPv6PrefixDailyMax: 10,
		MaxPendingClaims:   50,
		Now:                now,
	})
	if err != nil {
		t.Fatalf("EnqueueDirectClaim: %v", err)
	}

	leased, err := store.AcquireNextClaim(ctx, "w1", 60, now+1)
	if err != nil || leased == nil {
		t.Fatalf("AcquireNextClaim: leased=%v err=%v", leased, err)
	}
	if err := store.RecordOpID(ctx, leased.Lease(), "opid-transient-fail", now+2); err != nil {
		t.Fatalf("RecordOpID: %v", err)
	}

	mid, err := store.GetClaim(ctx, "req-opid-1")
	if err != nil {
		t.Fatalf("GetClaim before requeue: %v", err)
	}
	if mid.OpID != "opid-transient-fail" {
		t.Fatalf("expected OpID to be recorded, got %q", mid.OpID)
	}

	if err := store.RequeueClaim(ctx, leased.Lease(), now+30, true, "transient insufficient funds", now+3); err != nil {
		t.Fatalf("RequeueClaim: %v", err)
	}

	got, err := store.GetClaim(ctx, "req-opid-1")
	if err != nil {
		t.Fatalf("GetClaim after requeue: %v", err)
	}
	if got.Status != ClaimStatusQueued {
		t.Fatalf("expected status queued, got %q", got.Status)
	}
	if got.OpID != "" {
		t.Fatalf("expected OpID to be cleared on requeue, got %q", got.OpID)
	}
	if got.AttemptCount != 1 || got.NextAttemptAt != now+30 {
		t.Fatalf("unexpected retry state after requeue: %+v", got)
	}
}
