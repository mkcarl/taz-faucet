package storage

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLeaseFencing_StaleWorkerRejected(t *testing.T) {
	store, _ := openTestStore(t)
	ctx := context.Background()
	now := int64(1_700_000_000)

	_, err := store.EnqueueDirectClaim(ctx, DirectClaimParams{
		ID:                 "fence-1",
		Address:            "tmFence1",
		ReceiverType:       "p2pkh",
		ReceiverKey:        "rk-f1",
		ClaimIPKey:         "ip-f1",
		AmountZat:          10_000_000,
		CooldownSeconds:    86400,
		DailyCapZat:        1_000_000_000,
		IPv6PrefixDailyMax: 10,
		MaxPendingClaims:   50,
		Now:                now,
	})
	if err != nil {
		t.Fatalf("enqueue: %v", err)
	}

	// Worker A acquires claim -> epoch=1.
	claimA, err := store.AcquireNextClaim(ctx, "worker-a", 30, now+1)
	if err != nil || claimA == nil {
		t.Fatalf("worker A acquire: claim=%v err=%v", claimA, err)
	}
	if claimA.LeaseEpoch != 1 || claimA.LeaseToken == "" || claimA.LeaseOwner != "worker-a" {
		t.Fatalf("unexpected initial lease: %+v", claimA)
	}
	leaseA := claimA.Lease()

	// Another AcquireNextClaim while A holds active lease -> ErrActiveSending.
	_, err = store.AcquireNextClaim(ctx, "worker-b", 30, now+2)
	if !errors.Is(err, ErrActiveSending) {
		t.Fatalf("expected ErrActiveSending, got %v", err)
	}

	// Non-startup AcquireExpiredSending before lease expires -> nil, nil.
	expEarly, err := store.AcquireExpiredSending(ctx, "worker-b", 30, now+10, false)
	if err != nil || expEarly != nil {
		t.Fatalf("expected nil before expiry, got claim=%v err=%v", expEarly, err)
	}

	// Lease expires at now+31; Worker B takes over -> epoch=2, new token.
	claimB, err := store.AcquireExpiredSending(ctx, "worker-b", 30, claimA.LeaseExpiresAt, false)
	if err != nil || claimB == nil {
		t.Fatalf("worker B acquire expired: claim=%v err=%v", claimB, err)
	}
	if claimB.LeaseEpoch != 2 || claimB.LeaseToken == claimA.LeaseToken || claimB.LeaseOwner != "worker-b" {
		t.Fatalf("unexpected takeover lease: %+v", claimB)
	}
	leaseB := claimB.Lease()

	// Worker A's stale lease (epoch=1, token=T1) MUST be rejected by every mutation.
	if err := store.ExtendLease(ctx, leaseA, 30, now+40); !errors.Is(err, ErrStaleLease) {
		t.Fatalf("stale ExtendLease: got %v", err)
	}
	if err := store.RecordOpID(ctx, leaseA, "opid-stale", now+40); !errors.Is(err, ErrStaleLease) {
		t.Fatalf("stale RecordOpID: got %v", err)
	}
	if err := store.RequeueClaim(ctx, leaseA, now+50, true, "stale", now+40); !errors.Is(err, ErrStaleLease) {
		t.Fatalf("stale RequeueClaim: got %v", err)
	}
	if err := store.MarkFailed(ctx, leaseA, "stale", now+40); !errors.Is(err, ErrStaleLease) {
		t.Fatalf("stale MarkFailed: got %v", err)
	}
	if err := store.MarkManualReview(ctx, leaseA, "stale", now+40); !errors.Is(err, ErrStaleLease) {
		t.Fatalf("stale MarkManualReview: got %v", err)
	}
	if err := store.MarkSent(ctx, leaseA, "txid-stale", now+40); !errors.Is(err, ErrStaleLease) {
		t.Fatalf("stale MarkSent: got %v", err)
	}

	// Worker B's current lease (epoch=2, token=T2) succeeds.
	if err := store.ExtendLease(ctx, leaseB, 30, now+41); err != nil {
		t.Fatalf("worker B ExtendLease: %v", err)
	}
	if err := store.RecordOpID(ctx, leaseB, "opid-valid", now+42); err != nil {
		t.Fatalf("worker B RecordOpID: %v", err)
	}
	if err := store.MarkSent(ctx, leaseB, "txid-valid", now+43); err != nil {
		t.Fatalf("worker B MarkSent: %v", err)
	}

	finalClaim, err := store.GetClaim(ctx, "fence-1")
	if err != nil {
		t.Fatalf("GetClaim: %v", err)
	}
	if finalClaim.Status != ClaimStatusSent || finalClaim.OpID != "opid-valid" || finalClaim.TxID != "txid-valid" {
		t.Fatalf("unexpected final claim: %+v", finalClaim)
	}
}

func TestAcquireExpiredSending_StartupMode(t *testing.T) {
	store, _ := openTestStore(t)
	ctx := context.Background()
	now := int64(1_700_000_000)

	_, err := store.EnqueueDirectClaim(ctx, DirectClaimParams{
		ID:                 "startup-1",
		Address:            "tmStart1",
		ReceiverType:       "p2pkh",
		ReceiverKey:        "rk-s1",
		ClaimIPKey:         "ip-s1",
		AmountZat:          10_000_000,
		CooldownSeconds:    86400,
		DailyCapZat:        1_000_000_000,
		IPv6PrefixDailyMax: 10,
		MaxPendingClaims:   50,
		Now:                now,
	})
	if err != nil {
		t.Fatalf("enqueue: %v", err)
	}

	c1, err := store.AcquireNextClaim(ctx, "old-proc", 60, now+1)
	if err != nil || c1 == nil {
		t.Fatalf("acquire: %v", err)
	}

	// Non-startup ignores unexpired lease.
	gotNonStartup, err := store.AcquireExpiredSending(ctx, "new-proc", 60, now+5, false)
	if err != nil || gotNonStartup != nil {
		t.Fatalf("expected nil for non-startup unexpired lease, got %v err=%v", gotNonStartup, err)
	}

	// Startup recovers unexpired sending row (monolith restart).
	gotStartup, err := store.AcquireExpiredSending(ctx, "new-proc", 60, now+5, true)
	if err != nil || gotStartup == nil {
		t.Fatalf("expected startup recovery, got claim=%v err=%v", gotStartup, err)
	}
	if gotStartup.LeaseEpoch != 2 || gotStartup.LeaseOwner != "new-proc" {
		t.Fatalf("unexpected startup recovered lease: %+v", gotStartup)
	}
}

func TestRemoteClaimQueue_HTTPIntegration(t *testing.T) {
	store, _ := openTestStore(t)
	ctx := context.Background()
	now := int64(1_700_000_000)

	const authToken = "0123456789abcdef0123456789abcdef"

	mux := http.NewServeMux()
	writeJSON := func(w http.ResponseWriter, status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	writeErr := func(w http.ResponseWriter, err error) {
		switch {
		case errors.Is(err, ErrStaleLease):
			writeJSON(w, http.StatusConflict, map[string]any{"error": map[string]any{"code": "stale_lease", "message": err.Error()}})
		case errors.Is(err, ErrActiveSending):
			writeJSON(w, http.StatusConflict, map[string]any{"error": map[string]any{"code": "active_sending", "message": err.Error()}})
		case errors.Is(err, ErrNotFound):
			writeJSON(w, http.StatusNotFound, map[string]any{"error": map[string]any{"code": "not_found", "message": err.Error()}})
		default:
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"code": "internal_error", "message": err.Error()}})
		}
	}
	withAuth := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer "+authToken {
				writeJSON(w, http.StatusUnauthorized, map[string]any{"error": map[string]any{"code": "unauthorized", "message": "unauthorized"}})
				return
			}
			h(w, r)
		}
	}

	mux.HandleFunc("/internal/v1/node-status", withAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			st, err := store.GetNodeStatus(r.Context())
			if err != nil {
				writeErr(w, err)
				return
			}
			writeJSON(w, http.StatusOK, st)
			return
		}
		var st NodeStatus
		if err := json.NewDecoder(r.Body).Decode(&st); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if err := store.UpsertNodeStatus(r.Context(), st); err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	}))
	mux.HandleFunc("/internal/v1/claims/has-pending", withAuth(func(w http.ResponseWriter, r *http.Request) {
		has, err := store.HasPendingOrSendingClaims(r.Context())
		if err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, InternalHasPendingResponse{HasPending: has})
	}))
	mux.HandleFunc("/internal/v1/claims/acquire", withAuth(func(w http.ResponseWriter, r *http.Request) {
		var req InternalAcquireRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		c, err := store.AcquireNextClaim(r.Context(), req.WorkerID, req.LeaseSeconds, req.Now)
		if err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, InternalAcquireResponse{Claim: c})
	}))
	mux.HandleFunc("/internal/v1/claims/acquire-expired", withAuth(func(w http.ResponseWriter, r *http.Request) {
		var req InternalAcquireRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		// Remote /internal/v1 strictly ignores startup=true per SPEC.md §8.3.
		c, err := store.AcquireExpiredSending(r.Context(), req.WorkerID, req.LeaseSeconds, req.Now, false)
		if err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, InternalAcquireResponse{Claim: c})
	}))
	mux.HandleFunc("/internal/v1/claims/extend-lease", withAuth(func(w http.ResponseWriter, r *http.Request) {
		var req InternalExtendLeaseRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if err := store.ExtendLease(r.Context(), req.Lease, req.LeaseSeconds, req.Now); err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	}))
	mux.HandleFunc("/internal/v1/claims/record-opid", withAuth(func(w http.ResponseWriter, r *http.Request) {
		var req InternalRecordOpIDRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if err := store.RecordOpID(r.Context(), req.Lease, req.OpID, req.Now); err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	}))
	mux.HandleFunc("/internal/v1/claims/mark-sent", withAuth(func(w http.ResponseWriter, r *http.Request) {
		var req InternalMarkSentRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if err := store.MarkSent(r.Context(), req.Lease, req.TxID, req.Now); err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	}))
	mux.HandleFunc("/internal/v1/claims/requeue", withAuth(func(w http.ResponseWriter, r *http.Request) {
		var req InternalRequeueRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if err := store.RequeueClaim(r.Context(), req.Lease, req.NextAttemptAt, req.IncrementAttempt, req.Reason, req.Now); err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	}))
	mux.HandleFunc("/internal/v1/claims/mark-failed", withAuth(func(w http.ResponseWriter, r *http.Request) {
		var req InternalMarkFailedRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if err := store.MarkFailed(r.Context(), req.Lease, req.Reason, req.Now); err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	}))
	mux.HandleFunc("/internal/v1/claims/mark-manual-review", withAuth(func(w http.ResponseWriter, r *http.Request) {
		var req InternalMarkManualReviewRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if err := store.MarkManualReview(r.Context(), req.Lease, req.Reason, req.Now); err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	}))

	srv := httptest.NewServer(mux)
	defer srv.Close()

	badQueue, err := NewRemoteClaimQueue(srv.URL, "wrong-token", srv.Client())
	if err != nil {
		t.Fatalf("NewRemoteClaimQueue bad: %v", err)
	}
	if _, err := badQueue.GetNodeStatus(ctx); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized, got %v", err)
	}

	rq, err := NewRemoteClaimQueue(srv.URL, authToken, srv.Client())
	if err != nil {
		t.Fatalf("NewRemoteClaimQueue: %v", err)
	}

	if err := rq.UpsertNodeStatus(ctx, NodeStatus{ChainTipHeight: 500, WalletSyncedHeight: 500, Synced: true, UpdatedAt: now}); err != nil {
		t.Fatalf("UpsertNodeStatus: %v", err)
	}
	ns, err := rq.GetNodeStatus(ctx)
	if err != nil || !ns.Synced || ns.ChainTipHeight != 500 {
		t.Fatalf("GetNodeStatus: ns=%+v err=%v", ns, err)
	}

	_, err = store.EnqueueDirectClaim(ctx, DirectClaimParams{
		ID:                 "remote-1",
		Address:            "tmRemote1",
		ReceiverType:       "p2pkh",
		ReceiverKey:        "rk-rem-1",
		ClaimIPKey:         "ip-rem-1",
		AmountZat:          10_000_000,
		CooldownSeconds:    86400,
		DailyCapZat:        1_000_000_000,
		IPv6PrefixDailyMax: 10,
		MaxPendingClaims:   50,
		Now:                now,
	})
	if err != nil {
		t.Fatalf("enqueue: %v", err)
	}

	has, err := rq.HasPendingOrSendingClaims(ctx)
	if err != nil || !has {
		t.Fatalf("HasPendingOrSendingClaims: has=%v err=%v", has, err)
	}

	c1, err := rq.AcquireNextClaim(ctx, "remote-w1", 20, now+1)
	if err != nil || c1 == nil {
		t.Fatalf("AcquireNextClaim: c=%v err=%v", c1, err)
	}
	staleLease := c1.Lease()

	// Second acquire returns ErrActiveSending.
	if _, err := rq.AcquireNextClaim(ctx, "remote-w2", 20, now+2); !errors.Is(err, ErrActiveSending) {
		t.Fatalf("expected ErrActiveSending, got %v", err)
	}

	// Expire lease and take over via remote AcquireExpiredSending.
	c2, err := rq.AcquireExpiredSending(ctx, "remote-w2", 20, c1.LeaseExpiresAt+1, true)
	if err != nil || c2 == nil {
		t.Fatalf("AcquireExpiredSending: c=%v err=%v", c2, err)
	}

	// Stale lease call returns ErrStaleLease.
	if err := rq.MarkSent(ctx, staleLease, "tx-stale", now+30); !errors.Is(err, ErrStaleLease) {
		t.Fatalf("expected ErrStaleLease, got %v", err)
	}

	// Valid lease requeues, re-acquires, records opid, and marks sent.
	if err := rq.ExtendLease(ctx, c2.Lease(), 20, now+25); err != nil {
		t.Fatalf("ExtendLease: %v", err)
	}
	if err := rq.RequeueClaim(ctx, c2.Lease(), now+26, true, "waiting", now+25); err != nil {
		t.Fatalf("RequeueClaim: %v", err)
	}
	c3, err := rq.AcquireNextClaim(ctx, "remote-w2", 20, now+27)
	if err != nil || c3 == nil {
		t.Fatalf("re-acquire: c=%v err=%v", c3, err)
	}
	if err := rq.RecordOpID(ctx, c3.Lease(), "opid-r3", now+28); err != nil {
		t.Fatalf("RecordOpID: %v", err)
	}
	if err := rq.MarkSent(ctx, c3.Lease(), "txid-r3", now+29); err != nil {
		t.Fatalf("MarkSent: %v", err)
	}

	got, err := store.GetClaim(ctx, "remote-1")
	if err != nil {
		t.Fatalf("GetClaim: %v", err)
	}
	if got.Status != ClaimStatusSent || got.TxID != "txid-r3" || got.AttemptCount != 1 {
		t.Fatalf("unexpected remote claim final state: %+v", got)
	}
	if !strings.HasPrefix(got.OpID, "opid-r3") {
		t.Fatalf("unexpected opid %q", got.OpID)
	}
}
