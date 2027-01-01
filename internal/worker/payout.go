package worker

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/taz-faucet/taz-faucet/internal/alerts"
	"github.com/taz-faucet/taz-faucet/internal/config"
	"github.com/taz-faucet/taz-faucet/internal/storage"
	"github.com/taz-faucet/taz-faucet/internal/wallet"
	"github.com/taz-faucet/taz-faucet/internal/zcash"
)

const wakeupBufferCap = 16

// WorkerOption configures a Worker instance.
type WorkerOption func(*Worker)

// WithPollInterval overrides the fallback poll interval (default WORKER_POLL_INTERVAL_SECONDS).
func WithPollInterval(d time.Duration) WorkerOption {
	return func(w *Worker) {
		if d > 0 {
			w.pollInterval = d
		}
	}
}

// WithOpPollInterval overrides the wallet operation status polling interval (default 2s).
func WithOpPollInterval(d time.Duration) WorkerOption {
	return func(w *Worker) {
		if d > 0 {
			w.opPollInterval = d
		}
	}
}

// WithLeaseRenewInterval overrides the background lease extension interval (default max(1, leaseSeconds/3)s).
func WithLeaseRenewInterval(d time.Duration) WorkerOption {
	return func(w *Worker) {
		if d > 0 {
			w.leaseRenewInterval = d
		}
	}
}

// WithClock overrides the Unix timestamp source used by Worker.
func WithClock(fn func() int64) WorkerOption {
	return func(w *Worker) {
		if fn != nil {
			w.nowFn = fn
		}
	}
}

// WithLogger overrides the structured logger used by Worker.
func WithLogger(l *slog.Logger) WorkerOption {
	return func(w *Worker) {
		if l != nil {
			w.logger = l
		}
	}
}

// Worker sequentially processes queued faucet claims with lease fencing,
// crash recovery, and idle auto note splitting.
type Worker struct {
	cfg                config.Config
	queue              storage.WorkerClaimQueue
	wallet             wallet.WalletClient
	notifier           *alerts.Notifier
	workerID           string
	wakeup             chan struct{}
	pollInterval       time.Duration
	opPollInterval     time.Duration
	leaseRenewInterval time.Duration
	nowFn              func() int64
	logger             *slog.Logger
}

// NewWorker constructs a Worker.
func NewWorker(
	cfg config.Config,
	queue storage.WorkerClaimQueue,
	walletClient wallet.WalletClient,
	notifier *alerts.Notifier,
	workerID string,
	opts ...WorkerOption,
) *Worker {
	if workerID == "" {
		workerID = "worker-1"
	}
	pollInterval := time.Duration(cfg.WorkerPollIntervalSeconds) * time.Second
	if pollInterval <= 0 {
		pollInterval = 15 * time.Second
	}
	w := &Worker{
		cfg:            cfg,
		queue:          queue,
		wallet:         walletClient,
		notifier:       notifier,
		workerID:       workerID,
		wakeup:         make(chan struct{}, wakeupBufferCap),
		pollInterval:   pollInterval,
		opPollInterval: defaultOpPollInterval,
		nowFn:          func() int64 { return time.Now().Unix() },
		logger:         slog.Default(),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(w)
		}
	}
	return w
}

// Notify performs a non-blocking send to wake the worker immediately.
func (w *Worker) Notify() {
	if w == nil || w.wakeup == nil {
		return
	}
	select {
	case w.wakeup <- struct{}{}:
	default:
	}
}

// Run performs startup recovery and then processes claims on wakeup notifications
// and ticker intervals until ctx is canceled.
func (w *Worker) Run(ctx context.Context) error {
	for {
		recovered, err := w.recoverStaleSending(ctx, true)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			w.logger.Warn("startup recovery failed", "err", err)
			break
		}
		if !recovered {
			break
		}
	}

	w.drainQueue(ctx)

	ticker := time.NewTicker(w.pollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-w.wakeup:
			w.drainQueue(ctx)
		case <-ticker.C:
			w.drainQueue(ctx)
		}
	}
}

func (w *Worker) drainQueue(ctx context.Context) {
	for {
		if ctx.Err() != nil {
			return
		}
		didWork, err := w.processOnce(ctx)
		if err != nil {
			if ctx.Err() == nil {
				w.logger.Warn("worker poll cycle failed", "err", err)
			}
			return
		}
		if !didWork {
			return
		}
	}
}

// ProcessOnce runs a single worker poll cycle (recovery if active sending lease expired,
// acquiring and sending one queued claim, or auto-splitting notes when idle).
func (w *Worker) ProcessOnce(ctx context.Context) error {
	_, err := w.processOnce(ctx)
	return err
}

func (w *Worker) processOnce(ctx context.Context) (bool, error) {
	nodeStatus, err := w.queue.GetNodeStatus(ctx)
	if errors.Is(err, storage.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !nodeStatus.Synced {
		return false, nil
	}

	claim, err := w.queue.AcquireNextClaim(ctx, w.workerID, w.cfg.WorkerLeaseSeconds, w.nowFn())
	if errors.Is(err, storage.ErrActiveSending) {
		recovered, recErr := w.recoverStaleSending(ctx, false)
		return recovered, recErr
	}
	if err != nil {
		return false, err
	}

	if claim == nil {
		if err := MaybeSplitNotes(ctx, w.cfg, w.queue, w.wallet, nodeStatus, w.opPollInterval, w.logger); err != nil {
			return false, err
		}
		return false, nil
	}

	requeuedForLater, err := w.executeClaim(ctx, *claim)
	if err != nil {
		return false, err
	}
	if requeuedForLater {
		return false, nil
	}
	return true, nil
}

func (w *Worker) recoverStaleSending(ctx context.Context, startup bool) (bool, error) {
	return recoverStaleSending(
		ctx,
		w.queue,
		w.wallet,
		w.notifier,
		w.workerID,
		w.cfg.WorkerLeaseSeconds,
		w.nowFn,
		startup,
		w.opPollInterval,
		w.leaseRenewInterval,
		w.logger,
	)
}

// executeClaim processes a leased sending claim. It returns (true, nil) if the claim
// was requeued with a future next_attempt_at so drainQueue does not busy-spin.
func (w *Worker) executeClaim(ctx context.Context, claim storage.Claim) (bool, error) {
	lease := claim.Lease()
	opCtx, cancelOp, getStaleErr := startLeaseRenewer(
		ctx,
		w.queue,
		lease,
		w.cfg.WorkerLeaseSeconds,
		w.leaseRenewInterval,
		w.nowFn,
		w.logger,
	)
	defer cancelOp()

	// 1. Validate address with wallet RPC before sending.
	valRes, err := w.wallet.ValidateAddress(opCtx, claim.Address)
	if err != nil {
		if staleErr := getStaleErr(); staleErr != nil {
			return false, staleErr
		}
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		if rErr := w.queue.RequeueClaim(
			ctx,
			lease,
			w.nowFn()+30,
			false,
			fmt.Sprintf("temporary address validation error: %v", err),
			w.nowFn(),
		); rErr != nil {
			return false, rErr
		}
		return true, nil
	}
	if !valRes.Valid {
		if err := w.queue.MarkFailed(ctx, lease, "address rejected by z_validateaddress", w.nowFn()); err != nil {
			return false, err
		}
		return false, nil
	}

	// 2. Pre-send spendable balance check (claim amount + ZIP-317 fee buffer).
	minNoteZat := w.cfg.MaxClaimZat + wallet.DustThresholdZat
	bal, err := w.wallet.GetWalletStatus(opCtx, minNoteZat)
	if err != nil {
		if staleErr := getStaleErr(); staleErr != nil {
			return false, staleErr
		}
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		if rErr := w.queue.RequeueClaim(
			ctx,
			lease,
			w.nowFn()+30,
			false,
			fmt.Sprintf("temporary wallet status error: %v", err),
			w.nowFn(),
		); rErr != nil {
			return false, rErr
		}
		return true, nil
	}

	required := claim.AmountZat + wallet.DustThresholdZat
	if bal.SpendableZat < required {
		if bal.SpendableZat+bal.UnconfirmedZat >= required {
			if err := w.queue.RequeueClaim(
				ctx,
				lease,
				w.nowFn()+30,
				false,
				"waiting for unconfirmed change",
				w.nowFn(),
			); err != nil {
				return false, err
			}
			return true, nil
		}

		backoff := min(int64(300), int64(60)*(claim.AttemptCount+1))
		if err := w.queue.RequeueClaim(
			ctx,
			lease,
			w.nowFn()+backoff,
			true,
			"transient insufficient spendable funds",
			w.nowFn(),
		); err != nil {
			return false, err
		}
		if w.notifier != nil && w.cfg.HotWalletLowAlertZat > 0 {
			w.notifier.NotifyLowBalance(ctx, bal.SpendableZat, w.cfg.HotWalletLowAlertZat)
		}
		return true, nil
	}

	// 3. Submit payout transaction via z_sendmany.
	memoHex := ""
	if claim.ReceiverType == string(zcash.ReceiverOrchard) || claim.ReceiverType == string(zcash.ReceiverSapling) {
		memoHex = w.cfg.ShieldedMemoHex
	}

	opid, err := w.wallet.SendClaim(opCtx, wallet.SendClaimRequest{
		Address:      claim.Address,
		ReceiverType: zcash.ReceiverType(claim.ReceiverType),
		AmountZat:    claim.AmountZat,
		MemoHex:      memoHex,
	})
	if err != nil {
		if staleErr := getStaleErr(); staleErr != nil {
			return false, staleErr
		}
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		if wallet.IsTransientInsufficientFunds(err) {
			backoff := min(int64(300), int64(60)*(claim.AttemptCount+1))
			if rErr := w.queue.RequeueClaim(ctx, lease, w.nowFn()+backoff, true, err.Error(), w.nowFn()); rErr != nil {
				return false, rErr
			}
			return true, nil
		}
		if wallet.IsPermanentRejection(err) {
			if fErr := w.queue.MarkFailed(ctx, lease, err.Error(), w.nowFn()); fErr != nil {
				return false, fErr
			}
			return false, nil
		}
		// Ambiguous RPC/transport error: z_sendmany may have queued an opid.
		if mErr := w.queue.MarkManualReview(ctx, lease, err.Error(), w.nowFn()); mErr != nil {
			return false, mErr
		}
		if w.notifier != nil {
			w.notifier.NotifyManualReview(ctx, claim.ID, err.Error())
		}
		return false, nil
	}

	// Persist opid immediately so crash recovery can reconcile even if polling is interrupted.
	if err := w.queue.RecordOpID(opCtx, lease, opid, w.nowFn()); err != nil {
		return false, err
	}

	// 4. Non-destructive polling: GetOperationStatus -> durable MarkSent/MarkFailed -> best-effort GetOperationResult.
	for {
		st, err := w.wallet.GetOperationStatus(opCtx, opid)
		if err != nil {
			if staleErr := getStaleErr(); staleErr != nil {
				return false, staleErr
			}
			if ctx.Err() != nil {
				return false, ctx.Err()
			}
			if errors.Is(err, wallet.ErrOperationNotFound) {
				reason := "wallet operation not found"
				if mErr := w.queue.MarkManualReview(ctx, lease, reason, w.nowFn()); mErr != nil {
					return false, mErr
				}
				if w.notifier != nil {
					w.notifier.NotifyManualReview(ctx, claim.ID, reason)
				}
				return false, nil
			}
			return false, err
		}

		switch st.Status {
		case wallet.OpStatusQueued, wallet.OpStatusExecuting:
			if err := sleepWithContext(opCtx, w.opPollInterval); err != nil {
				if staleErr := getStaleErr(); staleErr != nil {
					return false, staleErr
				}
				return false, err
			}

		case wallet.OpStatusSuccess:
			if st.TxID == "" {
				reason := "wallet operation succeeded without txid"
				if mErr := w.queue.MarkManualReview(ctx, lease, reason, w.nowFn()); mErr != nil {
					return false, mErr
				}
				if w.notifier != nil {
					w.notifier.NotifyManualReview(ctx, claim.ID, reason)
				}
				_, _ = w.wallet.GetOperationResult(ctx, opid)
				return false, nil
			}
			if err := w.queue.MarkSent(ctx, lease, st.TxID, w.nowFn()); err != nil {
				return false, err
			}
			if _, resErr := w.wallet.GetOperationResult(ctx, opid); resErr != nil {
				w.logger.Warn("best-effort GetOperationResult failed after MarkSent",
					"claimId", claim.ID, "opid", opid, "err", resErr)
			}
			return false, nil

		case wallet.OpStatusFailed:
			classified := wallet.ClassifyOperationError(st.Error)
			if wallet.IsTransientInsufficientFunds(classified) {
				backoff := min(int64(300), int64(60)*(claim.AttemptCount+1))
				if err := w.queue.RequeueClaim(ctx, lease, w.nowFn()+backoff, true, st.Error, w.nowFn()); err != nil {
					return false, err
				}
				_, _ = w.wallet.GetOperationResult(ctx, opid)
				return true, nil
			}
			reason := st.Error
			if reason == "" {
				reason = "wallet operation failed"
			}
			if err := w.queue.MarkFailed(ctx, lease, reason, w.nowFn()); err != nil {
				return false, err
			}
			if _, resErr := w.wallet.GetOperationResult(ctx, opid); resErr != nil {
				w.logger.Warn("best-effort GetOperationResult failed after MarkFailed",
					"claimId", claim.ID, "opid", opid, "err", resErr)
			}
			return false, nil

		case wallet.OpStatusNotFound:
			reason := "wallet operation not found"
			if err := w.queue.MarkManualReview(ctx, lease, reason, w.nowFn()); err != nil {
				return false, err
			}
			if w.notifier != nil {
				w.notifier.NotifyManualReview(ctx, claim.ID, reason)
			}
			return false, nil

		default:
			reason := fmt.Sprintf("unexpected operation status %q", st.Status)
			if err := w.queue.MarkManualReview(ctx, lease, reason, w.nowFn()); err != nil {
				return false, err
			}
			if w.notifier != nil {
				w.notifier.NotifyManualReview(ctx, claim.ID, reason)
			}
			return false, nil
		}
	}
}

// startLeaseRenewer launches a background goroutine renewing lease every max(1, leaseSeconds/3)s
// (or renewOverride when > 0). If ExtendLease returns ErrStaleLease, opCtx is canceled immediately.
// The returned cancel function stops the goroutine and waits for it to exit cleanly.
func startLeaseRenewer(
	parent context.Context,
	queue storage.WorkerClaimQueue,
	lease storage.LeaseRef,
	leaseSeconds int64,
	renewOverride time.Duration,
	nowFn func() int64,
	logger *slog.Logger,
) (opCtx context.Context, cancel func(), getStaleErr func() error) {
	opCtx, cancelOp := context.WithCancel(parent)

	renewInterval := renewOverride
	if renewInterval <= 0 {
		renewInterval = time.Duration(max(int64(1), leaseSeconds/3)) * time.Second
	}

	var mu sync.Mutex
	var staleErr error

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(renewInterval)
		defer ticker.Stop()

		for {
			select {
			case <-opCtx.Done():
				return
			case <-ticker.C:
				err := queue.ExtendLease(opCtx, lease, leaseSeconds, nowFn())
				if err == nil {
					continue
				}
				if errors.Is(err, storage.ErrStaleLease) {
					mu.Lock()
					staleErr = err
					mu.Unlock()
					cancelOp()
					return
				}
				if opCtx.Err() == nil && logger != nil {
					logger.Warn("lease extension failed", "claimId", lease.ClaimID, "err", err)
				}
			}
		}
	}()

	cancel = func() {
		cancelOp()
		wg.Wait()
	}
	getStaleErr = func() error {
		mu.Lock()
		defer mu.Unlock()
		return staleErr
	}
	return opCtx, cancel, getStaleErr
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
