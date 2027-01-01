package worker

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/taz-faucet/taz-faucet/internal/alerts"
	"github.com/taz-faucet/taz-faucet/internal/storage"
	"github.com/taz-faucet/taz-faucet/internal/wallet"
)

const defaultOpPollInterval = 2 * time.Second

// RecoverStaleSending acquires a dangling or expired sending claim and reconciles
// it safely against the wallet so subsequent queued claims are never blocked.
// Returns (true, nil) if a stale claim was resolved, (false, nil) if none existed.
func RecoverStaleSending(
	ctx context.Context,
	queue storage.WorkerClaimQueue,
	w wallet.WalletClient,
	notifier *alerts.Notifier,
	workerID string,
	leaseSeconds int64,
	now int64,
	startup bool,
) (bool, error) {
	return recoverStaleSending(
		ctx,
		queue,
		w,
		notifier,
		workerID,
		leaseSeconds,
		func() int64 { return now },
		startup,
		defaultOpPollInterval,
		0,
		slog.Default(),
	)
}

func recoverStaleSending(
	ctx context.Context,
	queue storage.WorkerClaimQueue,
	w wallet.WalletClient,
	notifier *alerts.Notifier,
	workerID string,
	leaseSeconds int64,
	nowFn func() int64,
	startup bool,
	opPollInterval time.Duration,
	leaseRenewInterval time.Duration,
	logger *slog.Logger,
) (bool, error) {
	if logger == nil {
		logger = slog.Default()
	}
	if opPollInterval <= 0 {
		opPollInterval = defaultOpPollInterval
	}

	claim, err := queue.AcquireExpiredSending(ctx, workerID, leaseSeconds, nowFn(), startup)
	if err != nil {
		return false, err
	}
	if claim == nil {
		return false, nil
	}

	lease := claim.Lease()

	// Case 1: Worker crashed before opid was persisted. Move to manual_review immediately
	// so idx_claims_one_sending is released and subsequent claims are unblocked.
	if claim.OpID == "" {
		reason := "crashed before opid persisted; manual reconciliation required"
		if err := queue.MarkManualReview(ctx, lease, reason, nowFn()); err != nil {
			return true, err
		}
		if notifier != nil {
			notifier.NotifyManualReview(ctx, claim.ID, reason)
		}
		return true, nil
	}

	// Case 2: opid is present; query wallet operation state (with lease renewal if still executing).
	opCtx, cancelOp, getStaleErr := startLeaseRenewer(ctx, queue, lease, leaseSeconds, leaseRenewInterval, nowFn, logger)
	defer cancelOp()

	for {
		st, err := w.GetOperationStatus(opCtx, claim.OpID)
		if err != nil {
			if staleErr := getStaleErr(); staleErr != nil {
				return true, staleErr
			}
			if errors.Is(err, wallet.ErrOperationNotFound) {
				reason := "wallet operation not found during recovery; manual reconciliation required"
				if mErr := queue.MarkManualReview(ctx, lease, reason, nowFn()); mErr != nil {
					return true, mErr
				}
				if notifier != nil {
					notifier.NotifyManualReview(ctx, claim.ID, reason)
				}
				return true, nil
			}
			return true, fmt.Errorf("query operation %s during recovery: %w", claim.OpID, err)
		}

		switch st.Status {
		case wallet.OpStatusQueued, wallet.OpStatusExecuting:
			if err := sleepWithContext(opCtx, opPollInterval); err != nil {
				if staleErr := getStaleErr(); staleErr != nil {
					return true, staleErr
				}
				return true, err
			}
			continue

		case wallet.OpStatusSuccess:
			if st.TxID != "" {
				if err := queue.MarkSent(ctx, lease, st.TxID, nowFn()); err != nil {
					return true, err
				}
				if _, resErr := w.GetOperationResult(ctx, claim.OpID); resErr != nil {
					logger.Warn("best-effort GetOperationResult failed after recovery MarkSent",
						"claimId", claim.ID, "opid", claim.OpID, "err", resErr)
				}
				return true, nil
			}
			reason := "wallet operation succeeded without txid; manual reconciliation required"
			if err := queue.MarkManualReview(ctx, lease, reason, nowFn()); err != nil {
				return true, err
			}
			if notifier != nil {
				notifier.NotifyManualReview(ctx, claim.ID, reason)
			}
			if _, resErr := w.GetOperationResult(ctx, claim.OpID); resErr != nil {
				logger.Warn("best-effort GetOperationResult failed after recovery MarkManualReview",
					"claimId", claim.ID, "opid", claim.OpID, "err", resErr)
			}
			return true, nil

		case wallet.OpStatusFailed:
			errMsg := strings.TrimSpace(st.Error)
			classified := wallet.ClassifyOperationError(errMsg)
			if errMsg != "" && wallet.IsPermanentRejection(classified) && !wallet.IsAmbiguousError(classified) {
				if err := queue.MarkFailed(ctx, lease, st.Error, nowFn()); err != nil {
					return true, err
				}
			} else {
				reason := errMsg
				if reason == "" {
					reason = "wallet operation failed with ambiguous error during recovery; manual reconciliation required"
				}
				if err := queue.MarkManualReview(ctx, lease, reason, nowFn()); err != nil {
					return true, err
				}
				if notifier != nil {
					notifier.NotifyManualReview(ctx, claim.ID, reason)
				}
			}
			if _, resErr := w.GetOperationResult(ctx, claim.OpID); resErr != nil {
				logger.Warn("best-effort GetOperationResult failed after recovery OpStatusFailed",
					"claimId", claim.ID, "opid", claim.OpID, "err", resErr)
			}
			return true, nil

		case wallet.OpStatusNotFound:
			reason := "wallet operation not found during recovery; manual reconciliation required"
			if err := queue.MarkManualReview(ctx, lease, reason, nowFn()); err != nil {
				return true, err
			}
			if notifier != nil {
				notifier.NotifyManualReview(ctx, claim.ID, reason)
			}
			return true, nil

		default:
			reason := fmt.Sprintf("unexpected operation status %q during recovery; manual reconciliation required", st.Status)
			if err := queue.MarkManualReview(ctx, lease, reason, nowFn()); err != nil {
				return true, err
			}
			if notifier != nil {
				notifier.NotifyManualReview(ctx, claim.ID, reason)
			}
			return true, nil
		}
	}
}
