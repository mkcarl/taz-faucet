package worker

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/taz-faucet/taz-faucet/internal/config"
	"github.com/taz-faucet/taz-faucet/internal/storage"
	"github.com/taz-faucet/taz-faucet/internal/wallet"
)

const splitFeeBufferZat int64 = 50_000

// MaybeSplitNotes runs M1.5 automatic note splitting at the end of a poll cycle
// only when AUTO_SPLIT_NOTES is enabled, the node is synced, and there are no
// pending or sending claims.
func MaybeSplitNotes(
	ctx context.Context,
	cfg config.Config,
	queue storage.WorkerClaimQueue,
	w wallet.WalletClient,
	nodeStatus storage.NodeStatus,
	opPollInterval time.Duration,
	logger *slog.Logger,
) error {
	if !cfg.AutoSplitNotes || !nodeStatus.Synced {
		return nil
	}
	if logger == nil {
		logger = slog.Default()
	}
	if opPollInterval <= 0 {
		opPollInterval = defaultOpPollInterval
	}

	hasPending, err := queue.HasPendingOrSendingClaims(ctx)
	if err != nil {
		return fmt.Errorf("check pending claims before note split: %w", err)
	}
	if hasPending {
		return nil
	}

	noteSize := cfg.MaxClaimZat + wallet.DustThresholdZat
	walletInfo, err := w.GetWalletStatus(ctx, noteSize)
	if err != nil {
		return fmt.Errorf("get wallet status before note split: %w", err)
	}

	if walletInfo.ReadyNoteCount >= cfg.AutoSplitMinNotes {
		return nil
	}
	if walletInfo.SpendableZat <= splitFeeBufferZat || noteSize <= 0 {
		return nil
	}

	needed := cfg.AutoSplitTargetNotes - walletInfo.ReadyNoteCount
	affordable := int((walletInfo.SpendableZat - splitFeeBufferZat) / noteSize)
	splitCount := min(needed, affordable)
	if splitCount < 2 {
		return nil
	}

	opid, err := w.SplitNotes(ctx, noteSize, splitCount)
	if err != nil {
		return fmt.Errorf("split notes (%d x %d zat): %w", splitCount, noteSize, err)
	}

	for {
		st, err := w.GetOperationStatus(ctx, opid)
		if err != nil {
			return fmt.Errorf("poll note split operation %s: %w", opid, err)
		}
		switch st.Status {
		case wallet.OpStatusQueued, wallet.OpStatusExecuting:
			if err := sleepWithContext(ctx, opPollInterval); err != nil {
				return err
			}
		case wallet.OpStatusSuccess:
			if _, resErr := w.GetOperationResult(ctx, opid); resErr != nil {
				logger.Warn("best-effort GetOperationResult failed after note split", "opid", opid, "err", resErr)
			}
			return nil
		case wallet.OpStatusFailed:
			_, _ = w.GetOperationResult(ctx, opid)
			return fmt.Errorf("note split operation %s failed: %s", opid, st.Error)
		case wallet.OpStatusNotFound:
			return fmt.Errorf("note split operation %s not found", opid)
		default:
			return fmt.Errorf("note split operation %s unexpected status %q", opid, st.Status)
		}
	}
}
