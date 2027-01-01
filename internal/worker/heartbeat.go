package worker

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/taz-faucet/taz-faucet/internal/alerts"
	"github.com/taz-faucet/taz-faucet/internal/config"
	"github.com/taz-faucet/taz-faucet/internal/storage"
	"github.com/taz-faucet/taz-faucet/internal/wallet"
)

// HeartbeatOption configures a Heartbeat runner.
type HeartbeatOption func(*Heartbeat)

// WithHeartbeatPollInterval overrides the polling interval (default WORKER_POLL_INTERVAL_SECONDS).
func WithHeartbeatPollInterval(d time.Duration) HeartbeatOption {
	return func(h *Heartbeat) {
		if d > 0 {
			h.pollInterval = d
		}
	}
}

// WithHeartbeatClock overrides the Unix second clock used for tip-age and updated_at calculations.
func WithHeartbeatClock(fn func() int64) HeartbeatOption {
	return func(h *Heartbeat) {
		if fn != nil {
			h.nowFn = fn
		}
	}
}

// WithHeartbeatLogger overrides the structured logger used by Heartbeat.
func WithHeartbeatLogger(l *slog.Logger) HeartbeatOption {
	return func(h *Heartbeat) {
		if l != nil {
			h.logger = l
		}
	}
}

// Heartbeat periodically queries node and wallet status, updates node_status,
// and emits low-balance / recovery notifications.
type Heartbeat struct {
	cfg          config.Config
	queue        storage.WorkerClaimQueue
	wallet       wallet.WalletClient
	notifier     *alerts.Notifier
	pollInterval time.Duration
	nowFn        func() int64
	logger       *slog.Logger
}

// NewHeartbeat constructs an independent Heartbeat runner.
func NewHeartbeat(
	cfg config.Config,
	queue storage.WorkerClaimQueue,
	w wallet.WalletClient,
	notifier *alerts.Notifier,
	opts ...HeartbeatOption,
) *Heartbeat {
	interval := time.Duration(cfg.WorkerPollIntervalSeconds) * time.Second
	if interval <= 0 {
		interval = 15 * time.Second
	}
	h := &Heartbeat{
		cfg:          cfg,
		queue:        queue,
		wallet:       w,
		notifier:     notifier,
		pollInterval: interval,
		nowFn:        func() int64 { return time.Now().Unix() },
		logger:       slog.Default(),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(h)
		}
	}
	return h
}

// Run executes an immediate heartbeat check and then polls on pollInterval until ctx is canceled.
func (h *Heartbeat) Run(ctx context.Context) error {
	if _, err := h.RunOnce(ctx); err != nil && ctx.Err() == nil {
		h.logger.Warn("initial heartbeat failed", "err", err)
	}

	ticker := time.NewTicker(h.pollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			if _, err := h.RunOnce(ctx); err != nil && ctx.Err() == nil {
				h.logger.Warn("heartbeat poll failed", "err", err)
			}
		}
	}
}

// RunOnce queries node & wallet status, computes sync state, persists node_status,
// and evaluates low-balance alert thresholds.
func (h *Heartbeat) RunOnce(ctx context.Context) (storage.NodeStatus, error) {
	nodeInfo, nodeErr := h.wallet.GetNodeStatus(ctx)
	minNoteZat := h.cfg.MaxClaimZat + wallet.DustThresholdZat
	walletInfo, walletErr := h.wallet.GetWalletStatus(ctx, minNoteZat)

	now := h.nowFn()
	maxTipAgeSec := h.cfg.MaxTipAgeMinutes * 60
	synced := nodeErr == nil &&
		walletErr == nil &&
		walletInfo.SyncedHeight >= nodeInfo.ChainTipHeight-2 &&
		(now-nodeInfo.TipTimeUnix) <= maxTipAgeSec

	var errs []string
	if nodeErr != nil {
		errs = append(errs, fmt.Sprintf("node: %v", nodeErr))
	}
	if walletErr != nil {
		errs = append(errs, fmt.Sprintf("wallet: %v", walletErr))
	}

	st := storage.NodeStatus{
		ChainTipHeight:     nodeInfo.ChainTipHeight,
		WalletSyncedHeight: walletInfo.SyncedHeight,
		TipTime:            nodeInfo.TipTimeUnix,
		Synced:             synced,
		SpendableZat:       walletInfo.SpendableZat,
		UnconfirmedZat:     walletInfo.UnconfirmedZat,
		ReadyNoteCount:     walletInfo.ReadyNoteCount,
		LastError:          strings.Join(errs, "; "),
		UpdatedAt:          now,
	}

	if err := h.queue.UpsertNodeStatus(ctx, st); err != nil {
		return st, fmt.Errorf("upsert node status: %w", err)
	}

	if walletErr == nil && h.cfg.HotWalletLowAlertZat > 0 && h.notifier != nil {
		if walletInfo.SpendableZat < h.cfg.HotWalletLowAlertZat {
			h.notifier.NotifyLowBalance(ctx, walletInfo.SpendableZat, h.cfg.HotWalletLowAlertZat)
		} else {
			h.notifier.NotifyBalanceRecovered()
		}
	}

	return st, nil
}
