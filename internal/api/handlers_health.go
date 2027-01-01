package api

import (
	"net/http"

	"github.com/taz-faucet/taz-faucet/internal/config"
	"github.com/taz-faucet/taz-faucet/internal/pow"
)

func (s *server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, HealthResponse{Status: "ok"})
}

func (s *server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	now := s.clock()
	maxAge := max(int64(60), 3*s.cfg.WorkerPollIntervalSeconds)

	st, err := s.queue.GetNodeStatus(r.Context())
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, ReadyResponse{
			Status: "not_ready",
			Synced: false,
			Reason: "node status unavailable",
		})
		return
	}

	if st.UpdatedAt <= 0 {
		writeJSON(w, http.StatusServiceUnavailable, ReadyResponse{
			Status: "not_ready",
			Synced: false,
			Reason: "node status not yet initialized",
		})
		return
	}

	if now-st.UpdatedAt > maxAge {
		writeJSON(w, http.StatusServiceUnavailable, ReadyResponse{
			Status: "not_ready",
			Synced: false,
			Reason: "node status stale",
		})
		return
	}

	if !st.Synced {
		reason := st.LastError
		if reason == "" {
			reason = "node not synced"
		}
		writeJSON(w, http.StatusServiceUnavailable, ReadyResponse{
			Status: "not_ready",
			Synced: false,
			Reason: reason,
		})
		return
	}

	writeJSON(w, http.StatusOK, ReadyResponse{
		Status: "ready",
		Synced: true,
	})
}

func (s *server) handleStats(w http.ResponseWriter, r *http.Request) {
	now := s.clock()
	snap, err := s.queue.GetStatsSnapshot(r.Context(), now, s.cfg.DailyCapZat)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	nodeSt, nodeErr := s.queue.GetNodeStatus(r.Context())
	maxAge := max(int64(60), 3*s.cfg.WorkerPollIntervalSeconds)
	synced := nodeErr == nil && nodeSt.Synced && nodeSt.UpdatedAt > 0 && (now-nodeSt.UpdatedAt) <= maxAge

	resp := StatsResponse{
		PoWEnabled:           s.cfg.PoWEnabled,
		PoWAlgorithm:         s.cfg.PoWAlgorithm,
		TurnstileEnabled:     !s.cfg.TurnstileDisabled,
		TurnstileSiteKey:     s.cfg.TurnstileSiteKey,
		ReturnAddress:        s.cfg.ReturnAddress,
		FixedClaimTaz:        config.FormatZatAsTAZ(s.cfg.FixedClaimZat),
		MaxClaimTaz:          config.FormatZatAsTAZ(s.cfg.MaxClaimZat),
		MinPayoutTaz:         config.FormatZatAsTAZ(s.cfg.MinPayoutZat),
		DailyCapTaz:          config.FormatZatAsTAZ(s.cfg.DailyCapZat),
		RemainingDailyCapTaz: config.FormatZatAsTAZ(snap.RemainingDailyCapZat),
		ShareRewardZat:       s.cfg.ShareRewardZat,
		MaxShares:            pow.MaxShares(s.cfg.MaxClaimZat, s.cfg.ShareRewardZat),
		BaseShareWork:        s.cfg.BaseShareWork,
		MinMaxClaimSeconds:   s.cfg.MinMaxClaimSeconds,
		ClaimCooldownSeconds: s.cfg.ClaimCooldownSeconds,
		QueuedClaims:         snap.PendingClaims,
		MaxPendingClaims:     s.cfg.MaxPendingClaims,
		Synced:               synced,
		SpendableTaz:         config.FormatZatAsTAZ(nodeSt.SpendableZat),
		ReadyNoteCount:       nodeSt.ReadyNoteCount,
		ChainTipHeight:       nodeSt.ChainTipHeight,
		WalletSyncedHeight:   nodeSt.WalletSyncedHeight,
	}

	writeJSON(w, http.StatusOK, resp)
}
