package api

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/taz-faucet/taz-faucet/internal/pow"
	"github.com/taz-faucet/taz-faucet/internal/security"
	"github.com/taz-faucet/taz-faucet/internal/storage"
)

// HealthResponse is returned by GET /healthz.
type HealthResponse struct {
	Status string `json:"status"`
}

// ReadyResponse is returned by GET /readyz.
type ReadyResponse struct {
	Status string `json:"status"`
	Synced bool   `json:"synced"`
	Reason string `json:"reason,omitempty"`
}

// StatsResponse is returned by GET /api/stats.
type StatsResponse struct {
	PoWEnabled           bool   `json:"powEnabled"`
	PoWAlgorithm         string `json:"powAlgorithm"`
	TurnstileEnabled     bool   `json:"turnstileEnabled"`
	TurnstileSiteKey     string `json:"turnstileSiteKey"`
	ReturnAddress        string `json:"returnAddress"`
	FixedClaimTaz        string `json:"fixedClaimTaz"`
	MaxClaimTaz          string `json:"maxClaimTaz"`
	MinPayoutTaz         string `json:"minPayoutTaz"`
	DailyCapTaz          string `json:"dailyCapTaz"`
	RemainingDailyCapTaz string `json:"remainingDailyCapTaz"`
	ShareRewardZat       int64  `json:"shareRewardZat"`
	MaxShares            int64  `json:"maxShares"`
	BaseShareWork        uint64 `json:"baseShareWork"`
	MinMaxClaimSeconds   int64  `json:"minMaxClaimSeconds"`
	ClaimCooldownSeconds int64  `json:"claimCooldownSeconds"`
	QueuedClaims         int64  `json:"queuedClaims"`
	MaxPendingClaims     int64  `json:"maxPendingClaims"`
	Synced               bool   `json:"synced"`
	SpendableTaz         string `json:"spendableTaz"`
	ReadyNoteCount       int    `json:"readyNoteCount"`
	ChainTipHeight       int64  `json:"chainTipHeight"`
	WalletSyncedHeight   int64  `json:"walletSyncedHeight"`
}

// ClaimCreateResponse is returned by POST /api/claim.
type ClaimCreateResponse struct {
	ClaimID   string `json:"claimId"`
	Status    string `json:"status"`
	AmountZat int64  `json:"amountZat"`
	AmountTaz string `json:"amountTaz"`
}

// ClaimStatusResponse is returned by GET /api/claim/:id.
type ClaimStatusResponse struct {
	ClaimID     string `json:"claimId"`
	Status      string `json:"status"`
	AmountZat   int64  `json:"amountZat"`
	AmountTaz   string `json:"amountTaz"`
	TxID        string `json:"txid"`
	LastError   string `json:"lastError"`
	CreatedAt   int64  `json:"createdAt"`
	CompletedAt int64  `json:"completedAt"`
}

// SessionStartResponse is returned by POST /api/session/start.
type SessionStartResponse struct {
	SessionID          string `json:"sessionId"`
	SessionToken       string `json:"sessionToken"`
	PoWAlgorithm       string `json:"powAlgorithm"`
	ChallengeHex       string `json:"challengeHex"`
	Work               uint64 `json:"work"`
	ShareRewardZat     int64  `json:"shareRewardZat"`
	MaxPayoutZat       int64  `json:"maxPayoutZat"`
	MinPayoutZat       int64  `json:"minPayoutZat"`
	MinMaxClaimSeconds int64  `json:"minMaxClaimSeconds"`
	ExpiresAt          int64  `json:"expiresAt"`
}

// SessionStateResponse is returned by GET /api/session/:id.
type SessionStateResponse struct {
	SessionID          string `json:"sessionId"`
	Status             string `json:"status"`
	PoWAlgorithm       string `json:"powAlgorithm"`
	ChallengeHex       string `json:"challengeHex"`
	Work               uint64 `json:"work"`
	AcceptedShares     int64  `json:"acceptedShares"`
	AccumulatedZat     int64  `json:"accumulatedZat"`
	MaxPayoutZat       int64  `json:"maxPayoutZat"`
	MinPayoutZat       int64  `json:"minPayoutZat"`
	MinMaxClaimSeconds int64  `json:"minMaxClaimSeconds"`
	CreatedAt          int64  `json:"createdAt"`
	ExpiresAt          int64  `json:"expiresAt"`
	ClaimID            string `json:"claimId"`
}

// ShareSubmitResponse is returned by POST /api/session/:id/share.
type ShareSubmitResponse struct {
	Accepted         bool   `json:"accepted"`
	AcceptedShares   int64  `json:"acceptedShares"`
	AccumulatedZat   int64  `json:"accumulatedZat"`
	NextChallengeHex string `json:"nextChallengeHex"`
	NextWork         uint64 `json:"nextWork"`
	MaxPayoutZat     int64  `json:"maxPayoutZat"`
	ExpiresAt        int64  `json:"expiresAt"`
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeDomainError(w http.ResponseWriter, err error) {
	retryAfter := storage.RetryAfter(err)

	switch {
	case errors.Is(err, security.ErrProxyUntrusted):
		security.WriteError(w, http.StatusForbidden, "proxy_untrusted", "Request did not arrive from a trusted proxy.", 0)
	case errors.Is(err, security.ErrInvalidClientIP):
		security.WriteError(w, http.StatusBadRequest, "invalid_client_ip", "Missing or invalid client IP header.", 0)
	case errors.Is(err, security.ErrTurnstileRequired):
		security.WriteError(w, http.StatusBadRequest, "turnstile_required", "Turnstile verification token is required.", 0)
	case errors.Is(err, security.ErrTurnstileFailed):
		security.WriteError(w, http.StatusForbidden, "turnstile_failed", "Turnstile verification failed.", 0)

	case errors.Is(err, storage.ErrNotFound):
		security.WriteError(w, http.StatusNotFound, "not_found", "Requested resource was not found.", 0)
	case errors.Is(err, storage.ErrUnauthorized):
		security.WriteError(w, http.StatusUnauthorized, "unauthorized", "Authentication required or invalid credentials.", 0)
	case errors.Is(err, storage.ErrStaleLease):
		security.WriteError(w, http.StatusConflict, "stale_lease", "Worker lease is stale or has been superseded.", 0)
	case errors.Is(err, storage.ErrActiveSending):
		security.WriteError(w, http.StatusConflict, "active_sending", "Another claim is already actively sending.", 0)
	case errors.Is(err, storage.ErrInvalidTransition):
		security.WriteError(w, http.StatusConflict, "invalid_transition", "Invalid state transition for claim.", 0)
	case errors.Is(err, storage.ErrSessionConflict):
		security.WriteError(w, http.StatusConflict, "session_conflict", "An active PoW session or pending claim conflicts with this request.", 0)
	case errors.Is(err, storage.ErrReplayShare):
		security.WriteError(w, http.StatusConflict, "duplicate_share", "Proof-of-work share has already been submitted.", 0)
	case errors.Is(err, storage.ErrMaxPayoutReached):
		security.WriteError(w, http.StatusConflict, "max_payout_reached", "Maximum share count or payout for this session has been reached.", 0)
	case errors.Is(err, storage.ErrSessionExpired):
		security.WriteError(w, http.StatusGone, "session_expired", "PoW session has expired.", 0)

	case errors.Is(err, storage.ErrInvalidChallenge), errors.Is(err, pow.ErrInvalidChallenge):
		security.WriteError(w, http.StatusBadRequest, "invalid_challenge", "Invalid or stale PoW challenge.", 0)
	case errors.Is(err, storage.ErrInvalidPoW), errors.Is(err, pow.ErrInvalidWork), errors.Is(err, pow.ErrInvalidAlgorithm):
		security.WriteError(w, http.StatusBadRequest, "invalid_pow", "Proof-of-work solution did not meet target difficulty.", 0)
	case errors.Is(err, storage.ErrBelowMinPayout):
		security.WriteError(w, http.StatusBadRequest, "below_min_payout", "Accumulated reward is below the minimum payout threshold.", 0)

	case errors.Is(err, storage.ErrCooldownActive):
		security.WriteError(w, http.StatusTooManyRequests, "cooldown_active", "Cooldown active for this address or network.", retryAfter)
	case errors.Is(err, storage.ErrCapExhausted):
		security.WriteError(w, http.StatusTooManyRequests, "cap_exhausted", "Daily faucet payout cap has been reached.", 0)
	case errors.Is(err, storage.ErrIPv6PrefixCap):
		security.WriteError(w, http.StatusTooManyRequests, "ipv6_prefix_cap", "Daily claim limit for this IPv6 /48 network has been reached.", 0)
	case errors.Is(err, storage.ErrTimeFloorActive):
		security.WriteError(w, http.StatusTooManyRequests, "time_floor_active", "Minimum session duration time floor not yet satisfied.", retryAfter)
	case errors.Is(err, storage.ErrPendingQueueFull):
		security.WriteError(w, http.StatusServiceUnavailable, "queue_full", "Faucet payout queue is currently full; please try again later.", 0)

	default:
		security.WriteError(w, http.StatusInternalServerError, "internal_error", "Internal server error.", 0)
	}
}

func randomHex(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("crypto/rand: %w", err)
	}
	return hex.EncodeToString(b), nil
}
