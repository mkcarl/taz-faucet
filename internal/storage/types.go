package storage

import (
	"context"
	"errors"
	"fmt"
)

// Claim status values stored in the claims.status column.
const (
	ClaimStatusQueued       = "queued"
	ClaimStatusSending      = "sending"
	ClaimStatusSent         = "sent"
	ClaimStatusFailed       = "failed"
	ClaimStatusManualReview = "manual_review"
)

// Session status values stored in the sessions.status column.
const (
	SessionStatusActive  = "active"
	SessionStatusClaimed = "claimed"
	SessionStatusExpired = "expired"
	SessionStatusClosed  = "closed"
)

// Domain errors returned by ClaimQueue implementations.
var (
	ErrNotFound          = errors.New("not found")
	ErrStaleLease        = errors.New("stale lease")
	ErrActiveSending     = errors.New("another claim is actively sending")
	ErrCooldownActive    = errors.New("cooldown active")
	ErrCapExhausted      = errors.New("daily cap exhausted")
	ErrIPv6PrefixCap     = errors.New("ipv6 /48 daily cap reached")
	ErrPendingQueueFull  = errors.New("pending claim queue full")
	ErrSessionConflict   = errors.New("session conflict")
	ErrSessionExpired    = errors.New("session expired")
	ErrUnauthorized      = errors.New("unauthorized")
	ErrReplayShare       = errors.New("share already submitted")
	ErrInvalidChallenge  = errors.New("invalid challenge")
	ErrInvalidPoW        = errors.New("invalid proof of work")
	ErrMaxPayoutReached  = errors.New("max payout reached")
	ErrTimeFloorActive   = errors.New("time floor active")
	ErrBelowMinPayout    = errors.New("below minimum payout")
	ErrInvalidTransition = errors.New("invalid state transition")
)

// RetryAfterError wraps a domain error (such as ErrCooldownActive or ErrTimeFloorActive)
// with the number of seconds the caller should wait before retrying.
type RetryAfterError struct {
	Err               error
	RetryAfterSeconds int64
}

func (e *RetryAfterError) Error() string {
	if e.RetryAfterSeconds > 0 {
		return fmt.Sprintf("%s (retry after %ds)", e.Err.Error(), e.RetryAfterSeconds)
	}
	return e.Err.Error()
}

func (e *RetryAfterError) Unwrap() error {
	return e.Err
}

// RetryAfter extracts RetryAfterSeconds from err if it wraps *RetryAfterError.
func RetryAfter(err error) int64 {
	var re *RetryAfterError
	if errors.As(err, &re) && re.RetryAfterSeconds > 0 {
		return re.RetryAfterSeconds
	}
	return 0
}

// LeaseRef identifies a worker's exclusive fencing lease on a sending claim.
type LeaseRef struct {
	ClaimID    string `json:"claimId"`
	LeaseOwner string `json:"leaseOwner"`
	LeaseToken string `json:"leaseToken"`
	LeaseEpoch int64  `json:"leaseEpoch"`
}

// Claim represents a row in the claims table.
type Claim struct {
	ID               string `json:"id"`
	SessionID        string `json:"sessionId"`
	Address          string `json:"address"`
	ReceiverType     string `json:"receiverType"`
	ReceiverKey      string `json:"receiverKey"`
	ClaimIPKey       string `json:"claimIpKey"`
	StartIPKey       string `json:"startIpKey"`
	ClaimIPPrefixKey string `json:"claimIpPrefixKey"`
	StartIPPrefixKey string `json:"startIpPrefixKey"`
	AmountZat        int64  `json:"amountZat"`
	Status           string `json:"status"`
	OpID             string `json:"opid"`
	TxID             string `json:"txid"`
	AttemptCount     int64  `json:"attemptCount"`
	LastError        string `json:"lastError"`
	NextAttemptAt    int64  `json:"nextAttemptAt"`
	LeaseOwner       string `json:"leaseOwner"`
	LeaseToken       string `json:"leaseToken"`
	LeaseEpoch       int64  `json:"leaseEpoch"`
	LeaseExpiresAt   int64  `json:"leaseExpiresAt"`
	CreatedAt        int64  `json:"createdAt"`
	UpdatedAt        int64  `json:"updatedAt"`
	CompletedAt      int64  `json:"completedAt"`
}

// Lease returns the LeaseRef associated with this claim.
func (c Claim) Lease() LeaseRef {
	return LeaseRef{
		ClaimID:    c.ID,
		LeaseOwner: c.LeaseOwner,
		LeaseToken: c.LeaseToken,
		LeaseEpoch: c.LeaseEpoch,
	}
}

// ClaimEvent represents an audit log entry in the claim_events table.
type ClaimEvent struct {
	ID         int64  `json:"id"`
	ClaimID    string `json:"claimId"`
	FromStatus string `json:"fromStatus"`
	ToStatus   string `json:"toStatus"`
	Actor      string `json:"actor"`
	Detail     string `json:"detail"`
	CreatedAt  int64  `json:"createdAt"`
}

// Session represents a row in the sessions table.
type Session struct {
	ID               string `json:"id"`
	TokenHash        string `json:"-"`
	Address          string `json:"address"`
	ReceiverType     string `json:"receiverType"`
	ReceiverKey      string `json:"receiverKey"`
	StartIPKey       string `json:"startIpKey"`
	StartIPPrefixKey string `json:"startIpPrefixKey"`
	PoWAlgo          string `json:"powAlgorithm"`
	ChallengeHex     string `json:"challengeHex"`
	CurrentWork      uint64 `json:"currentWork"`
	PrevWork         uint64 `json:"prevWork"`
	PrevWorkUntil    int64  `json:"prevWorkUntil"`
	AcceptedShares   int64  `json:"acceptedShares"`
	AccumulatedZat   int64  `json:"accumulatedZat"`
	MaxPayoutZat     int64  `json:"maxPayoutZat"`
	Status           string `json:"status"`
	ClaimID          string `json:"claimId"`
	CreatedAt        int64  `json:"createdAt"`
	ExpiresAt        int64  `json:"expiresAt"`
	LastShareAt      int64  `json:"lastShareAt"`
	UpdatedAt        int64  `json:"updatedAt"`
}

// NodeStatus represents the singleton node_status row.
type NodeStatus struct {
	ChainTipHeight     int64  `json:"chainTipHeight"`
	WalletSyncedHeight int64  `json:"walletSyncedHeight"`
	TipTime            int64  `json:"tipTime"`
	Synced             bool   `json:"synced"`
	SpendableZat       int64  `json:"spendableZat"`
	UnconfirmedZat     int64  `json:"unconfirmedZat"`
	ReadyNoteCount     int    `json:"readyNoteCount"`
	LastError          string `json:"lastError"`
	UpdatedAt          int64  `json:"updatedAt"`
}

// StatsSnapshot summarizes rolling daily cap usage and queue depth.
type StatsSnapshot struct {
	DailyCapZat          int64 `json:"dailyCapZat"`
	Used24hZat           int64 `json:"used24hZat"`
	RemainingDailyCapZat int64 `json:"remainingDailyCapZat"`
	QueuedClaims         int64 `json:"queuedClaims"`
	SendingClaims        int64 `json:"sendingClaims"`
	PendingClaims        int64 `json:"pendingClaims"`
}

// MetricsSnapshot holds privacy-preserving aggregate counts and balances for Prometheus /metrics.
type MetricsSnapshot struct {
	ClaimsTotal       map[string]int64
	Claims24h         map[string]int64
	Dispensed24hZat   int64
	DispensedTotalZat int64
	DailyCapZat       int64
	RemainingCapZat   int64
	UniqueClaimers24h int64
	UniqueMiners24h   int64
	ActiveSessions    int64
	SessionsTotal     map[string]int64
	SharesTotal       int64
	Shares24h         int64
	Node              NodeStatus
}

// MetricsReader provides read-only aggregated stats for the internal Prometheus listener.
type MetricsReader interface {
	GetMetricsSnapshot(ctx context.Context, now int64, dailyCapZat int64) (MetricsSnapshot, error)
}

// DirectClaimParams holds the validated parameters for EnqueueDirectClaim (M1).
type DirectClaimParams struct {
	ID                 string
	Address            string
	ReceiverType       string
	ReceiverKey        string
	ReceiverKeys       []string
	ClaimIPKey         string
	IPKeys             []string
	ClaimIPPrefixKey   string
	PrefixKeys         []string
	AmountZat          int64
	CooldownSeconds    int64
	DailyCapZat        int64
	IPv6PrefixDailyMax int64
	MaxPendingClaims   int64
	Now                int64
}

// StartSessionParams holds the parameters for StartSession (M2).
type StartSessionParams struct {
	ID                 string
	TokenHash          string
	Address            string
	ReceiverType       string
	ReceiverKey        string
	ReceiverKeys       []string
	StartIPKey         string
	IPKeys             []string
	StartIPPrefixKey   string
	PrefixKeys         []string
	PoWAlgo            string
	ChallengeHex       string
	InitialWork        uint64
	MaxPayoutZat       int64
	MinPayoutZat       int64
	SessionTTLSeconds  int64
	GraceSeconds       int64
	CooldownSeconds    int64
	DailyCapZat        int64
	IPv6PrefixDailyMax int64
	MaxPendingClaims   int64
	Now                int64
}

// SubmitShareParams holds the parameters for SubmitShare (M2).
type SubmitShareParams struct {
	SessionID            string
	SessionToken         string
	ChallengeHex         string
	NonceHex             string
	NextChallengeHex     string
	ShareRewardZat       int64
	MaxShares            int
	DailyCapZat          int64
	SessionTTLSeconds    int64
	PrevWorkGraceSeconds int64
	Now                  int64

	// VerifiedWork can be set by the caller when PoW was already verified against
	// an optimistic RO read before entering BEGIN IMMEDIATE.
	VerifiedWork uint64

	// VerifyShareFn verifies (challengeHex, nonceHex, work) if VerifiedWork == 0.
	VerifyShareFn func(challengeHex string, nonceHex string, work uint64) bool

	// NextWorkFn computes the next share work given current 24h cap usage and the
	// next 0-based share index (i.e. accepted_shares after incrementing).
	NextWorkFn func(used24hZat int64, nextShareIndex int) uint64
}

// SubmitShareResult is returned by SubmitShare on success.
type SubmitShareResult struct {
	Accepted         bool   `json:"accepted"`
	AcceptedShares   int64  `json:"acceptedShares"`
	AccumulatedZat   int64  `json:"accumulatedZat"`
	NextChallengeHex string `json:"nextChallengeHex"`
	NextWork         uint64 `json:"nextWork"`
	MaxPayoutZat     int64  `json:"maxPayoutZat"`
	ExpiresAt        int64  `json:"expiresAt"`
	UsedPrevWork     bool   `json:"usedPrevWork"`
}

// ClaimSessionParams holds the parameters for ClaimSession (M2).
type ClaimSessionParams struct {
	ClaimID            string
	SessionID          string
	SessionToken       string
	ClaimIPKey         string
	IPKeys             []string
	ClaimIPPrefixKey   string
	PrefixKeys         []string
	ReceiverKeys       []string
	GraceSeconds       int64
	CooldownSeconds    int64
	DailyCapZat        int64
	MaxClaimZat        int64
	MinPayoutZat       int64
	MinMaxClaimSeconds int64
	IPv6PrefixDailyMax int64
	MaxPendingClaims   int64
	Now                int64
}
