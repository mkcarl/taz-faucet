package storage

import "context"

// ClaimQueue defines the persistence and queue operations shared across
// local SQLite storage and remote M3 worker RPC.
type ClaimQueue interface {
	// M1 Direct & Public Read
	EnqueueDirectClaim(ctx context.Context, req DirectClaimParams) (Claim, error)
	GetClaim(ctx context.Context, claimID string) (Claim, error)
	GetStatsSnapshot(ctx context.Context, now int64, dailyCapZat int64) (StatsSnapshot, error)
	GetNodeStatus(ctx context.Context) (NodeStatus, error)
	UpsertNodeStatus(ctx context.Context, st NodeStatus) error

	// M2 PoW Sessions & Shares
	StartSession(ctx context.Context, req StartSessionParams) (Session, error)
	GetSession(ctx context.Context, sessionID string) (Session, error)
	SubmitShare(ctx context.Context, req SubmitShareParams) (SubmitShareResult, error)
	ClaimSession(ctx context.Context, req ClaimSessionParams) (Claim, error)

	// Worker Execution & M3 Lease Fencing
	AcquireNextClaim(ctx context.Context, workerID string, leaseSeconds int64, now int64) (*Claim, error)
	AcquireExpiredSending(ctx context.Context, workerID string, leaseSeconds int64, now int64, startup bool) (*Claim, error)
	ExtendLease(ctx context.Context, lease LeaseRef, leaseSeconds int64, now int64) error
	RecordOpID(ctx context.Context, lease LeaseRef, opid string, now int64) error
	MarkSent(ctx context.Context, lease LeaseRef, txid string, now int64) error
	RequeueClaim(ctx context.Context, lease LeaseRef, nextAttemptAt int64, incrementAttempt bool, reason string, now int64) error
	MarkFailed(ctx context.Context, lease LeaseRef, reason string, now int64) error
	MarkManualReview(ctx context.Context, lease LeaseRef, reason string, now int64) error
	HasPendingOrSendingClaims(ctx context.Context) (bool, error)

	// M1.5 Ops & Reconcile
	ListClaims(ctx context.Context, statusFilter string, limit int) ([]Claim, error)
	ReconcileMarkSent(ctx context.Context, claimID, txid, opid, note string, now int64) error
	ReconcileMarkFailed(ctx context.Context, claimID, reason, note string, now int64) error
	Backup(ctx context.Context, destPath string) error
	Close() error
}

// WorkerClaimQueue is the subset of ClaimQueue used by payout workers (local or remote).
type WorkerClaimQueue interface {
	GetNodeStatus(ctx context.Context) (NodeStatus, error)
	UpsertNodeStatus(ctx context.Context, st NodeStatus) error
	AcquireNextClaim(ctx context.Context, workerID string, leaseSeconds int64, now int64) (*Claim, error)
	AcquireExpiredSending(ctx context.Context, workerID string, leaseSeconds int64, now int64, startup bool) (*Claim, error)
	ExtendLease(ctx context.Context, lease LeaseRef, leaseSeconds int64, now int64) error
	RecordOpID(ctx context.Context, lease LeaseRef, opid string, now int64) error
	MarkSent(ctx context.Context, lease LeaseRef, txid string, now int64) error
	RequeueClaim(ctx context.Context, lease LeaseRef, nextAttemptAt int64, incrementAttempt bool, reason string, now int64) error
	MarkFailed(ctx context.Context, lease LeaseRef, reason string, now int64) error
	MarkManualReview(ctx context.Context, lease LeaseRef, reason string, now int64) error
	HasPendingOrSendingClaims(ctx context.Context) (bool, error)
}
