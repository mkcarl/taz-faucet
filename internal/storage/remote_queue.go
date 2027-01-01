package storage

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

var errUnsupportedRemoteOp = errors.New("operation unsupported on remote worker queue")

// Internal RPC payload structs shared by RemoteClaimQueue and internal/api handlers.
type InternalHasPendingResponse struct {
	HasPending bool `json:"hasPending"`
}

type InternalAcquireRequest struct {
	WorkerID     string `json:"workerId"`
	LeaseSeconds int64  `json:"leaseSeconds"`
	Now          int64  `json:"now"`
	Startup      bool   `json:"startup,omitempty"`
}

type InternalAcquireResponse struct {
	Claim *Claim `json:"claim"`
}

type InternalExtendLeaseRequest struct {
	Lease        LeaseRef `json:"lease"`
	LeaseSeconds int64    `json:"leaseSeconds"`
	Now          int64    `json:"now"`
}

type InternalRecordOpIDRequest struct {
	Lease LeaseRef `json:"lease"`
	OpID  string   `json:"opid"`
	Now   int64    `json:"now"`
}

type InternalMarkSentRequest struct {
	Lease LeaseRef `json:"lease"`
	TxID  string   `json:"txid"`
	Now   int64    `json:"now"`
}

type InternalRequeueRequest struct {
	Lease            LeaseRef `json:"lease"`
	NextAttemptAt    int64    `json:"nextAttemptAt"`
	IncrementAttempt bool     `json:"incrementAttempt"`
	Reason           string   `json:"reason"`
	Now              int64    `json:"now"`
}

type InternalMarkFailedRequest struct {
	Lease  LeaseRef `json:"lease"`
	Reason string   `json:"reason"`
	Now    int64    `json:"now"`
}

type InternalMarkManualReviewRequest struct {
	Lease  LeaseRef `json:"lease"`
	Reason string   `json:"reason"`
	Now    int64    `json:"now"`
}

type internalErrorEnvelope struct {
	Error struct {
		Code              string `json:"code"`
		Message           string `json:"message"`
		RetryAfterSeconds int64  `json:"retryAfterSeconds,omitempty"`
	} `json:"error"`
}

// RemoteClaimQueue implements WorkerClaimQueue (and ClaimQueue for worker ops)
// over HTTP/JSON against an API instance's /internal/v1/* endpoints.
type RemoteClaimQueue struct {
	baseURL    string
	authToken  string
	httpClient *http.Client
}

var (
	_ WorkerClaimQueue = (*RemoteClaimQueue)(nil)
	_ ClaimQueue       = (*RemoteClaimQueue)(nil)
)

// NewRemoteClaimQueue constructs a RemoteClaimQueue targeting baseURL with Bearer authToken.
func NewRemoteClaimQueue(baseURL, authToken string, httpClient *http.Client) (*RemoteClaimQueue, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if trimmed == "" {
		return nil, errors.New("baseURL must not be empty")
	}
	u, err := url.Parse(trimmed)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("invalid internal base URL %q", baseURL)
	}
	if authToken == "" {
		return nil, errors.New("authToken must not be empty")
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 10 * time.Second}
	}
	return &RemoteClaimQueue{
		baseURL:    trimmed,
		authToken:  authToken,
		httpClient: httpClient,
	}, nil
}

func (r *RemoteClaimQueue) GetNodeStatus(ctx context.Context) (NodeStatus, error) {
	var out NodeStatus
	if err := r.doJSON(ctx, http.MethodGet, "/internal/v1/node-status", nil, &out); err != nil {
		return NodeStatus{}, err
	}
	return out, nil
}

func (r *RemoteClaimQueue) UpsertNodeStatus(ctx context.Context, st NodeStatus) error {
	return r.doJSON(ctx, http.MethodPost, "/internal/v1/node-status", st, nil)
}

func (r *RemoteClaimQueue) HasPendingOrSendingClaims(ctx context.Context) (bool, error) {
	var out InternalHasPendingResponse
	if err := r.doJSON(ctx, http.MethodGet, "/internal/v1/claims/has-pending", nil, &out); err != nil {
		return false, err
	}
	return out.HasPending, nil
}

func (r *RemoteClaimQueue) AcquireNextClaim(ctx context.Context, workerID string, leaseSeconds int64, now int64) (*Claim, error) {
	req := InternalAcquireRequest{
		WorkerID:     workerID,
		LeaseSeconds: leaseSeconds,
		Now:          now,
	}
	var resp InternalAcquireResponse
	if err := r.doJSON(ctx, http.MethodPost, "/internal/v1/claims/acquire", req, &resp); err != nil {
		return nil, err
	}
	return resp.Claim, nil
}

func (r *RemoteClaimQueue) AcquireExpiredSending(ctx context.Context, workerID string, leaseSeconds int64, now int64, startup bool) (*Claim, error) {
	req := InternalAcquireRequest{
		WorkerID:     workerID,
		LeaseSeconds: leaseSeconds,
		Now:          now,
		Startup:      startup,
	}
	var resp InternalAcquireResponse
	if err := r.doJSON(ctx, http.MethodPost, "/internal/v1/claims/acquire-expired", req, &resp); err != nil {
		return nil, err
	}
	return resp.Claim, nil
}

func (r *RemoteClaimQueue) ExtendLease(ctx context.Context, lease LeaseRef, leaseSeconds int64, now int64) error {
	req := InternalExtendLeaseRequest{
		Lease:        lease,
		LeaseSeconds: leaseSeconds,
		Now:          now,
	}
	return r.doJSON(ctx, http.MethodPost, "/internal/v1/claims/extend-lease", req, nil)
}

func (r *RemoteClaimQueue) RecordOpID(ctx context.Context, lease LeaseRef, opid string, now int64) error {
	req := InternalRecordOpIDRequest{
		Lease: lease,
		OpID:  opid,
		Now:   now,
	}
	return r.doJSON(ctx, http.MethodPost, "/internal/v1/claims/record-opid", req, nil)
}

func (r *RemoteClaimQueue) MarkSent(ctx context.Context, lease LeaseRef, txid string, now int64) error {
	req := InternalMarkSentRequest{
		Lease: lease,
		TxID:  txid,
		Now:   now,
	}
	return r.doJSON(ctx, http.MethodPost, "/internal/v1/claims/mark-sent", req, nil)
}

func (r *RemoteClaimQueue) RequeueClaim(ctx context.Context, lease LeaseRef, nextAttemptAt int64, incrementAttempt bool, reason string, now int64) error {
	req := InternalRequeueRequest{
		Lease:            lease,
		NextAttemptAt:    nextAttemptAt,
		IncrementAttempt: incrementAttempt,
		Reason:           reason,
		Now:              now,
	}
	return r.doJSON(ctx, http.MethodPost, "/internal/v1/claims/requeue", req, nil)
}

func (r *RemoteClaimQueue) MarkFailed(ctx context.Context, lease LeaseRef, reason string, now int64) error {
	req := InternalMarkFailedRequest{
		Lease:  lease,
		Reason: reason,
		Now:    now,
	}
	return r.doJSON(ctx, http.MethodPost, "/internal/v1/claims/mark-failed", req, nil)
}

func (r *RemoteClaimQueue) MarkManualReview(ctx context.Context, lease LeaseRef, reason string, now int64) error {
	req := InternalMarkManualReviewRequest{
		Lease:  lease,
		Reason: reason,
		Now:    now,
	}
	return r.doJSON(ctx, http.MethodPost, "/internal/v1/claims/mark-manual-review", req, nil)
}

// Close is a no-op for RemoteClaimQueue.
func (r *RemoteClaimQueue) Close() error { return nil }

// API-only ClaimQueue methods (unsupported in remote worker mode).
func (r *RemoteClaimQueue) EnqueueDirectClaim(context.Context, DirectClaimParams) (Claim, error) {
	return Claim{}, errUnsupportedRemoteOp
}
func (r *RemoteClaimQueue) GetClaim(context.Context, string) (Claim, error) {
	return Claim{}, errUnsupportedRemoteOp
}
func (r *RemoteClaimQueue) GetStatsSnapshot(context.Context, int64, int64) (StatsSnapshot, error) {
	return StatsSnapshot{}, errUnsupportedRemoteOp
}
func (r *RemoteClaimQueue) StartSession(context.Context, StartSessionParams) (Session, error) {
	return Session{}, errUnsupportedRemoteOp
}
func (r *RemoteClaimQueue) GetSession(context.Context, string) (Session, error) {
	return Session{}, errUnsupportedRemoteOp
}
func (r *RemoteClaimQueue) SubmitShare(context.Context, SubmitShareParams) (SubmitShareResult, error) {
	return SubmitShareResult{}, errUnsupportedRemoteOp
}
func (r *RemoteClaimQueue) ClaimSession(context.Context, ClaimSessionParams) (Claim, error) {
	return Claim{}, errUnsupportedRemoteOp
}
func (r *RemoteClaimQueue) ListClaims(context.Context, string, int) ([]Claim, error) {
	return nil, errUnsupportedRemoteOp
}
func (r *RemoteClaimQueue) ReconcileMarkSent(context.Context, string, string, string, string, int64) error {
	return errUnsupportedRemoteOp
}
func (r *RemoteClaimQueue) ReconcileMarkFailed(context.Context, string, string, string, int64) error {
	return errUnsupportedRemoteOp
}
func (r *RemoteClaimQueue) Backup(context.Context, string) error {
	return errUnsupportedRemoteOp
}

func (r *RemoteClaimQueue) doJSON(ctx context.Context, method, path string, reqBody any, respBody any) error {
	var bodyReader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("marshal %s %s: %w", method, path, err)
		}
		bodyReader = bytes.NewReader(raw)
	}

	req, err := http.NewRequestWithContext(ctx, method, r.baseURL+path, bodyReader)
	if err != nil {
		return fmt.Errorf("build request %s %s: %w", method, path, err)
	}
	req.Header.Set("Authorization", "Bearer "+r.authToken)
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := r.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("internal rpc %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()

	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("read response %s %s: %w", method, path, err)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return mapRemoteError(resp.StatusCode, rawResp)
	}

	if respBody != nil && len(bytes.TrimSpace(rawResp)) > 0 {
		if err := json.Unmarshal(rawResp, respBody); err != nil {
			return fmt.Errorf("decode response %s %s: %w", method, path, err)
		}
	}
	return nil
}

func mapRemoteError(status int, rawBody []byte) error {
	var env internalErrorEnvelope
	_ = json.Unmarshal(rawBody, &env)
	code := env.Error.Code
	msg := env.Error.Message

	switch status {
	case http.StatusUnauthorized:
		return ErrUnauthorized
	case http.StatusNotFound:
		return ErrNotFound
	case http.StatusConflict:
		switch code {
		case "stale_lease":
			return ErrStaleLease
		case "active_sending":
			return ErrActiveSending
		case "invalid_transition":
			return ErrInvalidTransition
		default:
			if msg == "" {
				msg = string(bytes.TrimSpace(rawBody))
			}
			return fmt.Errorf("remote conflict (%s): %s", code, msg)
		}
	default:
		if msg == "" {
			msg = string(bytes.TrimSpace(rawBody))
		}
		return fmt.Errorf("remote status %d (%s): %s", status, code, msg)
	}
}
