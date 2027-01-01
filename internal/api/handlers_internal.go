package api

import (
	"crypto/subtle"
	"net/http"
	"strings"
	"time"

	"github.com/taz-faucet/taz-faucet/internal/security"
	"github.com/taz-faucet/taz-faucet/internal/storage"
)

const internalMaxJSONBodyBytes int64 = 64 * 1024

type internalServer struct {
	queue     storage.ClaimQueue
	authToken string
	clock     func() int64
}

// NewInternalHandler constructs the M3 internal RPC handler bound to INTERNAL_LISTEN_ADDR,
// enforcing constant-time Bearer token authentication on all /internal/v1/* routes.
func NewInternalHandler(queue storage.ClaimQueue, authToken string, clock func() int64) http.Handler {
	if clock == nil {
		clock = func() int64 { return time.Now().Unix() }
	}
	s := &internalServer{
		queue:     queue,
		authToken: authToken,
		clock:     clock,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /internal/v1/node-status", s.handleGetNodeStatus)
	mux.Handle("POST /internal/v1/node-status", security.RequireJSONBody(internalMaxJSONBodyBytes)(http.HandlerFunc(s.handleUpsertNodeStatus)))
	mux.HandleFunc("GET /internal/v1/claims/has-pending", s.handleHasPending)
	mux.Handle("POST /internal/v1/claims/acquire", security.RequireJSONBody(internalMaxJSONBodyBytes)(http.HandlerFunc(s.handleAcquireNextClaim)))
	mux.Handle("POST /internal/v1/claims/acquire-expired", security.RequireJSONBody(internalMaxJSONBodyBytes)(http.HandlerFunc(s.handleAcquireExpiredSending)))
	mux.Handle("POST /internal/v1/claims/extend-lease", security.RequireJSONBody(internalMaxJSONBodyBytes)(http.HandlerFunc(s.handleExtendLease)))
	mux.Handle("POST /internal/v1/claims/record-opid", security.RequireJSONBody(internalMaxJSONBodyBytes)(http.HandlerFunc(s.handleRecordOpID)))
	mux.Handle("POST /internal/v1/claims/mark-sent", security.RequireJSONBody(internalMaxJSONBodyBytes)(http.HandlerFunc(s.handleMarkSent)))
	mux.Handle("POST /internal/v1/claims/requeue", security.RequireJSONBody(internalMaxJSONBodyBytes)(http.HandlerFunc(s.handleRequeue)))
	mux.Handle("POST /internal/v1/claims/mark-failed", security.RequireJSONBody(internalMaxJSONBodyBytes)(http.HandlerFunc(s.handleMarkFailed)))
	mux.Handle("POST /internal/v1/claims/mark-manual-review", security.RequireJSONBody(internalMaxJSONBodyBytes)(http.HandlerFunc(s.handleMarkManualReview)))

	return security.NoStore(s.requireBearerAuth(mux))
}

func (s *internalServer) requireBearerAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.authToken == "" {
			security.WriteError(w, http.StatusUnauthorized, "unauthorized", "Internal auth token is not configured.", 0)
			return
		}
		authHeader := r.Header.Get("Authorization")
		const prefix = "Bearer "
		if !strings.HasPrefix(authHeader, prefix) {
			security.WriteError(w, http.StatusUnauthorized, "unauthorized", "Missing or invalid Bearer token.", 0)
			return
		}
		provided := authHeader[len(prefix):]
		if len(provided) != len(s.authToken) ||
			subtle.ConstantTimeCompare([]byte(provided), []byte(s.authToken)) != 1 {
			security.WriteError(w, http.StatusUnauthorized, "unauthorized", "Invalid Bearer token.", 0)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *internalServer) resolveNow(reqNow int64) int64 {
	if reqNow > 0 {
		return reqNow
	}
	return s.clock()
}

func (s *internalServer) handleGetNodeStatus(w http.ResponseWriter, r *http.Request) {
	st, err := s.queue.GetNodeStatus(r.Context())
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *internalServer) handleUpsertNodeStatus(w http.ResponseWriter, r *http.Request) {
	var st storage.NodeStatus
	if err := security.DecodeJSONBody(w, r, &st); err != nil {
		return
	}
	if err := s.queue.UpsertNodeStatus(r.Context(), st); err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, HealthResponse{Status: "ok"})
}

func (s *internalServer) handleHasPending(w http.ResponseWriter, r *http.Request) {
	hasPending, err := s.queue.HasPendingOrSendingClaims(r.Context())
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, storage.InternalHasPendingResponse{HasPending: hasPending})
}

func (s *internalServer) handleAcquireNextClaim(w http.ResponseWriter, r *http.Request) {
	var req storage.InternalAcquireRequest
	if err := security.DecodeJSONBody(w, r, &req); err != nil {
		return
	}
	if strings.TrimSpace(req.WorkerID) == "" || req.LeaseSeconds <= 0 {
		security.WriteError(w, http.StatusBadRequest, "invalid_request", "workerId and positive leaseSeconds are required.", 0)
		return
	}
	claim, err := s.queue.AcquireNextClaim(r.Context(), req.WorkerID, req.LeaseSeconds, s.resolveNow(req.Now))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, storage.InternalAcquireResponse{Claim: claim})
}

func (s *internalServer) handleAcquireExpiredSending(w http.ResponseWriter, r *http.Request) {
	var req storage.InternalAcquireRequest
	if err := security.DecodeJSONBody(w, r, &req); err != nil {
		return
	}
	if strings.TrimSpace(req.WorkerID) == "" || req.LeaseSeconds <= 0 {
		security.WriteError(w, http.StatusBadRequest, "invalid_request", "workerId and positive leaseSeconds are required.", 0)
		return
	}
	// Remote split-host workers MUST NOT bypass lease_expires_at via startup=true;
	// always enforce startup=false over /internal/v1/claims/acquire-expired.
	claim, err := s.queue.AcquireExpiredSending(r.Context(), req.WorkerID, req.LeaseSeconds, s.resolveNow(req.Now), false)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, storage.InternalAcquireResponse{Claim: claim})
}

func (s *internalServer) handleExtendLease(w http.ResponseWriter, r *http.Request) {
	var req storage.InternalExtendLeaseRequest
	if err := security.DecodeJSONBody(w, r, &req); err != nil {
		return
	}
	if req.Lease.ClaimID == "" || req.LeaseSeconds <= 0 {
		security.WriteError(w, http.StatusBadRequest, "invalid_request", "lease.claimId and positive leaseSeconds are required.", 0)
		return
	}
	if err := s.queue.ExtendLease(r.Context(), req.Lease, req.LeaseSeconds, s.resolveNow(req.Now)); err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, HealthResponse{Status: "ok"})
}

func (s *internalServer) handleRecordOpID(w http.ResponseWriter, r *http.Request) {
	var req storage.InternalRecordOpIDRequest
	if err := security.DecodeJSONBody(w, r, &req); err != nil {
		return
	}
	if req.Lease.ClaimID == "" || req.OpID == "" {
		security.WriteError(w, http.StatusBadRequest, "invalid_request", "lease.claimId and opid are required.", 0)
		return
	}
	if err := s.queue.RecordOpID(r.Context(), req.Lease, req.OpID, s.resolveNow(req.Now)); err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, HealthResponse{Status: "ok"})
}

func (s *internalServer) handleMarkSent(w http.ResponseWriter, r *http.Request) {
	var req storage.InternalMarkSentRequest
	if err := security.DecodeJSONBody(w, r, &req); err != nil {
		return
	}
	if req.Lease.ClaimID == "" || req.TxID == "" {
		security.WriteError(w, http.StatusBadRequest, "invalid_request", "lease.claimId and txid are required.", 0)
		return
	}
	if err := s.queue.MarkSent(r.Context(), req.Lease, req.TxID, s.resolveNow(req.Now)); err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, HealthResponse{Status: "ok"})
}

func (s *internalServer) handleRequeue(w http.ResponseWriter, r *http.Request) {
	var req storage.InternalRequeueRequest
	if err := security.DecodeJSONBody(w, r, &req); err != nil {
		return
	}
	if req.Lease.ClaimID == "" {
		security.WriteError(w, http.StatusBadRequest, "invalid_request", "lease.claimId is required.", 0)
		return
	}
	if err := s.queue.RequeueClaim(r.Context(), req.Lease, req.NextAttemptAt, req.IncrementAttempt, req.Reason, s.resolveNow(req.Now)); err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, HealthResponse{Status: "ok"})
}

func (s *internalServer) handleMarkFailed(w http.ResponseWriter, r *http.Request) {
	var req storage.InternalMarkFailedRequest
	if err := security.DecodeJSONBody(w, r, &req); err != nil {
		return
	}
	if req.Lease.ClaimID == "" {
		security.WriteError(w, http.StatusBadRequest, "invalid_request", "lease.claimId is required.", 0)
		return
	}
	if err := s.queue.MarkFailed(r.Context(), req.Lease, req.Reason, s.resolveNow(req.Now)); err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, HealthResponse{Status: "ok"})
}

func (s *internalServer) handleMarkManualReview(w http.ResponseWriter, r *http.Request) {
	var req storage.InternalMarkManualReviewRequest
	if err := security.DecodeJSONBody(w, r, &req); err != nil {
		return
	}
	if req.Lease.ClaimID == "" {
		security.WriteError(w, http.StatusBadRequest, "invalid_request", "lease.claimId is required.", 0)
		return
	}
	if err := s.queue.MarkManualReview(r.Context(), req.Lease, req.Reason, s.resolveNow(req.Now)); err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, HealthResponse{Status: "ok"})
}
