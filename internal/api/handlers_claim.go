package api

import (
	"errors"
	"net/http"
	"strings"

	"github.com/taz-faucet/taz-faucet/internal/config"
	"github.com/taz-faucet/taz-faucet/internal/security"
	"github.com/taz-faucet/taz-faucet/internal/storage"
	"github.com/taz-faucet/taz-faucet/internal/zcash"
)

type directClaimRequest struct {
	Address        string `json:"address"`
	TurnstileToken string `json:"turnstileToken"`
}

type sessionClaimRequest struct {
	SessionID      string `json:"sessionId"`
	Address        string `json:"address"`
	TurnstileToken string `json:"turnstileToken"`
}

func (s *server) handleClaim(w http.ResponseWriter, r *http.Request) {
	id, ok := security.ClientIdentityFromContext(r.Context())
	if !ok {
		security.WriteError(w, http.StatusForbidden, "proxy_untrusted", "Request did not arrive from a trusted proxy.", 0)
		return
	}

	if !s.cfg.PoWEnabled {
		s.handleDirectClaim(w, r, id)
		return
	}
	s.handlePoWClaim(w, r, id)
}

func (s *server) handleDirectClaim(w http.ResponseWriter, r *http.Request, id security.ClientIdentity) {
	var req directClaimRequest
	if err := security.DecodeJSONBody(w, r, &req); err != nil {
		return
	}

	if err := s.turnstile.Verify(r.Context(), req.TurnstileToken); err != nil {
		writeDomainError(w, err)
		return
	}

	parsed, err := zcash.ValidateTestnetAddress(req.Address)
	if err != nil {
		security.WriteError(w, http.StatusBadRequest, "invalid_address", "Invalid Zcash testnet address.", 0)
		return
	}

	if s.wallet != nil {
		valRes, err := s.wallet.ValidateAddress(r.Context(), parsed.Normalized)
		if err != nil {
			security.WriteError(w, http.StatusServiceUnavailable, "wallet_unavailable", "Unable to validate address with Zcash wallet.", 0)
			return
		}
		if !valRes.Valid {
			security.WriteError(w, http.StatusBadRequest, "invalid_address", "Address rejected by Zcash wallet validation.", 0)
			return
		}
	}

	receiverKey, receiverKeys := s.deriveReceiverKeys(parsed)
	claimID, err := randomHex(16)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	var prefixKey string
	if len(id.PrefixKeys) > 0 {
		prefixKey = id.PrefixKeys[0]
	}

	claim, err := s.queue.EnqueueDirectClaim(r.Context(), storage.DirectClaimParams{
		ID:                 claimID,
		Address:            parsed.Normalized,
		ReceiverType:       string(parsed.PaidReceiverType),
		ReceiverKey:        receiverKey,
		ReceiverKeys:       receiverKeys,
		ClaimIPKey:         id.PrimaryIPKey,
		IPKeys:             id.IPKeys,
		ClaimIPPrefixKey:   prefixKey,
		PrefixKeys:         id.PrefixKeys,
		AmountZat:          s.cfg.FixedClaimZat,
		CooldownSeconds:    s.cfg.ClaimCooldownSeconds,
		DailyCapZat:        s.cfg.DailyCapZat,
		IPv6PrefixDailyMax: s.cfg.IPv6PrefixDailyMaxClaims,
		MaxPendingClaims:   s.cfg.MaxPendingClaims,
		Now:                s.clock(),
	})
	if err != nil {
		writeDomainError(w, err)
		return
	}

	s.wakeup()

	writeJSON(w, http.StatusAccepted, ClaimCreateResponse{
		ClaimID:   claim.ID,
		Status:    claim.Status,
		AmountZat: claim.AmountZat,
		AmountTaz: config.FormatZatAsTAZ(claim.AmountZat),
	})
}

func (s *server) handlePoWClaim(w http.ResponseWriter, r *http.Request, id security.ClientIdentity) {
	var req sessionClaimRequest
	if err := security.DecodeJSONBody(w, r, &req); err != nil {
		return
	}

	sessionToken := strings.TrimSpace(r.Header.Get("X-Session-Token"))
	sessionID := strings.TrimSpace(req.SessionID)

	if sessionToken == "" && sessionID == "" {
		security.WriteError(w, http.StatusForbidden, "pow_required", "Proof-of-work mining session is required to claim.", 0)
		return
	}
	if sessionID == "" {
		security.WriteError(w, http.StatusBadRequest, "invalid_request", "sessionId is required.", 0)
		return
	}
	if sessionToken == "" {
		security.WriteError(w, http.StatusUnauthorized, "unauthorized", "X-Session-Token header is required.", 0)
		return
	}
	if req.Address != "" || req.TurnstileToken != "" {
		security.WriteError(w, http.StatusBadRequest, "invalid_request", "Unexpected fields for PoW session claim.", 0)
		return
	}

	sess, err := s.queue.GetSession(r.Context(), sessionID)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	var receiverKeys []string
	if parsed, parseErr := zcash.ValidateTestnetAddress(sess.Address); parseErr == nil {
		_, receiverKeys = s.deriveReceiverKeys(parsed)
	}

	claimID, err := randomHex(16)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	var prefixKey string
	if len(id.PrefixKeys) > 0 {
		prefixKey = id.PrefixKeys[0]
	}

	claim, err := s.queue.ClaimSession(r.Context(), storage.ClaimSessionParams{
		ClaimID:            claimID,
		SessionID:          sessionID,
		SessionToken:       sessionToken,
		ClaimIPKey:         id.PrimaryIPKey,
		IPKeys:             id.IPKeys,
		ClaimIPPrefixKey:   prefixKey,
		PrefixKeys:         id.PrefixKeys,
		ReceiverKeys:       receiverKeys,
		GraceSeconds:       s.cfg.SessionClaimGraceSeconds,
		CooldownSeconds:    s.cfg.ClaimCooldownSeconds,
		DailyCapZat:        s.cfg.DailyCapZat,
		MaxClaimZat:        s.cfg.MaxClaimZat,
		MinPayoutZat:       s.cfg.MinPayoutZat,
		MinMaxClaimSeconds: s.cfg.MinMaxClaimSeconds,
		IPv6PrefixDailyMax: s.cfg.IPv6PrefixDailyMaxClaims,
		MaxPendingClaims:   s.cfg.MaxPendingClaims,
		Now:                s.clock(),
	})
	if err != nil {
		writeDomainError(w, err)
		return
	}

	s.wakeup()

	writeJSON(w, http.StatusAccepted, ClaimCreateResponse{
		ClaimID:   claim.ID,
		Status:    claim.Status,
		AmountZat: claim.AmountZat,
		AmountTaz: config.FormatZatAsTAZ(claim.AmountZat),
	})
}

func (s *server) handleGetClaim(w http.ResponseWriter, r *http.Request, claimID string) {
	claim, err := s.queue.GetClaim(r.Context(), claimID)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			security.WriteError(w, http.StatusNotFound, "not_found", "Claim not found.", 0)
			return
		}
		writeDomainError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, ClaimStatusResponse{
		ClaimID:     claim.ID,
		Status:      claim.Status,
		AmountZat:   claim.AmountZat,
		AmountTaz:   config.FormatZatAsTAZ(claim.AmountZat),
		TxID:        claim.TxID,
		LastError:   claim.LastError,
		CreatedAt:   claim.CreatedAt,
		CompletedAt: claim.CompletedAt,
	})
}

func (s *server) deriveReceiverKeys(parsed zcash.ParsedAddress) (string, []string) {
	primary := zcash.ComputeReceiverKey(s.cfg.IPHMACKey, parsed.PaidReceiverType, parsed.PaidReceiverRaw)
	keys := make([]string, 0, 2)
	if primary != "" {
		keys = append(keys, primary)
	}
	if len(s.cfg.IPHMACPrevKey) > 0 {
		if prev := zcash.ComputeReceiverKey(s.cfg.IPHMACPrevKey, parsed.PaidReceiverType, parsed.PaidReceiverRaw); prev != "" && prev != primary {
			keys = append(keys, prev)
		}
	}
	return primary, keys
}
