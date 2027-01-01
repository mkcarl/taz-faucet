package api

import (
	"crypto/subtle"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/taz-faucet/taz-faucet/internal/pow"
	"github.com/taz-faucet/taz-faucet/internal/security"
	"github.com/taz-faucet/taz-faucet/internal/storage"
	"github.com/taz-faucet/taz-faucet/internal/zcash"
)

type startSessionRequest struct {
	Address        string `json:"address"`
	TurnstileToken string `json:"turnstileToken"`
}

type submitShareRequest struct {
	ChallengeHex string `json:"challengeHex"`
	Nonce        string `json:"nonce"`
}

func (s *server) handleStartSession(w http.ResponseWriter, r *http.Request) {
	id, ok := security.ClientIdentityFromContext(r.Context())
	if !ok {
		security.WriteError(w, http.StatusForbidden, "proxy_untrusted", "Request did not arrive from a trusted proxy.", 0)
		return
	}

	var req startSessionRequest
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

	sessionID, err := randomHex(16)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	sessionToken, err := randomHex(32)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	tokenHash := storage.HashSessionToken(sessionToken)

	challengeHex, err := pow.GenerateChallengeHex()
	if err != nil {
		writeDomainError(w, err)
		return
	}

	now := s.clock()
	stats, err := s.queue.GetStatsSnapshot(r.Context(), now, s.cfg.DailyCapZat)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	maxShares := pow.MaxShares(s.cfg.MaxClaimZat, s.cfg.ShareRewardZat)
	initialWork := pow.ComputeShareWork(s.cfg.BaseShareWork, 0, maxShares, stats.Used24hZat, s.cfg.DailyCapZat)

	var prefixKey string
	if len(id.PrefixKeys) > 0 {
		prefixKey = id.PrefixKeys[0]
	}

	sess, err := s.queue.StartSession(r.Context(), storage.StartSessionParams{
		ID:                 sessionID,
		TokenHash:          tokenHash,
		Address:            parsed.Normalized,
		ReceiverType:       string(parsed.PaidReceiverType),
		ReceiverKey:        receiverKey,
		ReceiverKeys:       receiverKeys,
		StartIPKey:         id.PrimaryIPKey,
		IPKeys:             id.IPKeys,
		StartIPPrefixKey:   prefixKey,
		PrefixKeys:         id.PrefixKeys,
		PoWAlgo:            s.cfg.PoWAlgorithm,
		ChallengeHex:       challengeHex,
		InitialWork:        initialWork,
		MaxPayoutZat:       s.cfg.MaxClaimZat,
		MinPayoutZat:       s.cfg.MinPayoutZat,
		SessionTTLSeconds:  s.cfg.SessionTTLSeconds,
		GraceSeconds:       s.cfg.SessionClaimGraceSeconds,
		CooldownSeconds:    s.cfg.ClaimCooldownSeconds,
		DailyCapZat:        s.cfg.DailyCapZat,
		IPv6PrefixDailyMax: s.cfg.IPv6PrefixDailyMaxClaims,
		MaxPendingClaims:   s.cfg.MaxPendingClaims,
		Now:                now,
	})
	if err != nil {
		writeDomainError(w, err)
		return
	}

	writeJSON(w, http.StatusCreated, SessionStartResponse{
		SessionID:          sess.ID,
		SessionToken:       sessionToken,
		PoWAlgorithm:       sess.PoWAlgo,
		ChallengeHex:       sess.ChallengeHex,
		Work:               sess.CurrentWork,
		ShareRewardZat:     s.cfg.ShareRewardZat,
		MaxPayoutZat:       sess.MaxPayoutZat,
		MinPayoutZat:       s.cfg.MinPayoutZat,
		MinMaxClaimSeconds: s.cfg.MinMaxClaimSeconds,
		ExpiresAt:          sess.ExpiresAt,
	})
}

func (s *server) handleGetSession(w http.ResponseWriter, r *http.Request, sessionID string) {
	sessionToken := strings.TrimSpace(r.Header.Get("X-Session-Token"))

	sess, err := s.queue.GetSession(r.Context(), sessionID)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	if !verifySessionTokenConstantTime(sessionToken, sess.TokenHash) {
		security.WriteError(w, http.StatusUnauthorized, "unauthorized", "Invalid or missing session token.", 0)
		return
	}

	writeJSON(w, http.StatusOK, SessionStateResponse{
		SessionID:          sess.ID,
		Status:             sess.Status,
		PoWAlgorithm:       sess.PoWAlgo,
		ChallengeHex:       sess.ChallengeHex,
		Work:               sess.CurrentWork,
		AcceptedShares:     sess.AcceptedShares,
		AccumulatedZat:     sess.AccumulatedZat,
		MaxPayoutZat:       sess.MaxPayoutZat,
		MinPayoutZat:       s.cfg.MinPayoutZat,
		MinMaxClaimSeconds: s.cfg.MinMaxClaimSeconds,
		CreatedAt:          sess.CreatedAt,
		ExpiresAt:          sess.ExpiresAt,
		ClaimID:            sess.ClaimID,
	})
}

func (s *server) handleSubmitShare(w http.ResponseWriter, r *http.Request, sessionID string) {
	sessionToken := strings.TrimSpace(r.Header.Get("X-Session-Token"))

	var req submitShareRequest
	if err := security.DecodeJSONBody(w, r, &req); err != nil {
		return
	}

	if _, err := pow.DecodeChallengeHex(req.ChallengeHex); err != nil {
		security.WriteError(w, http.StatusBadRequest, "invalid_challenge", "Malformed challengeHex.", 0)
		return
	}

	nonce, err := strconv.ParseUint(req.Nonce, 10, 64)
	if err != nil {
		security.WriteError(w, http.StatusBadRequest, "invalid_nonce", "Nonce must be a base-10 unsigned 64-bit integer string.", 0)
		return
	}

	sess, err := s.queue.GetSession(r.Context(), sessionID)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	if !verifySessionTokenConstantTime(sessionToken, sess.TokenHash) {
		security.WriteError(w, http.StatusUnauthorized, "unauthorized", "Invalid or missing session token.", 0)
		return
	}

	now := s.clock()
	maxShares := pow.MaxShares(s.cfg.MaxClaimZat, s.cfg.ShareRewardZat)
	nonceHex := fmt.Sprintf("%016x", nonce)

	nextWorkFn := func(used24hZat int64, nextShareIndex int) uint64 {
		return pow.ComputeShareWork(s.cfg.BaseShareWork, int64(nextShareIndex), maxShares, used24hZat, s.cfg.DailyCapZat)
	}

	// If session is already non-active, past expiry, at max shares, or challenge differs,
	// let SubmitShare handle the authoritative state transition / duplicate_share vs invalid_challenge check
	// without burning CPU on PoW verification, while still passing VerifyShareFn (VerifiedWork: 0)
	// so no unverified work value can ever enter BEGIN IMMEDIATE.
	if sess.Status != storage.SessionStatusActive ||
		now > sess.ExpiresAt ||
		(maxShares > 0 && sess.AcceptedShares >= maxShares) ||
		sess.AccumulatedZat >= sess.MaxPayoutZat ||
		req.ChallengeHex != sess.ChallengeHex {
		algo := sess.PoWAlgo
		if algo == "" {
			algo = s.cfg.PoWAlgorithm
		}
		verifyFn := func(challengeHex string, nHex string, work uint64) bool {
			parsedNonce, parseErr := strconv.ParseUint(nHex, 16, 64)
			if parseErr != nil {
				return false
			}
			ok, verifyErr := pow.VerifyShare(algo, challengeHex, parsedNonce, work)
			return verifyErr == nil && ok
		}
		res, err := s.queue.SubmitShare(r.Context(), storage.SubmitShareParams{
			SessionID:            sessionID,
			SessionToken:         sessionToken,
			ChallengeHex:         req.ChallengeHex,
			NonceHex:             nonceHex,
			ShareRewardZat:       s.cfg.ShareRewardZat,
			MaxShares:            int(maxShares),
			DailyCapZat:          s.cfg.DailyCapZat,
			SessionTTLSeconds:    s.cfg.SessionTTLSeconds,
			PrevWorkGraceSeconds: 10,
			Now:                  now,
			VerifiedWork:         0,
			VerifyShareFn:        verifyFn,
			NextWorkFn:           nextWorkFn,
		})
		if err != nil {
			writeDomainError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, ShareSubmitResponse{
			Accepted:         res.Accepted,
			AcceptedShares:   res.AcceptedShares,
			AccumulatedZat:   res.AccumulatedZat,
			NextChallengeHex: res.NextChallengeHex,
			NextWork:         res.NextWork,
			MaxPayoutZat:     res.MaxPayoutZat,
			ExpiresAt:        res.ExpiresAt,
		})
		return
	}

	// Optimistic PoW verification on CPU BEFORE entering BEGIN IMMEDIATE write transaction.
	var verifiedWork uint64
	okCurrent, err := pow.VerifyShare(sess.PoWAlgo, req.ChallengeHex, nonce, sess.CurrentWork)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if okCurrent {
		verifiedWork = sess.CurrentWork
	} else if sess.PrevWork >= 2 && now <= sess.PrevWorkUntil {
		okPrev, prevErr := pow.VerifyShare(sess.PoWAlgo, req.ChallengeHex, nonce, sess.PrevWork)
		if prevErr != nil {
			writeDomainError(w, prevErr)
			return
		}
		if okPrev {
			verifiedWork = sess.PrevWork
		}
	}

	if verifiedWork == 0 {
		security.WriteError(w, http.StatusBadRequest, "invalid_pow", "Proof-of-work solution did not meet target difficulty.", 0)
		return
	}

	nextChallengeHex, err := pow.GenerateChallengeHex()
	if err != nil {
		writeDomainError(w, err)
		return
	}

	res, err := s.queue.SubmitShare(r.Context(), storage.SubmitShareParams{
		SessionID:            sessionID,
		SessionToken:         sessionToken,
		ChallengeHex:         req.ChallengeHex,
		NonceHex:             nonceHex,
		NextChallengeHex:     nextChallengeHex,
		ShareRewardZat:       s.cfg.ShareRewardZat,
		MaxShares:            int(maxShares),
		DailyCapZat:          s.cfg.DailyCapZat,
		SessionTTLSeconds:    s.cfg.SessionTTLSeconds,
		PrevWorkGraceSeconds: 10,
		Now:                  now,
		VerifiedWork:         verifiedWork,
		NextWorkFn:           nextWorkFn,
	})
	if err != nil {
		writeDomainError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, ShareSubmitResponse{
		Accepted:         res.Accepted,
		AcceptedShares:   res.AcceptedShares,
		AccumulatedZat:   res.AccumulatedZat,
		NextChallengeHex: res.NextChallengeHex,
		NextWork:         res.NextWork,
		MaxPayoutZat:     res.MaxPayoutZat,
		ExpiresAt:        res.ExpiresAt,
	})
}

func verifySessionTokenConstantTime(rawToken, storedHash string) bool {
	if rawToken == "" || storedHash == "" {
		return false
	}
	computed := storage.HashSessionToken(rawToken)
	if len(computed) != len(storedHash) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(computed), []byte(storedHash)) == 1
}
