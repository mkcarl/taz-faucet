export type PowAlgorithm = 'sha256-v1' | 'argon2id-v1';

export type ClaimStatus =
  | 'queued'
  | 'sending'
  | 'sent'
  | 'failed'
  | 'manual_review';

export type SessionStatus = 'active' | 'claimed' | 'expired' | 'closed';

export interface StatsResponse {
  powEnabled: boolean;
  powAlgorithm: PowAlgorithm;
  turnstileEnabled: boolean;
  turnstileSiteKey: string;
  returnAddress: string;
  fixedClaimTaz: string;
  maxClaimTaz: string;
  minPayoutTaz: string;
  dailyCapTaz: string;
  remainingDailyCapTaz: string;
  shareRewardZat: number;
  maxShares: number;
  baseShareWork: number;
  minMaxClaimSeconds: number;
  claimCooldownSeconds: number;
  queuedClaims: number;
  maxPendingClaims: number;
  synced: boolean;
  spendableTaz: string;
  readyNoteCount: number;
  chainTipHeight: number;
  walletSyncedHeight: number;
}

export interface ClaimCreateResponse {
  claimId: string;
  status: ClaimStatus;
  amountZat: number;
  amountTaz: string;
}

export interface ClaimStatusResponse {
  claimId: string;
  status: ClaimStatus;
  amountZat: number;
  amountTaz: string;
  txid: string;
  lastError: string;
  createdAt: number;
  completedAt: number;
}

export interface SessionStartResponse {
  sessionId: string;
  sessionToken: string;
  powAlgorithm: PowAlgorithm;
  challengeHex: string;
  work: number;
  shareRewardZat: number;
  maxPayoutZat: number;
  minPayoutZat: number;
  minMaxClaimSeconds: number;
  expiresAt: number;
}

export interface SessionStateResponse {
  sessionId: string;
  status: SessionStatus;
  powAlgorithm: PowAlgorithm;
  challengeHex: string;
  work: number;
  acceptedShares: number;
  accumulatedZat: number;
  maxPayoutZat: number;
  minPayoutZat: number;
  minMaxClaimSeconds: number;
  createdAt: number;
  expiresAt: number;
  claimId: string;
}

export interface ShareSubmitResponse {
  accepted: boolean;
  acceptedShares: number;
  accumulatedZat: number;
  nextChallengeHex: string;
  nextWork: number;
  maxPayoutZat: number;
  expiresAt: number;
}

export interface ApiErrorDetail {
  code: string;
  message: string;
  retryAfterSeconds?: number;
}

export interface ApiErrorEnvelope {
  error: ApiErrorDetail;
}
