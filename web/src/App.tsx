import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangleIcon,
  CheckCircleIcon,
  CheckIcon,
  CopyIcon,
  ExternalLinkIcon,
  GitHubIcon,
  PauseIcon,
  PlayIcon,
  RefreshIcon,
  XCircleIcon,
  ZcashMarkIcon,
} from './components/Icons.tsx';
import { TurnstileWidget } from './components/TurnstileWidget.tsx';
import { type ActiveSessionState, usePowMiner } from './hooks/usePowMiner.ts';
import {
  ApiError,
  fetchClaimStatus,
  fetchPowSession,
  fetchStats,
  startPowSession,
  submitDirectClaim,
  submitSessionClaim,
} from './lib/api.ts';
import { evaluateAvailability, inspectAddressHint } from './lib/availability.ts';
import {
  formatDuration,
  formatHashrate,
  formatNumber,
  formatTazShort,
  formatTimestamp,
  formatZatAsTaz,
} from './lib/format.ts';
import type { ClaimStatusResponse, StatsResponse } from './types/api.ts';

const GITHUB_REPO_URL = 'https://github.com/mkcarl/taz-faucet';
const EXPLORER_TX_BASE_URL = 'https://testnet.cipherscan.app/tx/';
const STORAGE_SESSION_KEY = 'taz_faucet_session_v1';
const STORAGE_CLAIM_KEY = 'taz_faucet_claim_v1';

interface StoredSession {
  sessionId: string;
  sessionToken: string;
}

function readStoredSession(): StoredSession | null {
  try {
    const raw = sessionStorage.getItem(STORAGE_SESSION_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<StoredSession>;
    if (
      typeof parsed.sessionId === 'string' &&
      parsed.sessionId &&
      typeof parsed.sessionToken === 'string' &&
      parsed.sessionToken
    ) {
      return { sessionId: parsed.sessionId, sessionToken: parsed.sessionToken };
    }
    return null;
  } catch {
    return null;
  }
}

function saveStoredSession(session: StoredSession | null): void {
  try {
    if (!session) {
      sessionStorage.removeItem(STORAGE_SESSION_KEY);
    } else {
      sessionStorage.setItem(STORAGE_SESSION_KEY, JSON.stringify(session));
    }
  } catch {
    // ignore storage errors
  }
}

function readStoredClaimId(): string | null {
  try {
    const id = sessionStorage.getItem(STORAGE_CLAIM_KEY);
    return id && id.trim() ? id : null;
  } catch {
    return null;
  }
}

function saveStoredClaimId(claimId: string | null): void {
  try {
    if (!claimId) {
      sessionStorage.removeItem(STORAGE_CLAIM_KEY);
    } else {
      sessionStorage.setItem(STORAGE_CLAIM_KEY, claimId);
    }
  } catch {
    // ignore
  }
}

function formatApiError(err: unknown): string {
  if (err instanceof ApiError) {
    if (err.retryAfterSeconds && err.retryAfterSeconds > 0) {
      return `${err.message} (retry in ${formatDuration(err.retryAfterSeconds)})`;
    }
    return err.message;
  }
  return err instanceof Error ? err.message : 'Unexpected error occurred';
}

function getClaimStepperState(status: ClaimStatusResponse['status']) {
  if (status === 'queued') {
    return { step1: 'active', step2: 'pending', step3: 'pending', terminalLabel: 'Sent' };
  }
  if (status === 'sending') {
    return { step1: 'done', step2: 'active', step3: 'pending', terminalLabel: 'Sent' };
  }
  if (status === 'sent') {
    return { step1: 'done', step2: 'done', step3: 'done', terminalLabel: 'Sent' };
  }
  return {
    step1: 'done',
    step2: 'done',
    step3: 'error',
    terminalLabel: status === 'manual_review' ? 'Manual Review' : 'Failed',
  };
}

export function App() {
  const [stats, setStats] = useState<StatsResponse | null>(null);
  const [statsError, setStatsError] = useState<string>('');
  const [isRefreshing, setIsRefreshing] = useState<boolean>(false);
  const [resuming, setResuming] = useState<boolean>(true);

  const [address, setAddress] = useState<string>('');
  const [turnstileToken, setTurnstileToken] = useState<string>('');
  const [turnstileReset, setTurnstileReset] = useState<number>(0);

  const [session, setSession] = useState<ActiveSessionState | null>(null);
  const [claimId, setClaimId] = useState<string | null>(() => readStoredClaimId());
  const [claimStatus, setClaimStatus] = useState<ClaimStatusResponse | null>(null);

  const [busyAction, setBusyAction] = useState<boolean>(false);
  const [actionError, setActionError] = useState<string>('');
  const [actionNotice, setActionNotice] = useState<string>('');
  const [copiedKey, setCopiedKey] = useState<string>('');
  const [nowSec, setNowSec] = useState<number>(() => Math.floor(Date.now() / 1000));

  const miner = usePowMiner({
    session,
    onSessionUpdate: (updater) => setSession(updater),
    onSessionExpired: (message) => {
      saveStoredSession(null);
      setSession(null);
      setActionError(message || 'PoW session expired. Start a new session to mine.');
    },
    onError: (message) => {
      setActionError(message);
    },
  });

  const refreshStats = useCallback(async (manual = false): Promise<StatsResponse | null> => {
    if (manual) setIsRefreshing(true);
    try {
      const next = await fetchStats();
      setStats(next);
      setStatsError('');
      return next;
    } catch (err) {
      setStatsError(formatApiError(err));
      return null;
    } finally {
      if (manual) setIsRefreshing(false);
    }
  }, []);

  // Tick wall-clock timer every second while a PoW session is active
  useEffect(() => {
    if (!session) return;
    setNowSec(Math.floor(Date.now() / 1000));
    const id = setInterval(() => {
      setNowSec(Math.floor(Date.now() / 1000));
    }, 1000);
    return () => clearInterval(id);
  }, [session]);

  // Initial load: fetch /api/stats and resume PoW session or pending claim if present
  useEffect(() => {
    let cancelled = false;

    async function init() {
      const loadedStats = await refreshStats();
      if (cancelled) return;

      const storedClaim = readStoredClaimId();
      if (storedClaim) {
        setClaimId(storedClaim);
      }

      if (loadedStats?.powEnabled) {
        const storedSession = readStoredSession();
        if (storedSession) {
          try {
            const s = await fetchPowSession(
              storedSession.sessionId,
              storedSession.sessionToken,
            );
            if (cancelled) return;

            if (s.status === 'active' && !s.claimId) {
              setSession({
                sessionId: s.sessionId,
                sessionToken: storedSession.sessionToken,
                powAlgorithm: s.powAlgorithm,
                challengeHex: s.challengeHex,
                work: s.work,
                acceptedShares: s.acceptedShares,
                accumulatedZat: s.accumulatedZat,
                maxPayoutZat: s.maxPayoutZat,
                minPayoutZat: s.minPayoutZat,
                minMaxClaimSeconds: s.minMaxClaimSeconds,
                createdAt: s.createdAt,
                expiresAt: s.expiresAt,
                claimId: s.claimId,
              });
              setActionNotice('Resumed previous PoW session from this tab.');
            } else if (s.claimId) {
              saveStoredSession(null);
              saveStoredClaimId(s.claimId);
              setClaimId(s.claimId);
            } else {
              saveStoredSession(null);
            }
          } catch {
            if (!cancelled) {
              saveStoredSession(null);
            }
          }
        }
      } else {
        saveStoredSession(null);
      }

      if (!cancelled) {
        setResuming(false);
      }
    }

    void init();
    const statsInterval = setInterval(() => {
      void refreshStats();
    }, 30_000);

    return () => {
      cancelled = true;
      clearInterval(statsInterval);
    };
  }, [refreshStats]);

  // Claim status polling
  useEffect(() => {
    if (!claimId) {
      setClaimStatus(null);
      return;
    }

    let cancelled = false;
    let pollTimer: ReturnType<typeof setTimeout> | null = null;

    const poll = async () => {
      try {
        const st = await fetchClaimStatus(claimId);
        if (cancelled) return;
        setClaimStatus(st);
        if (st.status === 'queued' || st.status === 'sending') {
          pollTimer = setTimeout(() => {
            void poll();
          }, 2000);
        } else {
          void refreshStats();
        }
      } catch (err) {
        if (cancelled) return;
        if (err instanceof ApiError && err.status === 404) {
          saveStoredClaimId(null);
          setClaimId(null);
          setClaimStatus(null);
          return;
        }
        pollTimer = setTimeout(() => {
          void poll();
        }, 4000);
      }
    };

    void poll();
    return () => {
      cancelled = true;
      if (pollTimer !== null) clearTimeout(pollTimer);
    };
  }, [claimId, refreshStats]);

  const availability = useMemo(
    () => evaluateAvailability(stats, statsError),
    [stats, statsError],
  );

  const addressHint = useMemo(() => inspectAddressHint(address), [address]);

  const handleCopy = async (label: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedKey(label);
      setTimeout(() => {
        setCopiedKey((prev) => (prev === label ? '' : prev));
      }, 2000);
    } catch {
      // ignore clipboard denial
    }
  };

  const handleDirectClaim = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!stats || availability.ctaDisabledReason || addressHint?.blocksSubmit) return;
    setActionError('');
    setActionNotice('');

    const trimmed = address.trim();
    if (!trimmed) {
      setActionError('Please enter a Zcash testnet address.');
      return;
    }
    if (stats.turnstileEnabled && !turnstileToken) {
      setActionError('Please complete the verification check first.');
      return;
    }

    setBusyAction(true);
    try {
      const res = await submitDirectClaim(trimmed, turnstileToken);
      saveStoredClaimId(res.claimId);
      setClaimId(res.claimId);
      setTurnstileReset((n) => n + 1);
      void refreshStats();
    } catch (err) {
      setActionError(formatApiError(err));
      setTurnstileReset((n) => n + 1);
    } finally {
      setBusyAction(false);
    }
  };

  const handleStartSession = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!stats || availability.ctaDisabledReason || addressHint?.blocksSubmit) return;
    setActionError('');
    setActionNotice('');

    const trimmed = address.trim();
    if (!trimmed) {
      setActionError('Please enter a Zcash testnet address.');
      return;
    }
    if (stats.turnstileEnabled && !turnstileToken) {
      setActionError('Please complete the verification check first.');
      return;
    }

    setBusyAction(true);
    try {
      const started = await startPowSession(trimmed, turnstileToken);
      const nextSession: ActiveSessionState = {
        sessionId: started.sessionId,
        sessionToken: started.sessionToken,
        powAlgorithm: started.powAlgorithm,
        challengeHex: started.challengeHex,
        work: started.work,
        acceptedShares: 0,
        accumulatedZat: 0,
        maxPayoutZat: started.maxPayoutZat,
        minPayoutZat: started.minPayoutZat,
        minMaxClaimSeconds: started.minMaxClaimSeconds,
        createdAt: Math.floor(Date.now() / 1000),
        expiresAt: started.expiresAt,
        claimId: '',
      };
      saveStoredSession({
        sessionId: started.sessionId,
        sessionToken: started.sessionToken,
      });
      setSession(nextSession);
      setTurnstileReset((n) => n + 1);
      miner.startMining(nextSession);
    } catch (err) {
      setActionError(formatApiError(err));
      setTurnstileReset((n) => n + 1);
    } finally {
      setBusyAction(false);
    }
  };

  const handleStopAndClaim = async () => {
    if (!session) return;
    setActionError('');
    setActionNotice('');
    miner.stopMining();
    setBusyAction(true);

    try {
      const res = await submitSessionClaim(session.sessionId, session.sessionToken);
      saveStoredSession(null);
      setSession(null);
      saveStoredClaimId(res.claimId);
      setClaimId(res.claimId);
      void refreshStats();
    } catch (err) {
      setActionError(formatApiError(err));
    } finally {
      setBusyAction(false);
    }
  };

  const handleAbandonSession = () => {
    miner.stopMining();
    saveStoredSession(null);
    setSession(null);
    setActionError('');
    setActionNotice('');
  };

  const handleNewClaim = () => {
    saveStoredClaimId(null);
    setClaimId(null);
    setClaimStatus(null);
    setActionError('');
    setActionNotice('');
    setTurnstileReset((n) => n + 1);
    void refreshStats();
  };

  const timeFloorInfo = useMemo(() => {
    if (!session) {
      return { elapsed: 0, remaining: 0, unlockedZat: 0 };
    }
    const elapsed = Math.max(0, nowSec - session.createdAt);
    const floorSec = session.minMaxClaimSeconds;
    if (floorSec <= 0 || elapsed >= floorSec) {
      return { elapsed, remaining: 0, unlockedZat: session.maxPayoutZat };
    }
    const unlockedZat = Math.floor((session.maxPayoutZat * elapsed) / floorSec);
    return {
      elapsed,
      remaining: floorSec - elapsed,
      unlockedZat,
    };
  }, [session, nowSec]);

  const sessionExpiresIn = session ? Math.max(0, session.expiresAt - nowSec) : 0;
  const maxPayoutDenom = Math.max(1, session?.maxPayoutZat ?? 1);
  const progressPct = session
    ? Math.min(100, (session.accumulatedZat / maxPayoutDenom) * 100)
    : 0;
  const unlockedPct = session
    ? Math.min(100, (timeFloorInfo.unlockedZat / maxPayoutDenom) * 100)
    : 0;
  const claimableNowZat = session
    ? Math.min(session.accumulatedZat, timeFloorInfo.unlockedZat)
    : 0;
  const remainingToMinZat = session
    ? Math.max(0, session.minPayoutZat - session.accumulatedZat)
    : 0;
  const canClaimSession =
    Boolean(session) &&
    (session?.accumulatedZat ?? 0) >= (session?.minPayoutZat ?? 1) &&
    !busyAction;

  const isSubmitBlocked =
    busyAction ||
    Boolean(availability.ctaDisabledReason) ||
    Boolean(addressHint?.blocksSubmit);

  const capBarLevel =
    availability.capRemainingPct <= 10
      ? 'err'
      : availability.capRemainingPct <= 30
        ? 'warn'
        : 'ok';

  return (
    <div className="page-shell">
      <a className="skip-link" href="#main-content">
        Skip to main content
      </a>

      <header className="header">
        <div className="brand">
          <div className="brand-mark" aria-hidden="true">
            <ZcashMarkIcon size={20} />
          </div>
          <div className="brand-text">
            <h1 className="brand-title">TAZ Faucet</h1>
            <span className="pill pill-neutral">Testnet</span>
          </div>
        </div>

        <div className="header-actions">
          <button
            type="button"
            className="btn-ghost"
            onClick={() => void refreshStats(true)}
            disabled={isRefreshing}
            aria-label="Refresh faucet status"
            title="Refresh faucet status"
          >
            <RefreshIcon size={15} className={isRefreshing ? 'spin' : undefined} />
            <span className="hide-xs">Refresh</span>
          </button>

          <a
            href={GITHUB_REPO_URL}
            target="_blank"
            rel="noopener noreferrer"
            className="btn-ghost"
          >
            <GitHubIcon size={15} />
            <span>GitHub</span>
          </a>
        </div>
      </header>

      <main id="main-content" className="main-stack">
        {/* Single atomic live availability verdict */}
        <section
          className={`status-banner status-${availability.level}`}
          role="status"
          aria-live="polite"
          aria-atomic="true"
        >
          <div className="status-icon" aria-hidden="true">
            {availability.level === 'operational' ? (
              <CheckCircleIcon size={19} />
            ) : availability.level === 'limited' ? (
              <AlertTriangleIcon size={19} />
            ) : availability.level === 'unavailable' ? (
              <XCircleIcon size={19} />
            ) : (
              <RefreshIcon size={17} className="spin" />
            )}
          </div>

          <div className="status-copy">
            <div className="status-title">{availability.title}</div>
            <div className="status-detail">{availability.detail}</div>
          </div>

          {stats && (
            <div className="status-meta tabular">
              <span className="status-meta-label">Block</span>
              <span className="status-meta-value">
                #{formatNumber(stats.chainTipHeight)}
              </span>
            </div>
          )}
        </section>

        {/* Active Claim Status Polling View */}
        {claimId && (
          <section className="card" aria-live="polite">
            <div className="card-head">
              <h2 className="card-title">Payout Status</h2>
              {claimStatus && (
                <span
                  className={`pill ${
                    claimStatus.status === 'sent'
                      ? 'pill-ok'
                      : claimStatus.status === 'failed' ||
                          claimStatus.status === 'manual_review'
                        ? 'pill-err'
                        : 'pill-warn'
                  }`}
                >
                  <span className="pill-dot" />
                  {claimStatus.status === 'manual_review'
                    ? 'Manual Review'
                    : claimStatus.status.charAt(0).toUpperCase() +
                      claimStatus.status.slice(1)}
                </span>
              )}
            </div>

            {!claimStatus ? (
              <p className="card-desc">
                Checking claim <code className="mono">{claimId}</code>…
              </p>
            ) : (
              <>
                {(() => {
                  const stepper = getClaimStepperState(claimStatus.status);
                  return (
                    <ol className="stepper" aria-label="Payout progress">
                      <li className={`step step-${stepper.step1}`}>
                        <span className="step-node" aria-hidden="true">
                          {stepper.step1 === 'done' ? <CheckIcon size={12} /> : '1'}
                        </span>
                        <span className="step-label">Queued</span>
                      </li>
                      <li className={`step step-${stepper.step2}`}>
                        <span className="step-node" aria-hidden="true">
                          {stepper.step2 === 'done' ? <CheckIcon size={12} /> : '2'}
                        </span>
                        <span className="step-label">Sending</span>
                      </li>
                      <li className={`step step-${stepper.step3}`}>
                        <span className="step-node" aria-hidden="true">
                          {stepper.step3 === 'done' ? (
                            <CheckIcon size={12} />
                          ) : stepper.step3 === 'error' ? (
                            '!'
                          ) : (
                            '3'
                          )}
                        </span>
                        <span className="step-label">{stepper.terminalLabel}</span>
                      </li>
                    </ol>
                  );
                })()}

                <dl className="kv-list">
                  <dt>Claim ID</dt>
                  <dd className="mono break-all">{claimStatus.claimId}</dd>

                  <dt>Amount</dt>
                  <dd className="mono tabular">
                    {claimStatus.amountTaz} TAZ ({formatNumber(claimStatus.amountZat)} zat)
                  </dd>

                  <dt>Created</dt>
                  <dd className="mono tabular">{formatTimestamp(claimStatus.createdAt)}</dd>

                  {claimStatus.completedAt > 0 && (
                    <>
                      <dt>Completed</dt>
                      <dd className="mono tabular">
                        {formatTimestamp(claimStatus.completedAt)}
                      </dd>
                    </>
                  )}

                  {claimStatus.txid && (
                    <>
                      <dt>Transaction</dt>
                      <dd className="tx-cell">
                        <span className="mono break-all">{claimStatus.txid}</span>
                        <div className="tx-actions">
                          <button
                            type="button"
                            className="btn btn-secondary btn-sm"
                            onClick={() => void handleCopy('txid', claimStatus.txid)}
                          >
                            {copiedKey === 'txid' ? (
                              <>
                                <CheckIcon size={13} />
                                <span>Copied</span>
                              </>
                            ) : (
                              <>
                                <CopyIcon size={13} />
                                <span>Copy</span>
                              </>
                            )}
                          </button>
                          <a
                            href={`${EXPLORER_TX_BASE_URL}${encodeURIComponent(claimStatus.txid)}`}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="btn btn-secondary btn-sm"
                          >
                            <span>View on CipherScan</span>
                            <ExternalLinkIcon size={13} />
                          </a>
                        </div>
                      </dd>
                    </>
                  )}
                </dl>

                {(claimStatus.status === 'queued' || claimStatus.status === 'sending') && (
                  <div className="inline-notice notice-info">
                    Your payout is {claimStatus.status}. This page polls every 2 seconds
                    until broadcast completes.
                  </div>
                )}

                {claimStatus.status === 'sent' && (
                  <div className="inline-notice notice-ok">
                    Broadcast complete. Shielded notes typically confirm in the next block
                    (~75 seconds).
                  </div>
                )}

                {(claimStatus.status === 'failed' ||
                  claimStatus.status === 'manual_review') && (
                  <div className="inline-notice notice-err">
                    {claimStatus.status === 'manual_review'
                      ? 'This claim is queued for operator reconciliation.'
                      : 'Payout failed.'}{' '}
                    {claimStatus.lastError ? claimStatus.lastError : ''}
                  </div>
                )}

                {claimStatus.status !== 'queued' && claimStatus.status !== 'sending' && (
                  <div className="btn-row" style={{ marginTop: 16 }}>
                    <button
                      type="button"
                      className="btn btn-secondary"
                      onClick={handleNewClaim}
                    >
                      Back to Faucet
                    </button>
                  </div>
                )}
              </>
            )}
          </section>
        )}

        {/* M1 Direct Claim Flow (POW_ENABLED=false) */}
        {!resuming && !claimId && stats && !stats.powEnabled && (
          <section className="card">
            <div className="card-head">
              <h2 className="card-title">Request Testnet TAZ</h2>
              <span className="pill pill-neutral">Direct Claim</span>
            </div>

            <div className="terms-bar tabular">
              <span>
                <strong>{formatTazShort(stats.fixedClaimTaz)} TAZ</strong> fixed payout
              </span>
              <span className="terms-sep" aria-hidden="true">·</span>
              <span>Cooldown {formatDuration(stats.claimCooldownSeconds)}</span>
              <span className="terms-sep" aria-hidden="true">·</span>
              <span>Orchard shielded when supported</span>
            </div>

            <form className="form-stack" onSubmit={handleDirectClaim} noValidate>
              <div>
                <label htmlFor="m1-address" className="field-label">
                  Zcash Testnet Address
                </label>
                <input
                  id="m1-address"
                  type="text"
                  className={`input${
                    addressHint?.kind === 'error'
                      ? ' input-err'
                      : addressHint?.kind === 'valid'
                        ? ' input-ok'
                        : ''
                  }`}
                  placeholder="utest1… or ztestsapling1… or tm…"
                  value={address}
                  onChange={(e) => setAddress(e.target.value)}
                  aria-describedby="m1-address-hint"
                  aria-invalid={addressHint?.kind === 'error' ? true : undefined}
                  autoComplete="off"
                  autoCapitalize="none"
                  autoCorrect="off"
                  spellCheck={false}
                  required
                />
                <p
                  id="m1-address-hint"
                  className={`field-hint${
                    addressHint ? ` hint-${addressHint.kind}` : ''
                  }`}
                >
                  {addressHint
                    ? addressHint.text
                    : 'Recommended: Orchard Unified Address (utest1…). Also accepts ztestsapling1…, tm…, and t2….'}
                </p>
              </div>

              <TurnstileWidget
                enabled={stats.turnstileEnabled}
                siteKey={stats.turnstileSiteKey}
                resetCounter={turnstileReset}
                onTokenChange={setTurnstileToken}
              />

              {actionError && (
                <div className="inline-notice notice-err" role="alert">
                  {actionError}
                </div>
              )}

              <button
                type="submit"
                className="btn btn-primary btn-block"
                disabled={isSubmitBlocked}
              >
                {availability.ctaDisabledReason
                  ? availability.ctaDisabledReason
                  : busyAction
                    ? 'Submitting Claim…'
                    : `Request ${formatTazShort(stats.fixedClaimTaz)} TAZ`}
              </button>
            </form>
          </section>
        )}

        {/* M2 PoW Session Start (POW_ENABLED=true, no active session) */}
        {!resuming && !claimId && stats && stats.powEnabled && !session && (
          <section className="card">
            <div className="card-head">
              <h2 className="card-title">Mine Testnet TAZ</h2>
              <span className="pill pill-neutral mono">{stats.powAlgorithm}</span>
            </div>

            <div className="terms-bar tabular">
              <span>
                <strong>
                  {formatTazShort(stats.minPayoutTaz)}–{formatTazShort(stats.maxClaimTaz)} TAZ
                </strong>{' '}
                range
              </span>
              <span className="terms-sep" aria-hidden="true">·</span>
              <span>{formatZatAsTaz(stats.shareRewardZat)} TAZ / share</span>
              <span className="terms-sep" aria-hidden="true">·</span>
              <span>Cooldown {formatDuration(stats.claimCooldownSeconds)}</span>
            </div>

            <form className="form-stack" onSubmit={handleStartSession} noValidate>
              <div>
                <label htmlFor="m2-address" className="field-label">
                  Zcash Testnet Address
                </label>
                <input
                  id="m2-address"
                  type="text"
                  className={`input${
                    addressHint?.kind === 'error'
                      ? ' input-err'
                      : addressHint?.kind === 'valid'
                        ? ' input-ok'
                        : ''
                  }`}
                  placeholder="utest1… or ztestsapling1… or tm…"
                  value={address}
                  onChange={(e) => setAddress(e.target.value)}
                  aria-describedby="m2-address-hint"
                  aria-invalid={addressHint?.kind === 'error' ? true : undefined}
                  autoComplete="off"
                  autoCapitalize="none"
                  autoCorrect="off"
                  spellCheck={false}
                  required
                />
                <p
                  id="m2-address-hint"
                  className={`field-hint${
                    addressHint ? ` hint-${addressHint.kind}` : ''
                  }`}
                >
                  {addressHint
                    ? addressHint.text
                    : 'Recommended: Orchard Unified Address (utest1…). Also accepts ztestsapling1…, tm…, and t2….'}
                </p>
              </div>

              <TurnstileWidget
                enabled={stats.turnstileEnabled}
                siteKey={stats.turnstileSiteKey}
                resetCounter={turnstileReset}
                onTokenChange={setTurnstileToken}
              />

              {actionError && (
                <div className="inline-notice notice-err" role="alert">
                  {actionError}
                </div>
              )}

              <button
                type="submit"
                className="btn btn-primary btn-block"
                disabled={isSubmitBlocked}
              >
                {availability.ctaDisabledReason
                  ? availability.ctaDisabledReason
                  : busyAction
                    ? 'Starting Session…'
                    : 'Start Mining Session'}
              </button>
            </form>
          </section>
        )}

        {/* M2 Active PoW Mining Session */}
        {!claimId && stats && stats.powEnabled && session && (
          <section className="card">
            <div className="card-head">
              <div>
                <h2 className="card-title">Mining Session</h2>
                <div className="card-sub mono">
                  {session.sessionId.slice(0, 12)}… · {session.powAlgorithm}
                </div>
              </div>
              <span
                className={`pill ${
                  session.accumulatedZat >= session.maxPayoutZat || miner.isMining
                    ? 'pill-ok'
                    : 'pill-warn'
                }`}
              >
                <span className="pill-dot" />
                {session.accumulatedZat >= session.maxPayoutZat
                  ? 'Max Reached'
                  : miner.isSubmittingShare
                    ? 'Submitting Share…'
                    : miner.isMining
                      ? 'Mining'
                      : 'Paused'}
              </span>
            </div>

            {actionNotice && (
              <div className="inline-notice notice-info" style={{ marginBottom: 14 }}>
                {actionNotice}
              </div>
            )}

            <div className="hero-readout">
              <div className="hero-stat">
                <span className="hero-label">Earned</span>
                <span className="hero-value hero-amber tabular">
                  {formatZatAsTaz(session.accumulatedZat)}{' '}
                  <span className="hero-unit">TAZ</span>
                </span>
              </div>
              <div className="hero-stat">
                <span className="hero-label">Claimable Now</span>
                <span className="hero-value tabular">
                  {formatZatAsTaz(claimableNowZat)}{' '}
                  <span className="hero-unit">TAZ</span>
                </span>
              </div>
            </div>

            <div
              className="progress-track"
              role="progressbar"
              aria-label="Session reward progress"
              aria-valuemin={0}
              aria-valuemax={100}
              aria-valuenow={Math.round(progressPct)}
            >
              <div
                className="progress-unlocked"
                style={{ width: `${unlockedPct}%` }}
                aria-hidden="true"
              />
              <div className="progress-fill" style={{ width: `${progressPct}%` }} />
            </div>
            <div className="progress-caption tabular">
              <span>Min {formatZatAsTaz(session.minPayoutZat)} TAZ</span>
              <span>
                {timeFloorInfo.remaining > 0
                  ? `Time floor unlocks max in ${formatDuration(timeFloorInfo.remaining)}`
                  : 'Time floor unlocked'}
              </span>
              <span>Max {formatZatAsTaz(session.maxPayoutZat)} TAZ</span>
            </div>

            <div className="session-metrics">
              <div className="mini-metric">
                <span className="mini-label">Hashrate</span>
                <span className="mini-val tabular">{formatHashrate(miner.hashrate)}</span>
              </div>
              <div className="mini-metric">
                <span className="mini-label">Shares</span>
                <span className="mini-val tabular">
                  {formatNumber(session.acceptedShares)}
                </span>
              </div>
              <div className="mini-metric">
                <span className="mini-label">Difficulty</span>
                <span className="mini-val tabular">{formatNumber(session.work)}</span>
              </div>
              <div className="mini-metric">
                <span className="mini-label">Expires In</span>
                <span className="mini-val tabular">
                  {formatDuration(sessionExpiresIn)}
                </span>
              </div>
            </div>

            <div className="controls-bar">
              <div className="thread-control">
                <label htmlFor="thread-count">Threads</label>
                <select
                  id="thread-count"
                  className="select"
                  value={miner.threadCount}
                  onChange={(e) => miner.setThreadCount(Number(e.target.value))}
                >
                  {Array.from({ length: miner.maxThreads }, (_, i) => i + 1).map((n) => (
                    <option key={n} value={n}>
                      {n}
                    </option>
                  ))}
                </select>
              </div>

              <div className="btn-row">
                {session.accumulatedZat < session.maxPayoutZat && (
                  <button
                    type="button"
                    className="btn btn-secondary"
                    onClick={() =>
                      miner.isMining ? miner.stopMining() : miner.startMining()
                    }
                    disabled={busyAction}
                  >
                    {miner.isMining ? (
                      <>
                        <PauseIcon size={14} />
                        <span>Pause</span>
                      </>
                    ) : (
                      <>
                        <PlayIcon size={14} />
                        <span>Resume</span>
                      </>
                    )}
                  </button>
                )}

                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={handleStopAndClaim}
                  disabled={!canClaimSession}
                >
                  {busyAction
                    ? 'Claiming…'
                    : `Stop & Claim (${formatZatAsTaz(claimableNowZat)} TAZ)`}
                </button>

                <button
                  type="button"
                  className="btn btn-danger btn-sm"
                  onClick={handleAbandonSession}
                  disabled={busyAction}
                >
                  Discard
                </button>
              </div>
            </div>

            {remainingToMinZat > 0 && (
              <p className="field-hint tabular" style={{ marginTop: 10 }}>
                Mine {formatZatAsTaz(remainingToMinZat)} TAZ more to reach the minimum
                claim threshold.
              </p>
            )}

            {actionError && (
              <div
                className="inline-notice notice-err"
                role="alert"
                style={{ marginTop: 12 }}
              >
                {actionError}
              </div>
            )}
          </section>
        )}

        {/* Loading placeholder before initial stats resolve */}
        {resuming && !claimId && !session && (
          <section className="card card-loading" aria-busy="true">
            <div className="skeleton skeleton-lg" />
            <div className="skeleton skeleton-md" />
            <div className="skeleton skeleton-btn" />
          </section>
        )}

        {/* Compact 4-column telemetry strip */}
        {stats && (
          <section className="telemetry-strip" aria-label="Faucet telemetry">
            <div className="telemetry-cell">
              <div className="telemetry-label">24h Cap Left</div>
              <div className="telemetry-val tabular">
                {formatTazShort(stats.remainingDailyCapTaz)} TAZ
              </div>
              <div className="micro-track" aria-hidden="true">
                <div
                  className={`micro-fill micro-${capBarLevel}`}
                  style={{ width: `${availability.capRemainingPct}%` }}
                />
              </div>
              <div className="telemetry-sub tabular">
                of {formatTazShort(stats.dailyCapTaz)} TAZ
              </div>
            </div>

            <div className="telemetry-cell">
              <div className="telemetry-label">Hot Wallet</div>
              <div className="telemetry-val tabular">
                {formatTazShort(stats.spendableTaz)} TAZ
              </div>
              <div className="telemetry-sub tabular">
                {stats.readyNoteCount} ready{' '}
                {stats.readyNoteCount === 1 ? 'note' : 'notes'}
              </div>
            </div>

            <div className="telemetry-cell">
              <div className="telemetry-label">Payout Rules</div>
              <div className="telemetry-val tabular">
                {stats.powEnabled
                  ? `${formatTazShort(stats.minPayoutTaz)}–${formatTazShort(stats.maxClaimTaz)} TAZ`
                  : `${formatTazShort(stats.fixedClaimTaz)} TAZ`}
              </div>
              <div className="telemetry-sub tabular">
                {formatDuration(stats.claimCooldownSeconds)} cooldown
              </div>
            </div>

            <div className="telemetry-cell">
              <div className="telemetry-label">Queue &amp; Node</div>
              <div className="telemetry-val tabular">
                {stats.queuedClaims} / {stats.maxPendingClaims}
              </div>
              <div className="telemetry-sub tabular">
                Wallet #{formatNumber(stats.walletSyncedHeight)}
              </div>
            </div>
          </section>
        )}

        {/* Compact return unused TAZ bar */}
        {stats && stats.returnAddress !== '' && (
          <section className="return-bar" aria-label="Return unused TAZ">
            <div className="return-copy">
              <span className="return-label">Return unused TAZ</span>
              <code className="return-addr">{stats.returnAddress}</code>
            </div>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() => void handleCopy('returnAddress', stats.returnAddress)}
            >
              {copiedKey === 'returnAddress' ? (
                <>
                  <CheckIcon size={13} />
                  <span>Copied</span>
                </>
              ) : (
                <>
                  <CopyIcon size={13} />
                  <span>Copy</span>
                </>
              )}
            </button>
          </section>
        )}
      </main>

      <footer className="footer">
        <div className="footer-left">
          <span>taz-faucet.mkcarl.com</span>
          <span aria-hidden="true">·</span>
          <span>MIT License</span>
          <span aria-hidden="true">·</span>
          <a href={GITHUB_REPO_URL} target="_blank" rel="noopener noreferrer">
            GitHub
          </a>
        </div>
        <div className="footer-right">Zero ads · Zero tracking</div>
      </footer>
    </div>
  );
}
