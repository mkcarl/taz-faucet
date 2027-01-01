import { useCallback, useEffect, useRef, useState } from 'react';
import { ApiError, fetchPowSession, submitPowShare } from '../lib/api.ts';
import type { PowAlgorithm, SessionStateResponse } from '../types/api.ts';
import type { PowWorkerOutMessage } from '../workers/protocol.ts';

export interface ActiveSessionState {
  sessionId: string;
  sessionToken: string;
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

interface HashSample {
  atMs: number;
  hashes: number;
}

function createWorker(algo: PowAlgorithm): Worker {
  if (algo === 'argon2id-v1') {
    return new Worker(new URL('../workers/argon2id.worker.ts', import.meta.url), {
      type: 'module',
    });
  }
  return new Worker(new URL('../workers/sha256.worker.ts', import.meta.url), {
    type: 'module',
  });
}

export function usePowMiner(options: {
  session: ActiveSessionState | null;
  onSessionUpdate: (updater: (prev: ActiveSessionState | null) => ActiveSessionState | null) => void;
  onSessionExpired: (message: string) => void;
  onError: (message: string) => void;
}) {
  const maxThreads =
    typeof navigator !== 'undefined' && navigator.hardwareConcurrency
      ? Math.max(1, Math.min(32, navigator.hardwareConcurrency))
      : 8;

  const defaultThreads = Math.max(1, Math.min(4, maxThreads));

  const [threadCount, setThreadCountState] = useState<number>(defaultThreads);
  const [isMining, setIsMining] = useState<boolean>(false);
  const [isSubmittingShare, setIsSubmittingShare] = useState<boolean>(false);
  const [hashrate, setHashrate] = useState<number>(0);
  const [totalHashes, setTotalHashes] = useState<number>(0);

  const workersRef = useRef<Worker[]>([]);
  const workerAlgoRef = useRef<PowAlgorithm | null>(null);
  const jobIdRef = useRef<number>(0);
  const isMiningRef = useRef<boolean>(false);
  const threadCountRef = useRef<number>(threadCount);
  threadCountRef.current = threadCount;

  const sessionRef = useRef<ActiveSessionState | null>(options.session);
  sessionRef.current = options.session;

  const callbacksRef = useRef(options);
  callbacksRef.current = options;

  const samplesRef = useRef<HashSample[]>([]);

  const terminateWorkers = useCallback(() => {
    for (const w of workersRef.current) {
      try {
        w.postMessage({ type: 'stop' });
      } catch {
        // ignore
      }
      w.terminate();
    }
    workersRef.current = [];
    workerAlgoRef.current = null;
  }, []);

  const stopMining = useCallback(() => {
    isMiningRef.current = false;
    jobIdRef.current++;
    setIsMining(false);
    setHashrate(0);
    samplesRef.current = [];
    for (const w of workersRef.current) {
      try {
        w.postMessage({ type: 'stop' });
      } catch {
        // ignore
      }
    }
  }, []);

  const dispatchChallengeToWorkers = useCallback(
    (s: ActiveSessionState, threads: number) => {
      if (s.accumulatedZat >= s.maxPayoutZat || s.claimId) {
        stopMining();
        return;
      }

      const needsRecreate =
        workersRef.current.length !== threads ||
        workerAlgoRef.current !== s.powAlgorithm;

      if (needsRecreate) {
        terminateWorkers();
        workerAlgoRef.current = s.powAlgorithm;
        workersRef.current = Array.from({ length: threads }, () =>
          createWorker(s.powAlgorithm),
        );
      }

      jobIdRef.current++;
      const jobId = jobIdRef.current;

      const handleMessage = (ev: MessageEvent<PowWorkerOutMessage>) => {
        const msg = ev.data;
        if (msg.jobId !== jobIdRef.current) {
          return;
        }

        if (msg.type === 'progress') {
          const now = performance.now();
          samplesRef.current.push({ atMs: now, hashes: msg.hashes });
          const cutoff = now - 2500;
          samplesRef.current = samplesRef.current.filter((x) => x.atMs >= cutoff);
          setTotalHashes((prev) => prev + msg.hashes);
          return;
        }

        if (msg.type === 'error') {
          stopMining();
          callbacksRef.current.onError(msg.message);
          return;
        }

        if (msg.type === 'found') {
          // Freeze current job immediately so other threads don't submit duplicate shares
          jobIdRef.current++;
          for (const w of workersRef.current) {
            try {
              w.postMessage({ type: 'stop' });
            } catch {
              // ignore
            }
          }

          const currentSession = sessionRef.current;
          if (!currentSession) {
            stopMining();
            return;
          }

          setIsSubmittingShare(true);
          void submitPowShare(
            currentSession.sessionId,
            currentSession.sessionToken,
            msg.challengeHex,
            msg.nonce,
          )
            .then((res) => {
              setIsSubmittingShare(false);
              const updated: ActiveSessionState = {
                ...currentSession,
                acceptedShares: res.acceptedShares,
                accumulatedZat: res.accumulatedZat,
                challengeHex: res.nextChallengeHex,
                work: res.nextWork,
                maxPayoutZat: res.maxPayoutZat,
                expiresAt: res.expiresAt,
              };
              callbacksRef.current.onSessionUpdate(() => updated);

              if (updated.accumulatedZat >= updated.maxPayoutZat) {
                stopMining();
                return;
              }
              if (isMiningRef.current) {
                dispatchChallengeToWorkers(updated, threadCountRef.current);
              }
            })
            .catch(async (err) => {
              setIsSubmittingShare(false);
              if (err instanceof ApiError) {
                if (
                  err.code === 'session_expired' ||
                  err.code === 'unauthorized'
                ) {
                  stopMining();
                  callbacksRef.current.onSessionExpired(err.message);
                  return;
                }
                if (
                  err.code === 'duplicate_share' ||
                  err.code === 'invalid_challenge' ||
                  err.code === 'max_payout_reached'
                ) {
                  try {
                    const fresh: SessionStateResponse = await fetchPowSession(
                      currentSession.sessionId,
                      currentSession.sessionToken,
                    );
                    const synced: ActiveSessionState = {
                      ...currentSession,
                      challengeHex: fresh.challengeHex,
                      work: fresh.work,
                      acceptedShares: fresh.acceptedShares,
                      accumulatedZat: fresh.accumulatedZat,
                      maxPayoutZat: fresh.maxPayoutZat,
                      expiresAt: fresh.expiresAt,
                      claimId: fresh.claimId,
                    };
                    callbacksRef.current.onSessionUpdate(() => synced);
                    if (
                      fresh.status === 'active' &&
                      fresh.accumulatedZat < fresh.maxPayoutZat &&
                      isMiningRef.current
                    ) {
                      dispatchChallengeToWorkers(synced, threadCountRef.current);
                      return;
                    }
                    stopMining();
                    return;
                  } catch {
                    stopMining();
                    callbacksRef.current.onError(err.message);
                    return;
                  }
                }
                stopMining();
                callbacksRef.current.onError(err.message);
                return;
              }
              stopMining();
              callbacksRef.current.onError(
                err instanceof Error ? err.message : 'Failed to submit share',
              );
            });
        }
      };

      workersRef.current.forEach((w, idx) => {
        w.onmessage = handleMessage;
        w.onerror = (err) => {
          stopMining();
          callbacksRef.current.onError(err.message || 'Mining worker crashed');
        };
        w.postMessage({
          type: 'start',
          jobId,
          challengeHex: s.challengeHex,
          work: String(s.work),
          workerIndex: idx,
          threadCount: threads,
        });
      });
    },
    [stopMining, terminateWorkers],
  );

  const startMining = useCallback(
    (overrideSession?: ActiveSessionState) => {
      const targetSession = overrideSession ?? sessionRef.current;
      if (!targetSession) return;
      if (targetSession.accumulatedZat >= targetSession.maxPayoutZat) {
        return;
      }
      isMiningRef.current = true;
      setIsMining(true);
      samplesRef.current = [];
      dispatchChallengeToWorkers(targetSession, threadCountRef.current);
    },
    [dispatchChallengeToWorkers],
  );

  const setThreadCount = useCallback(
    (count: number) => {
      const clamped = Math.max(1, Math.min(maxThreads, Math.floor(count)));
      setThreadCountState(clamped);
      threadCountRef.current = clamped;
      if (isMiningRef.current && sessionRef.current) {
        dispatchChallengeToWorkers(sessionRef.current, clamped);
      }
    },
    [dispatchChallengeToWorkers, maxThreads],
  );

  // Periodically compute rolling hashrate from samples
  useEffect(() => {
    if (!isMining) {
      setHashrate(0);
      return;
    }
    const id = setInterval(() => {
      const now = performance.now();
      const cutoff = now - 2500;
      const samples = samplesRef.current.filter((x) => x.atMs >= cutoff);
      samplesRef.current = samples;
      if (samples.length === 0) {
        setHashrate(0);
        return;
      }
      const total = samples.reduce((acc, s) => acc + s.hashes, 0);
      const spanSec = Math.max(0.5, (now - samples[0].atMs) / 1000);
      setHashrate(total / spanSec);
    }, 500);
    return () => clearInterval(id);
  }, [isMining]);

  useEffect(() => {
    return () => {
      isMiningRef.current = false;
      terminateWorkers();
    };
  }, [terminateWorkers]);

  return {
    maxThreads,
    threadCount,
    setThreadCount,
    isMining,
    isSubmittingShare,
    hashrate,
    totalHashes,
    startMining,
    stopMining,
    terminateWorkers,
  };
}
