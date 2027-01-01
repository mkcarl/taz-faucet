import {
  Sha256Fixed40Hasher,
  bytesToHex,
  computeTargetBytes,
  hexToBytes,
  meetsTarget,
  nonceForStep,
  writeNonceBE,
} from '../lib/pow.ts';
import type { PowWorkerInMessage, PowWorkerOutMessage } from './protocol.ts';

const BATCH_SIZE = 16384;
const PROGRESS_INTERVAL_MS = 200;

let activeJobId = 0;
let running = false;
let timerId: ReturnType<typeof setTimeout> | null = null;

const hasher = new Sha256Fixed40Hasher();
const input40 = new Uint8Array(40);
const outHash = new Uint8Array(32);

function clearScheduled(): void {
  if (timerId !== null) {
    clearTimeout(timerId);
    timerId = null;
  }
}

function post(msg: PowWorkerOutMessage): void {
  self.postMessage(msg);
}

self.onmessage = (ev: MessageEvent<PowWorkerInMessage>) => {
  const msg = ev.data;
  if (msg.type === 'stop') {
    running = false;
    activeJobId++;
    clearScheduled();
    return;
  }

  if (msg.type === 'start') {
    running = false;
    clearScheduled();

    const jobId = msg.jobId;
    activeJobId = jobId;

    let challengeBytes: Uint8Array;
    let targetBytes: Uint8Array;
    try {
      challengeBytes = hexToBytes(msg.challengeHex);
      if (challengeBytes.length !== 32) {
        throw new Error(`Invalid challenge byte length: ${challengeBytes.length}`);
      }
      const work = BigInt(msg.work);
      targetBytes = computeTargetBytes(work);
    } catch (err) {
      post({
        type: 'error',
        jobId,
        workerIndex: msg.workerIndex,
        message: err instanceof Error ? err.message : 'Invalid mining job parameters',
      });
      return;
    }

    input40.set(challengeBytes, 0);
    running = true;

    let step = 0n;
    let hashesSinceReport = 0;
    let lastReportAt = performance.now();

    const runBatch = () => {
      if (!running || activeJobId !== jobId) return;

      for (let i = 0; i < BATCH_SIZE; i++) {
        let nonce: bigint;
        try {
          nonce = nonceForStep(msg.workerIndex, step, msg.threadCount);
        } catch (err) {
          running = false;
          post({
            type: 'error',
            jobId,
            workerIndex: msg.workerIndex,
            message: err instanceof Error ? err.message : 'Nonce space exhausted',
          });
          return;
        }

        writeNonceBE(input40, nonce);
        hasher.hashInto(input40, outHash);
        hashesSinceReport++;
        step++;

        if (meetsTarget(outHash, targetBytes)) {
          running = false;
          if (hashesSinceReport > 0) {
            post({
              type: 'progress',
              jobId,
              workerIndex: msg.workerIndex,
              hashes: hashesSinceReport,
              challengeHex: msg.challengeHex,
            });
            hashesSinceReport = 0;
          }
          post({
            type: 'found',
            jobId,
            workerIndex: msg.workerIndex,
            challengeHex: msg.challengeHex,
            nonce: nonce.toString(10),
            hashHex: bytesToHex(outHash),
          });
          return;
        }
      }

      const now = performance.now();
      if (now - lastReportAt >= PROGRESS_INTERVAL_MS && hashesSinceReport > 0) {
        post({
          type: 'progress',
          jobId,
          workerIndex: msg.workerIndex,
          hashes: hashesSinceReport,
          challengeHex: msg.challengeHex,
        });
        hashesSinceReport = 0;
        lastReportAt = now;
      }

      if (running && activeJobId === jobId) {
        timerId = setTimeout(runBatch, 0);
      }
    };

    timerId = setTimeout(runBatch, 0);
  }
};
