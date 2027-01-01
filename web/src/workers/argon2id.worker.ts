import {
  bytesToHex,
  computeTargetBytes,
  hexToBytes,
  meetsTarget,
  nonceForStep,
} from '../lib/pow.ts';
import type { PowWorkerInMessage, PowWorkerOutMessage } from './protocol.ts';

interface GoRuntime {
  importObject: WebAssembly.Imports;
  run(instance: WebAssembly.Instance): Promise<void>;
}

interface GoConstructor {
  new (): GoRuntime;
}

declare global {
  // eslint-disable-next-line no-var
  var Go: GoConstructor | undefined;
  // eslint-disable-next-line no-var
  var __tazArgon2idHash:
    | ((challengeBytes: Uint8Array, nonceBytes: Uint8Array) => Uint8Array)
    | undefined;
}

let wasmInitPromise: Promise<void> | null = null;
let activeJobId = 0;
let running = false;
let timerId: ReturnType<typeof setTimeout> | null = null;

function clearScheduled(): void {
  if (timerId !== null) {
    clearTimeout(timerId);
    timerId = null;
  }
}

function post(msg: PowWorkerOutMessage): void {
  self.postMessage(msg);
}

async function ensureArgon2Wasm(): Promise<
  (challengeBytes: Uint8Array, nonceBytes: Uint8Array) => Uint8Array
> {
  if (!wasmInitPromise) {
    wasmInitPromise = (async () => {
      // Must load via ES module dynamic import under strict CSP (`worker-src 'self'`);
      // module workers MUST NOT call importScripts.
      // @ts-expect-error /wasm_exec.js is served from public/ at runtime
      await import(/* @vite-ignore */ '/wasm_exec.js');

      const GoCtor = globalThis.Go;
      if (!GoCtor) {
        throw new Error('wasm_exec.js did not initialize globalThis.Go');
      }

      const go = new GoCtor();
      let instance: WebAssembly.Instance;

      if (typeof WebAssembly.instantiateStreaming === 'function') {
        try {
          const result = await WebAssembly.instantiateStreaming(
            fetch('/argon2id.wasm'),
            go.importObject,
          );
          instance = result.instance;
        } catch {
          const resp = await fetch('/argon2id.wasm');
          if (!resp.ok) {
            throw new Error(`Failed to fetch /argon2id.wasm (HTTP ${resp.status})`);
          }
          const bytes = await resp.arrayBuffer();
          const result = await WebAssembly.instantiate(bytes, go.importObject);
          instance = result.instance;
        }
      } else {
        const resp = await fetch('/argon2id.wasm');
        if (!resp.ok) {
          throw new Error(`Failed to fetch /argon2id.wasm (HTTP ${resp.status})`);
        }
        const bytes = await resp.arrayBuffer();
        const result = await WebAssembly.instantiate(bytes, go.importObject);
        instance = result.instance;
      }

      void go.run(instance);

      // Give Go runtime a microtask turn to register globalThis.__tazArgon2idHash.
      for (let i = 0; i < 50 && typeof globalThis.__tazArgon2idHash !== 'function'; i++) {
        await new Promise((resolve) => setTimeout(resolve, 10));
      }

      if (typeof globalThis.__tazArgon2idHash !== 'function') {
        throw new Error('argon2id.wasm did not export globalThis.__tazArgon2idHash');
      }
    })();
  }

  try {
    await wasmInitPromise;
  } catch (err) {
    wasmInitPromise = null;
    throw err;
  }

  return globalThis.__tazArgon2idHash!;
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

    running = true;

    void (async () => {
      let hashFn: (c: Uint8Array, n: Uint8Array) => Uint8Array;
      try {
        hashFn = await ensureArgon2Wasm();
      } catch (err) {
        if (activeJobId === jobId) {
          running = false;
          post({
            type: 'error',
            jobId,
            workerIndex: msg.workerIndex,
            message: err instanceof Error ? err.message : 'Failed to initialize Argon2id WASM',
          });
        }
        return;
      }

      if (!running || activeJobId !== jobId) return;

      const nonceBytes = new Uint8Array(8);
      const nonceView = new DataView(nonceBytes.buffer);
      let step = 0n;
      let hashesSinceReport = 0;
      let lastReportAt = performance.now();

      const runStep = () => {
        if (!running || activeJobId !== jobId) return;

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

        nonceView.setBigUint64(0, nonce, false);
        const hash = hashFn(challengeBytes, nonceBytes);
        hashesSinceReport++;
        step++;

        if (meetsTarget(hash, targetBytes)) {
          running = false;
          post({
            type: 'progress',
            jobId,
            workerIndex: msg.workerIndex,
            hashes: hashesSinceReport,
            challengeHex: msg.challengeHex,
          });
          post({
            type: 'found',
            jobId,
            workerIndex: msg.workerIndex,
            challengeHex: msg.challengeHex,
            nonce: nonce.toString(10),
            hashHex: bytesToHex(hash),
          });
          return;
        }

        const now = performance.now();
        if (now - lastReportAt >= 250 && hashesSinceReport > 0) {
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
          timerId = setTimeout(runStep, 0);
        }
      };

      timerId = setTimeout(runStep, 0);
    })();
  }
};
