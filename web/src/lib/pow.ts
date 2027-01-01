const K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

const H0 = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);

const TWO_TO_256 = 1n << 256n;
const MAX_UINT64 = 0xffffffffffffffffn;

/**
 * Pure-JS synchronous FIPS 180-4 SHA-256 implementation for arbitrary byte inputs.
 */
export function sha256(data: Uint8Array): Uint8Array {
  const bitLen = BigInt(data.length) * 8n;
  // Message + 1 byte (0x80) + 8 bytes (bit length) padded to 64-byte boundary.
  const rem = (data.length + 9) % 64;
  const padLen = rem === 0 ? 0 : 64 - rem;
  const padded = new Uint8Array(data.length + 1 + padLen + 8);
  padded.set(data, 0);
  padded[data.length] = 0x80;

  const dv = new DataView(padded.buffer, padded.byteOffset, padded.byteLength);
  dv.setBigUint64(padded.length - 8, bitLen, false);

  const w = new Uint32Array(64);
  const h = new Uint32Array(H0);

  for (let offset = 0; offset < padded.length; offset += 64) {
    compressBlock(padded, offset, w, h);
  }

  const out = new Uint8Array(32);
  const outView = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) {
    outView.setUint32(i * 4, h[i], false);
  }
  return out;
}

/**
 * Reusable zero-allocation SHA-256 context optimized for 40-byte canonical PoW inputs
 * (`32-byte challenge || 8-byte BE uint64 nonce`).
 */
export class Sha256Fixed40Hasher {
  private readonly block = new Uint8Array(64);
  private readonly w = new Uint32Array(64);
  private readonly h = new Uint32Array(8);

  constructor() {
    this.block[40] = 0x80;
    // 40 bytes = 320 bits = 0x0140 big-endian in bytes 56..63
    this.block[62] = 0x01;
    this.block[63] = 0x40;
  }

  hashInto(input40: Uint8Array, out32: Uint8Array): void {
    if (input40.length !== 40) {
      throw new Error(`Expected 40-byte input, got ${input40.length}`);
    }
    this.block.set(input40, 0);
    this.h.set(H0);
    compressBlock(this.block, 0, this.w, this.h);

    for (let i = 0; i < 8; i++) {
      const v = this.h[i];
      const base = i * 4;
      out32[base] = (v >>> 24) & 0xff;
      out32[base + 1] = (v >>> 16) & 0xff;
      out32[base + 2] = (v >>> 8) & 0xff;
      out32[base + 3] = v & 0xff;
    }
  }
}

function compressBlock(
  buf: Uint8Array,
  offset: number,
  w: Uint32Array,
  h: Uint32Array,
): void {
  for (let i = 0; i < 16; i++) {
    const j = offset + i * 4;
    w[i] =
      ((buf[j] << 24) | (buf[j + 1] << 16) | (buf[j + 2] << 8) | buf[j + 3]) >>> 0;
  }

  for (let i = 16; i < 64; i++) {
    const w15 = w[i - 15];
    const w2 = w[i - 2];
    const s0 = ((w15 >>> 7) | (w15 << 25)) ^ ((w15 >>> 18) | (w15 << 14)) ^ (w15 >>> 3);
    const s1 = ((w2 >>> 17) | (w2 << 15)) ^ ((w2 >>> 19) | (w2 << 13)) ^ (w2 >>> 10);
    w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
  }

  let a = h[0];
  let b = h[1];
  let c = h[2];
  let d = h[3];
  let e = h[4];
  let f = h[5];
  let g = h[6];
  let hh = h[7];

  for (let i = 0; i < 64; i++) {
    const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
    const ch = (e & f) ^ (~e & g);
    const temp1 = (hh + S1 + ch + K[i] + w[i]) >>> 0;
    const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
    const maj = (a & b) ^ (a & c) ^ (b & c);
    const temp2 = (S0 + maj) >>> 0;

    hh = g;
    g = f;
    f = e;
    e = (d + temp1) >>> 0;
    d = c;
    c = b;
    b = a;
    a = (temp1 + temp2) >>> 0;
  }

  h[0] = (h[0] + a) >>> 0;
  h[1] = (h[1] + b) >>> 0;
  h[2] = (h[2] + c) >>> 0;
  h[3] = (h[3] + d) >>> 0;
  h[4] = (h[4] + e) >>> 0;
  h[5] = (h[5] + f) >>> 0;
  h[6] = (h[6] + g) >>> 0;
  h[7] = (h[7] + hh) >>> 0;
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim();
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
    throw new Error('Invalid hex string');
  }
  const bytes = new Uint8Array(clean.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

export function bytesToBigInt(bytes: Uint8Array): bigint {
  let v = 0n;
  for (let i = 0; i < bytes.length; i++) {
    v = (v << 8n) | BigInt(bytes[i]);
  }
  return v;
}

export function computeTargetBigInt(work: bigint): bigint {
  if (work < 2n) {
    throw new Error(`work must be >= 2, got ${work.toString()}`);
  }
  return TWO_TO_256 / work;
}

export function computeTargetBytes(work: bigint): Uint8Array {
  const target = computeTargetBigInt(work);
  const out = new Uint8Array(32);
  let remaining = target;
  for (let i = 31; i >= 0; i--) {
    out[i] = Number(remaining & 0xffn);
    remaining >>= 8n;
  }
  return out;
}

/**
 * Returns true iff hash < targetBytes (big-endian 256-bit unsigned integer comparison).
 */
export function meetsTarget(hash: Uint8Array, targetBytes: Uint8Array): boolean {
  if (hash.length !== 32 || targetBytes.length !== 32) {
    throw new Error('Both hash and targetBytes must be 32 bytes');
  }
  for (let i = 0; i < 32; i++) {
    if (hash[i] < targetBytes[i]) return true;
    if (hash[i] > targetBytes[i]) return false;
  }
  return false; // Equal to target is NOT strictly less than target.
}

/**
 * Partitions the 64-bit nonce space cleanly across threads:
 * nonce = BigInt(workerIndex) + step * BigInt(threadCount)
 */
export function nonceForStep(
  workerIndex: number,
  step: bigint,
  threadCount: number,
): bigint {
  if (!Number.isInteger(workerIndex) || workerIndex < 0) {
    throw new Error(`Invalid workerIndex: ${workerIndex}`);
  }
  if (!Number.isInteger(threadCount) || threadCount < 1) {
    throw new Error(`Invalid threadCount: ${threadCount}`);
  }
  if (workerIndex >= threadCount) {
    throw new Error(`workerIndex (${workerIndex}) must be < threadCount (${threadCount})`);
  }
  if (step < 0n) {
    throw new Error(`step must be >= 0, got ${step.toString()}`);
  }
  const nonce = BigInt(workerIndex) + step * BigInt(threadCount);
  if (nonce > MAX_UINT64) {
    throw new Error('uint64 nonce space exhausted');
  }
  return nonce;
}

/**
 * Builds canonical 40-byte PoW input: 32-byte raw challenge || 8-byte BE uint64 nonce.
 */
export function buildPowInput(challengeBytes: Uint8Array, nonce: bigint): Uint8Array {
  if (challengeBytes.length !== 32) {
    throw new Error(`Expected 32-byte challenge, got ${challengeBytes.length}`);
  }
  if (nonce < 0n || nonce > MAX_UINT64) {
    throw new Error(`Nonce out of uint64 range: ${nonce.toString()}`);
  }
  const input = new Uint8Array(40);
  input.set(challengeBytes, 0);
  const dv = new DataView(input.buffer);
  dv.setBigUint64(32, nonce, false);
  return input;
}

export function writeNonceBE(target40: Uint8Array, nonce: bigint): void {
  const dv = new DataView(target40.buffer, target40.byteOffset, target40.byteLength);
  dv.setBigUint64(32, nonce, false);
}
