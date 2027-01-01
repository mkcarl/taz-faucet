import { describe, expect, it } from 'vitest';
import {
  Sha256Fixed40Hasher,
  buildPowInput,
  bytesToBigInt,
  bytesToHex,
  computeTargetBigInt,
  computeTargetBytes,
  hexToBytes,
  meetsTarget,
  nonceForStep,
  sha256,
  writeNonceBE,
} from '../src/lib/pow.ts';

async function webCryptoSha256Hex(data: Uint8Array): Promise<string> {
  const copy = new Uint8Array(data.length);
  copy.set(data);
  const digest = await globalThis.crypto.subtle.digest('SHA-256', copy.buffer);
  return bytesToHex(new Uint8Array(digest));
}

describe('pure-JS FIPS 180-4 SHA-256', () => {
  it('matches NIST FIPS 180-4 standard test vectors', () => {
    const enc = new TextEncoder();

    expect(bytesToHex(sha256(new Uint8Array(0)))).toBe(
      'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    );

    expect(bytesToHex(sha256(enc.encode('abc')))).toBe(
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    );

    expect(
      bytesToHex(
        sha256(
          enc.encode('abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq'),
        ),
      ),
    ).toBe('248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1');

    const longInput = enc.encode(
      'abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu',
    );
    expect(bytesToHex(sha256(longInput))).toBe(
      'cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1',
    );
  });

  it('matches WebCrypto SHA-256 for canonical 40-byte challenge || BE uint64 nonce', async () => {
    const challenge = hexToBytes(
      '00112233445566778899aabbccddeeff0123456789abcdefdeadbeefcafebabe',
    );
    const hasher = new Sha256Fixed40Hasher();
    const out32 = new Uint8Array(32);

    const nonces = [0n, 1n, 255n, 0x0102030405060708n, 0xffffffffffffffffn];
    for (const nonce of nonces) {
      const input40 = buildPowInput(challenge, nonce);
      expect(input40.length).toBe(40);
      expect(input40.slice(0, 32)).toEqual(challenge);

      const expectedHex = await webCryptoSha256Hex(input40);

      expect(bytesToHex(sha256(input40))).toBe(expectedHex);

      hasher.hashInto(input40, out32);
      expect(bytesToHex(out32)).toBe(expectedHex);
    }
  });
});

describe('thread nonce partitioning', () => {
  it('partitions nonces disjointly and covers 0..N-1 completely', () => {
    const threadCount = 5;
    const stepsPerThread = 20;
    const seen = new Set<bigint>();

    for (let w = 0; w < threadCount; w++) {
      for (let k = 0n; k < BigInt(stepsPerThread); k++) {
        const n = nonceForStep(w, k, threadCount);
        expect(seen.has(n)).toBe(false);
        seen.add(n);
      }
    }

    expect(seen.size).toBe(threadCount * stepsPerThread);
    for (let i = 0n; i < BigInt(threadCount * stepsPerThread); i++) {
      expect(seen.has(i)).toBe(true);
    }
  });

  it('supports >32-bit nonces via BigInt arithmetic', () => {
    const n = nonceForStep(3, 1n << 34n, 4);
    expect(n).toBe(3n + (1n << 36n));
  });

  it('rejects invalid workerIndex or threadCount', () => {
    expect(() => nonceForStep(-1, 0n, 4)).toThrow();
    expect(() => nonceForStep(4, 0n, 4)).toThrow();
    expect(() => nonceForStep(0, 0n, 0)).toThrow();
    expect(() => nonceForStep(0, -1n, 4)).toThrow();
  });
});

describe('256-bit target computation and comparison', () => {
  it('rejects work < 2', () => {
    expect(() => computeTargetBigInt(0n)).toThrow();
    expect(() => computeTargetBigInt(1n)).toThrow();
    expect(() => computeTargetBytes(1n)).toThrow();
  });

  it('enforces strict hash < floor(2^256 / work)', () => {
    const target2 = computeTargetBytes(2n);
    expect(target2[0]).toBe(0x80);
    for (let i = 1; i < 32; i++) {
      expect(target2[i]).toBe(0);
    }

    // Equal to target fails strict '<'
    expect(meetsTarget(target2, target2)).toBe(false);

    // target - 1 passes
    const below = new Uint8Array(32).fill(0xff);
    below[0] = 0x7f;
    expect(meetsTarget(below, target2)).toBe(true);

    // target + 1 fails
    const above = new Uint8Array(target2);
    above[31] = 1;
    expect(meetsTarget(above, target2)).toBe(false);
  });

  it('computes exact target for BASE_SHARE_WORK = 8,000,000', () => {
    const work = 8_000_000n;
    const expectedBig = (1n << 256n) / work;
    const targetBytes = computeTargetBytes(work);
    expect(bytesToBigInt(targetBytes)).toBe(expectedBig);
  });

  it('finds a valid share across partitioned threads matching WebCrypto verification', async () => {
    const challenge = hexToBytes(
      'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
    );
    const work = 32n;
    const targetBig = computeTargetBigInt(work);
    const targetBytes = computeTargetBytes(work);
    const threadCount = 4;

    const hasher = new Sha256Fixed40Hasher();
    const input40 = new Uint8Array(40);
    input40.set(challenge, 0);
    const out32 = new Uint8Array(32);

    let found: { workerIndex: number; nonce: bigint; hashHex: string } | null = null;

    for (let step = 0n; step < 500n && !found; step++) {
      for (let workerIndex = 0; workerIndex < threadCount; workerIndex++) {
        const nonce = nonceForStep(workerIndex, step, threadCount);
        writeNonceBE(input40, nonce);
        hasher.hashInto(input40, out32);
        if (meetsTarget(out32, targetBytes)) {
          found = { workerIndex, nonce, hashHex: bytesToHex(out32) };
          break;
        }
      }
    }

    expect(found).not.toBeNull();
    const verifyInput = buildPowInput(challenge, found!.nonce);
    const expectedHex = await webCryptoSha256Hex(verifyInput);
    expect(expectedHex).toBe(found!.hashHex);
    expect(bytesToBigInt(hexToBytes(expectedHex)) < targetBig).toBe(true);
  });
});
