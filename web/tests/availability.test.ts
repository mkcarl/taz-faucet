import { describe, expect, it } from 'vitest';
import {
  evaluateAvailability,
  inspectAddressHint,
  parseTazToZat,
} from '../src/lib/availability.ts';
import type { StatsResponse } from '../src/types/api.ts';

function baseStats(overrides: Partial<StatsResponse> = {}): StatsResponse {
  return {
    powEnabled: true,
    powAlgorithm: 'sha256-v1',
    turnstileEnabled: true,
    turnstileSiteKey: 'site-key',
    returnAddress: '',
    fixedClaimTaz: '0.05000000',
    maxClaimTaz: '0.20000000',
    minPayoutTaz: '0.01000000',
    dailyCapTaz: '10.00000000',
    remainingDailyCapTaz: '10.00000000',
    shareRewardZat: 125_000,
    maxShares: 160,
    baseShareWork: 8_000_000,
    minMaxClaimSeconds: 90,
    claimCooldownSeconds: 86_400,
    queuedClaims: 0,
    maxPendingClaims: 50,
    synced: true,
    spendableTaz: '5.00000000',
    readyNoteCount: 8,
    chainTipHeight: 4_806_438,
    walletSyncedHeight: 4_806_438,
    ...overrides,
  };
}

describe('parseTazToZat', () => {
  it('parses exact decimal strings without floating-point drift', () => {
    expect(parseTazToZat('0')).toBe(0);
    expect(parseTazToZat('0.00000001')).toBe(1);
    expect(parseTazToZat('0.1')).toBe(10_000_000);
    expect(parseTazToZat('1.23456789')).toBe(123_456_789);
    expect(parseTazToZat('10.00000000')).toBe(1_000_000_000);
    expect(parseTazToZat('invalid')).toBe(0);
    expect(parseTazToZat('')).toBe(0);
  });
});

describe('evaluateAvailability', () => {
  it('reports offline when stats request fails with no cached stats', () => {
    const v = evaluateAvailability(null, 'Network error');
    expect(v.level).toBe('unavailable');
    expect(v.title).toBe('Offline');
    expect(v.ctaDisabledReason).toBe('Unavailable — Faucet Offline');
    expect(v.capRemainingPct).toBe(0);
  });

  it('reports loading before initial stats arrive', () => {
    const v = evaluateAvailability(null, '');
    expect(v.level).toBe('loading');
    expect(v.ctaDisabledReason).toBe('Checking Status…');
  });

  it('reports node syncing when synced is false', () => {
    const v = evaluateAvailability(
      baseStats({ synced: false, walletSyncedHeight: 4_800_000 }),
      '',
    );
    expect(v.level).toBe('unavailable');
    expect(v.title).toBe('Unavailable — Node Syncing');
    expect(v.detail).toContain('4,800,000');
    expect(v.detail).toContain('4,806,438');
  });

  it('reports wallet empty when spendable balance is below minimum needed', () => {
    const vM2 = evaluateAvailability(baseStats({ spendableTaz: '0.00500000' }), '');
    expect(vM2.level).toBe('unavailable');
    expect(vM2.title).toBe('Unavailable — Wallet Empty');

    const vM1 = evaluateAvailability(
      baseStats({ powEnabled: false, fixedClaimTaz: '0.10000000', spendableTaz: '0.05000000' }),
      '',
    );
    expect(vM1.level).toBe('unavailable');
    expect(vM1.title).toBe('Unavailable — Wallet Empty');
  });

  it('reports 24h cap reached when remaining cap is below minimum needed', () => {
    const v = evaluateAvailability(
      baseStats({ remainingDailyCapTaz: '0.00500000' }),
      '',
    );
    expect(v.level).toBe('unavailable');
    expect(v.title).toBe('Unavailable — 24h Cap Reached');
    expect(v.capRemainingPct).toBeCloseTo(0.05, 5);
  });

  it('reports queue full when queuedClaims reaches maxPendingClaims', () => {
    const v = evaluateAvailability(
      baseStats({ queuedClaims: 50, maxPendingClaims: 50 }),
      '',
    );
    expect(v.level).toBe('unavailable');
    expect(v.title).toBe('Unavailable — Queue Full');
  });

  it('reports limited availability when balance or cap is below target max', () => {
    const v = evaluateAvailability(
      baseStats({ remainingDailyCapTaz: '0.08000000', maxClaimTaz: '0.20000000' }),
      '',
    );
    expect(v.level).toBe('limited');
    expect(v.title).toBe('Limited Availability');
    expect(v.detail).toContain('0.08 TAZ');
    expect(v.ctaDisabledReason).toBeNull();
  });

  it('reports operational in both PoW (M2) and direct claim (M1) modes', () => {
    const vM2 = evaluateAvailability(baseStats(), '');
    expect(vM2.level).toBe('operational');
    expect(vM2.title).toBe('Operational — Ready to Dispense');
    expect(vM2.detail).toContain('0.01–0.2 TAZ via sha256-v1');
    expect(vM2.ctaDisabledReason).toBeNull();
    expect(vM2.capRemainingPct).toBe(100);

    const vM1 = evaluateAvailability(baseStats({ powEnabled: false }), '');
    expect(vM1.level).toBe('operational');
    expect(vM1.detail).toContain('0.05 TAZ direct payout');
    expect(vM1.ctaDisabledReason).toBeNull();
  });
});

describe('inspectAddressHint', () => {
  it('returns null for empty or very short input', () => {
    expect(inspectAddressHint('')).toBeNull();
    expect(inspectAddressHint('   ')).toBeNull();
    expect(inspectAddressHint('ut')).toBeNull();
  });

  it('accepts valid testnet prefixes', () => {
    expect(inspectAddressHint('utest1qqqq')?.kind).toBe('valid');
    expect(inspectAddressHint('ztestsapling1qqqq')?.kind).toBe('valid');
    expect(inspectAddressHint('tmAbcd1234')?.kind).toBe('valid');
    expect(inspectAddressHint('t2Abcd1234')?.kind).toBe('valid');
  });

  it('rejects mainnet, regtest, unsupported, and whitespace addresses', () => {
    for (const bad of [
      'u1mainnet',
      'zs1mainnet',
      't1mainnet',
      't3mainnet',
      'uregtest1abc',
      'zregtestsapling1abc',
      'textest1abc',
      'uviewtest1abc',
      'uivktest1abc',
      'zt1sprout',
      'zc1sprout',
      'utest1 bad space',
    ]) {
      const hint = inspectAddressHint(bad);
      expect(hint?.kind, bad).toBe('error');
      expect(hint?.blocksSubmit, bad).toBe(true);
    }
  });

  it('soft-warns on unrecognized prefixes without blocking submit', () => {
    const hint = inspectAddressHint('abcd1234');
    expect(hint?.kind).toBe('warn');
    expect(hint?.blocksSubmit).toBe(false);
  });
});
