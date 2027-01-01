import type { StatsResponse } from '../types/api.ts';
import { formatNumber, formatTazShort, formatZatAsTaz } from './format.ts';

export type AvailabilityLevel = 'loading' | 'operational' | 'limited' | 'unavailable';

export interface AvailabilityVerdict {
  level: AvailabilityLevel;
  title: string;
  detail: string;
  ctaDisabledReason: string | null;
  capRemainingPct: number;
}

export type AddressHintKind = 'valid' | 'warn' | 'error';

export interface AddressHint {
  kind: AddressHintKind;
  text: string;
  blocksSubmit: boolean;
}

/**
 * Exact decimal TAZ string -> integer zatoshi without floating-point rounding.
 */
export function parseTazToZat(raw: string): number {
  const s = (raw || '').trim();
  if (!s) return 0;
  const match = /^(\d+)(?:\.(\d+))?$/.exec(s);
  if (!match) return 0;
  const whole = Number.parseInt(match[1], 10);
  const fracRaw = (match[2] || '').slice(0, 8).padEnd(8, '0');
  const frac = Number.parseInt(fracRaw, 10);
  if (!Number.isFinite(whole) || !Number.isFinite(frac)) return 0;
  return whole * 100_000_000 + frac;
}

/**
 * Computes a single unambiguous availability verdict so users know in <1s
 * whether the faucet can actually dispense TAZ right now.
 */
export function evaluateAvailability(
  stats: StatsResponse | null,
  statsError: string,
): AvailabilityVerdict {
  if (statsError && !stats) {
    return {
      level: 'unavailable',
      title: 'Offline',
      detail: `Cannot reach faucet API (${statsError}).`,
      ctaDisabledReason: 'Unavailable — Faucet Offline',
      capRemainingPct: 0,
    };
  }

  if (!stats) {
    return {
      level: 'loading',
      title: 'Checking faucet status…',
      detail: 'Querying Zcash testnet node and wallet status.',
      ctaDisabledReason: 'Checking Status…',
      capRemainingPct: 0,
    };
  }

  const dailyCapZat = parseTazToZat(stats.dailyCapTaz);
  const remainingCapZat = parseTazToZat(stats.remainingDailyCapTaz);
  const spendableZat = parseTazToZat(stats.spendableTaz);
  const minNeededZat = stats.powEnabled
    ? parseTazToZat(stats.minPayoutTaz)
    : parseTazToZat(stats.fixedClaimTaz);
  const targetMaxZat = stats.powEnabled
    ? parseTazToZat(stats.maxClaimTaz)
    : parseTazToZat(stats.fixedClaimTaz);

  const capRemainingPct =
    dailyCapZat > 0
      ? Math.max(0, Math.min(100, (remainingCapZat / dailyCapZat) * 100))
      : 0;

  if (!stats.synced) {
    return {
      level: 'unavailable',
      title: 'Unavailable — Node Syncing',
      detail: `Wallet #${formatNumber(stats.walletSyncedHeight)} / Chain #${formatNumber(
        stats.chainTipHeight,
      )}. Claims resume automatically once synchronized.`,
      ctaDisabledReason: 'Unavailable — Node Syncing',
      capRemainingPct,
    };
  }

  if (spendableZat < minNeededZat) {
    return {
      level: 'unavailable',
      title: 'Unavailable — Wallet Empty',
      detail: `Hot wallet has ${formatTazShort(stats.spendableTaz)} TAZ spendable (needs at least ${formatTazShort(
        formatZatAsTaz(minNeededZat),
      )} TAZ). Awaiting refill.`,
      ctaDisabledReason: 'Unavailable — Wallet Empty',
      capRemainingPct,
    };
  }

  if (remainingCapZat < minNeededZat) {
    return {
      level: 'unavailable',
      title: 'Unavailable — 24h Cap Reached',
      detail: `Rolling 24h limit (${formatTazShort(
        stats.dailyCapTaz,
      )} TAZ) is exhausted. Capacity opens automatically as older claims age out.`,
      ctaDisabledReason: 'Unavailable — 24h Cap Reached',
      capRemainingPct,
    };
  }

  if (stats.queuedClaims >= stats.maxPendingClaims) {
    return {
      level: 'unavailable',
      title: 'Unavailable — Queue Full',
      detail: `Payout queue is at capacity (${stats.queuedClaims} / ${stats.maxPendingClaims}). Try again shortly.`,
      ctaDisabledReason: 'Unavailable — Queue Full',
      capRemainingPct,
    };
  }

  const effectiveMaxZat = Math.min(spendableZat, remainingCapZat, targetMaxZat);
  if (effectiveMaxZat < targetMaxZat) {
    return {
      level: 'limited',
      title: 'Limited Availability',
      detail: `Usable now — up to ${formatTazShort(
        formatZatAsTaz(effectiveMaxZat),
      )} TAZ available before cap or wallet balance is reached.`,
      ctaDisabledReason: null,
      capRemainingPct,
    };
  }

  const amountSummary = stats.powEnabled
    ? `${formatTazShort(stats.minPayoutTaz)}–${formatTazShort(stats.maxClaimTaz)} TAZ via ${stats.powAlgorithm}`
    : `${formatTazShort(stats.fixedClaimTaz)} TAZ direct payout`;

  return {
    level: 'operational',
    title: 'Operational — Ready to Dispense',
    detail: `${amountSummary} · ${formatTazShort(
      stats.remainingDailyCapTaz,
    )} TAZ left in 24h cap · ${formatTazShort(stats.spendableTaz)} TAZ in hot wallet.`,
    ctaDisabledReason: null,
    capRemainingPct,
  };
}

/**
 * Lightweight client-side prefix hint (server performs full ZIP-316/Bech32/Base58 validation).
 */
export function inspectAddressHint(raw: string): AddressHint | null {
  const s = raw.trim();
  if (!s) return null;

  if (/\s/.test(s)) {
    return {
      kind: 'error',
      text: 'Address cannot contain whitespace.',
      blocksSubmit: true,
    };
  }

  const lower = s.toLowerCase();

  if (lower.startsWith('utest1')) {
    return {
      kind: 'valid',
      text: 'Testnet Unified Address detected (Orchard shielded payout)',
      blocksSubmit: false,
    };
  }
  if (lower.startsWith('ztestsapling1')) {
    return {
      kind: 'valid',
      text: 'Testnet Sapling address detected (shielded payout)',
      blocksSubmit: false,
    };
  }
  if (s.startsWith('tm') && s.length >= 4) {
    return {
      kind: 'valid',
      text: 'Testnet transparent P2PKH address detected',
      blocksSubmit: false,
    };
  }
  if (s.startsWith('t2') && s.length >= 4) {
    return {
      kind: 'valid',
      text: 'Testnet transparent P2SH address detected',
      blocksSubmit: false,
    };
  }

  if (
    lower.startsWith('u1') ||
    lower.startsWith('zs1') ||
    s.startsWith('t1') ||
    s.startsWith('t3')
  ) {
    return {
      kind: 'error',
      text: 'Mainnet address detected — only Zcash testnet addresses (utest1…, ztestsapling1…, tm…, t2…) are accepted.',
      blocksSubmit: true,
    };
  }

  if (lower.startsWith('uregtest1') || lower.startsWith('zregtestsapling1')) {
    return {
      kind: 'error',
      text: 'Regtest address detected — only Zcash testnet addresses are accepted.',
      blocksSubmit: true,
    };
  }

  if (
    lower.startsWith('textest1') ||
    lower.startsWith('uviewtest1') ||
    lower.startsWith('uivktest1') ||
    s.startsWith('zt') ||
    s.startsWith('zc')
  ) {
    return {
      kind: 'error',
      text: 'Unsupported address type — use utest1…, ztestsapling1…, tm…, or t2….',
      blocksSubmit: true,
    };
  }

  if (s.length >= 4) {
    return {
      kind: 'warn',
      text: 'Expected a Zcash testnet address starting with utest1…, ztestsapling1…, tm…, or t2…',
      blocksSubmit: false,
    };
  }

  return null;
}
