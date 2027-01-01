const ZAT_PER_TAZ = 100_000_000;

export function formatZatAsTaz(zat: number): string {
  if (!Number.isFinite(zat) || zat <= 0) {
    return '0.00000000';
  }
  const whole = Math.floor(zat / ZAT_PER_TAZ);
  const frac = Math.floor(zat % ZAT_PER_TAZ);
  return `${whole}.${String(frac).padStart(8, '0')}`;
}

export function formatTazShort(tazStr: string): string {
  if (!tazStr.includes('.')) return tazStr;
  const trimmed = tazStr.replace(/(\.\d*?[1-9])0+$/, '$1').replace(/\.0+$/, '');
  return trimmed;
}

export function formatHashrate(hps: number): string {
  if (!Number.isFinite(hps) || hps <= 0) return '0 H/s';
  if (hps >= 1_000_000) return `${(hps / 1_000_000).toFixed(2)} MH/s`;
  if (hps >= 1_000) return `${(hps / 1_000).toFixed(1)} kH/s`;
  if (hps >= 10) return `${hps.toFixed(0)} H/s`;
  return `${hps.toFixed(2)} H/s`;
}

export function formatDuration(seconds: number): string {
  const s = Math.max(0, Math.floor(seconds));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const rem = s % 60;
  if (h > 0) return `${h}h ${m}m ${rem}s`;
  if (m > 0) return `${m}m ${rem}s`;
  return `${rem}s`;
}

export function formatNumber(n: number): string {
  return new Intl.NumberFormat('en-US').format(Math.max(0, Math.floor(n)));
}

export function formatTimestamp(unixSec: number): string {
  if (!unixSec) return '—';
  return new Date(unixSec * 1000).toLocaleString();
}
