import type {
  ApiErrorEnvelope,
  ClaimCreateResponse,
  ClaimStatusResponse,
  SessionStartResponse,
  SessionStateResponse,
  ShareSubmitResponse,
  StatsResponse,
} from '../types/api.ts';

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly retryAfterSeconds?: number;

  constructor(
    status: number,
    code: string,
    message: string,
    retryAfterSeconds?: number,
  ) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.retryAfterSeconds = retryAfterSeconds;
  }
}

async function requestJson<T>(
  input: string,
  init: RequestInit = {},
): Promise<T> {
  const headers = new Headers(init.headers);
  if (init.body !== undefined && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }

  const resp = await fetch(input, {
    ...init,
    headers,
    cache: 'no-store',
  });

  const text = await resp.text();
  let parsed: unknown = null;
  if (text) {
    try {
      parsed = JSON.parse(text);
    } catch {
      if (!resp.ok) {
        throw new ApiError(resp.status, 'http_error', resp.statusText || 'Request failed');
      }
      throw new ApiError(resp.status, 'invalid_response', 'Invalid JSON response from server');
    }
  }

  if (!resp.ok) {
    const errBody = parsed as Partial<ApiErrorEnvelope> | null;
    if (errBody && errBody.error) {
      throw new ApiError(
        resp.status,
        errBody.error.code || 'unknown_error',
        errBody.error.message || resp.statusText || 'Request failed',
        errBody.error.retryAfterSeconds,
      );
    }
    throw new ApiError(resp.status, 'http_error', resp.statusText || 'Request failed');
  }

  return parsed as T;
}

export function fetchStats(): Promise<StatsResponse> {
  return requestJson<StatsResponse>('/api/stats');
}

export function submitDirectClaim(
  address: string,
  turnstileToken: string,
): Promise<ClaimCreateResponse> {
  return requestJson<ClaimCreateResponse>('/api/claim', {
    method: 'POST',
    body: JSON.stringify({ address, turnstileToken }),
  });
}

export function submitSessionClaim(
  sessionId: string,
  sessionToken: string,
): Promise<ClaimCreateResponse> {
  return requestJson<ClaimCreateResponse>('/api/claim', {
    method: 'POST',
    headers: {
      'X-Session-Token': sessionToken,
    },
    body: JSON.stringify({ sessionId }),
  });
}

export function fetchClaimStatus(claimId: string): Promise<ClaimStatusResponse> {
  return requestJson<ClaimStatusResponse>(
    `/api/claim/${encodeURIComponent(claimId)}`,
  );
}

export function startPowSession(
  address: string,
  turnstileToken: string,
): Promise<SessionStartResponse> {
  return requestJson<SessionStartResponse>('/api/session/start', {
    method: 'POST',
    body: JSON.stringify({ address, turnstileToken }),
  });
}

export function fetchPowSession(
  sessionId: string,
  sessionToken: string,
): Promise<SessionStateResponse> {
  return requestJson<SessionStateResponse>(
    `/api/session/${encodeURIComponent(sessionId)}`,
    {
      headers: {
        'X-Session-Token': sessionToken,
      },
    },
  );
}

export function submitPowShare(
  sessionId: string,
  sessionToken: string,
  challengeHex: string,
  nonce: string,
): Promise<ShareSubmitResponse> {
  return requestJson<ShareSubmitResponse>(
    `/api/session/${encodeURIComponent(sessionId)}/share`,
    {
      method: 'POST',
      headers: {
        'X-Session-Token': sessionToken,
      },
      body: JSON.stringify({ challengeHex, nonce }),
    },
  );
}
