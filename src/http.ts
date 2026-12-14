import { RelayConfig } from './types';

export interface FetchFallbackOptions {
  timeoutMs?: number;
  relayTimeoutMs?: number;
  directCacheTtl?: number;
  userAgent?: string;
}

export interface FetchFallbackResult {
  response: Response;
  viaRelay: boolean;
}

const DEFAULT_TIMEOUT_MS = 8000;
const DEFAULT_RELAY_TIMEOUT_MS = 15000;

/**
 * Redacts path tokens and query parameters from a URL for safe error messages.
 */
export function sanitizeUrl(rawUrl: string): string {
  try {
    return new URL(rawUrl).host;
  } catch {
    return '[invalid-url]';
  }
}

/**
 * Builds the relay request URL while preserving any base path configured on `relayUrl`.
 */
export function buildRelayUrl(relayUrl: string, targetUrl: string): string {
  const target = new URL(targetUrl);
  const relayReq = new URL(relayUrl);
  const basePath = relayReq.pathname.replace(/\/+$/, '');
  relayReq.pathname = basePath ? `${basePath}${target.pathname}` : target.pathname;
  relayReq.search = target.search;
  return relayReq.toString();
}

function createTimeoutSignal(timeoutMs: number): AbortSignal | undefined {
  if (typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function') {
    return AbortSignal.timeout(timeoutMs);
  }
  return undefined;
}

function isHtmlChallenge(res: Response): boolean {
  const ct = res.headers.get('content-type')?.toLowerCase() || '';
  return ct.includes('text/html');
}

async function performFetch(
  url: string,
  headers: Record<string, string>,
  timeoutMs: number,
  cacheTtl?: number
): Promise<Response> {
  const init: RequestInit & { cf?: Record<string, unknown> } = {
    headers,
    signal: createTimeoutSignal(timeoutMs),
  };

  // Only cache direct URL fetches at the edge. Relay requests identify the upstream
  // via X-Target-Host, so caching by relay URL without Vary risks cross-host collisions.
  if (cacheTtl && cacheTtl > 0) {
    init.cf = { cacheTtl, cacheEverything: true };
  }

  return fetch(url, init);
}

/**
 * Fetches `targetUrl` directly from the edge, falling back to `relay` on network errors,
 * timeouts, non-2xx responses, or HTML challenge pages.
 */
export async function fetchWithRelayFallback(
  targetUrl: string,
  relay?: RelayConfig,
  options: FetchFallbackOptions = {}
): Promise<FetchFallbackResult> {
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const relayTimeoutMs = options.relayTimeoutMs ?? options.timeoutMs ?? DEFAULT_RELAY_TIMEOUT_MS;
  const userAgent = options.userAgent ?? 'sing-box';
  const safeHost = sanitizeUrl(targetUrl);

  let directError: string | null = null;

  try {
    const res = await performFetch(
      targetUrl,
      { 'User-Agent': userAgent },
      timeoutMs,
      options.directCacheTtl
    );

    if (res.ok && !isHtmlChallenge(res)) {
      return { response: res, viaRelay: false };
    }

    directError = res.ok
      ? 'Unexpected text/html response'
      : `HTTP ${res.status} ${res.statusText}`.trim();
    await res.body?.cancel().catch(() => {});
  } catch (err: any) {
    directError = err?.message || String(err);
  }

  if (!relay?.url) {
    throw new Error(`Failed to fetch ${safeHost}: ${directError}`);
  }

  try {
    const target = new URL(targetUrl);
    const relayReqUrl = buildRelayUrl(relay.url, targetUrl);
    const headers: Record<string, string> = {
      'User-Agent': userAgent,
      'X-Target-Host': target.host,
    };
    if (relay.token) {
      headers['Authorization'] = `Bearer ${relay.token}`;
    }

    const relayRes = await performFetch(relayReqUrl, headers, relayTimeoutMs);
    if (!relayRes.ok) {
      await relayRes.body?.cancel().catch(() => {});
      throw new Error(`HTTP ${relayRes.status} ${relayRes.statusText}`.trim());
    }
    if (isHtmlChallenge(relayRes)) {
      await relayRes.body?.cancel().catch(() => {});
      throw new Error('Unexpected text/html response');
    }

    return { response: relayRes, viaRelay: true };
  } catch (relayErr: any) {
    const relayMsg = relayErr?.message || String(relayErr);
    throw new Error(`Failed to fetch ${safeHost} (Direct: ${directError}, Relay: ${relayMsg})`);
  }
}
