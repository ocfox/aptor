import configSchema from './schema.json';
import { AppConfig, NormalizedAppConfig, Profile } from './types';
import { fetchSubscriptionsWithMeta } from './fetcher';
import { assemble } from './assemble';
import { aggregateUserInfoHeaders, fetchProfileUsage, formatUsageText } from './usage';
import { safeDecodeURIComponent } from './parser';

const SECURITY_HEADERS: Record<string, string> = {
  'Cache-Control': 'private, no-store',
  'X-Content-Type-Options': 'nosniff',
  'X-Robots-Tag': 'noindex, nofollow',
};

export function timingSafeEqual(a: string, b: string): boolean {
  if (typeof a !== 'string' || typeof b !== 'string') {
    return false;
  }
  const enc = new TextEncoder();
  const bufA = enc.encode(a);
  const bufB = enc.encode(b);
  const maxLen = Math.max(bufA.byteLength, bufB.byteLength);
  let diff = bufA.byteLength ^ bufB.byteLength;
  for (let i = 0; i < maxLen; i++) {
    const byteA = i < bufA.byteLength ? bufA[i] : 0;
    const byteB = i < bufB.byteLength ? bufB[i] : 0;
    diff |= byteA ^ byteB;
  }
  return diff === 0;
}

function findMatchingProfile(profiles: Profile[], key: string): Profile | undefined {
  if (!key) return undefined;
  let matched: Profile | undefined;
  for (const profile of profiles) {
    const secret = profile.secret_key;
    if (!secret) continue;
    if (timingSafeEqual(secret, key) && !matched) {
      matched = profile;
    }
  }
  return matched;
}

export function normalizeConfig(raw: AppConfig | Profile | Profile[] | Record<string, any>): NormalizedAppConfig {
  let rawProfiles: Profile[] = [];

  if (Array.isArray(raw)) {
    rawProfiles = raw;
  } else if (raw && typeof raw === 'object') {
    const obj = raw as Record<string, any>;
    if (Array.isArray(obj.profiles)) {
      rawProfiles = obj.profiles;
    } else if (obj.profiles && typeof obj.profiles === 'object') {
      rawProfiles = Object.entries(obj.profiles).map(([name, p]: [string, any]) => ({
        name: p?.name || name,
        ...p,
      }));
    } else if (obj.secret_key || obj.token) {
      rawProfiles = [obj as Profile];
    }
  }

  const profiles: Profile[] = rawProfiles.map(p => ({
    ...p,
    secret_key: p.token || p.secret_key || '',
    custom_nodes: p.custom_nodes || p.nodes || [],
  }));

  return {
    relay: (raw as AppConfig)?.relay,
    profiles,
    template: (raw as AppConfig)?.template,
  };
}

function encodeProfileTitle(name: string): string {
  // Encode non-ASCII names using base64: prefix supported by sing-box / Clash clients
  if (/^[\x20-\x7e]+$/.test(name)) {
    return name;
  }
  const bytes = new TextEncoder().encode(name);
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return `base64:${btoa(binary)}`;
}

function sanitizeErrorMessage(message: string): string {
  return message.replace(/https?:\/\/[^\s)]+/gi, raw => {
    try {
      return new URL(raw).host;
    } catch {
      return '[redacted-url]';
    }
  });
}

export async function handleRequest(
  request: Request,
  appConfig: NormalizedAppConfig
): Promise<Response> {
  if (request.method !== 'GET' && request.method !== 'HEAD') {
    return new Response('Method Not Allowed\n', {
      status: 405,
      headers: { Allow: 'GET, HEAD' },
    });
  }

  const isHead = request.method === 'HEAD';
  const url = new URL(request.url);
  const parts = url.pathname.split('/').filter(Boolean);

  // 1. Health check & Schema endpoints
  if (parts.length === 1 && (parts[0] === 'health' || parts[0] === 'healthz')) {
    return new Response(isHead ? null : 'OK\n', {
      status: 200,
      headers: { 'Content-Type': 'text/plain; charset=utf-8' },
    });
  }

  if (parts.length === 1 && (parts[0] === 'schema' || parts[0] === 'schema.json')) {
    return new Response(isHead ? null : JSON.stringify(configSchema, null, 2), {
      status: 200,
      headers: {
        'Content-Type': 'application/schema+json; charset=utf-8',
        'Cache-Control': 'public, max-age=86400',
      },
    });
  }

  // 2. Extract action/mode and secret key from path or query
  let isUsage = false;
  let mode = url.searchParams.get('mode') || '';
  let key = url.searchParams.get('key') || '';

  if (parts.length === 1) {
    key = safeDecodeURIComponent(parts[0]);
  } else if (parts.length === 2) {
    const p0 = safeDecodeURIComponent(parts[0]);
    const p1 = safeDecodeURIComponent(parts[1]);
    if (p0 === 'usage') {
      isUsage = true;
      key = p1;
    } else if (p1 === 'usage') {
      isUsage = true;
      key = p0;
    } else if (p0 === 'tun' || p0 === 'tproxy') {
      mode = p0;
      key = p1;
    } else if (p1 === 'tun' || p1 === 'tproxy') {
      key = p0;
      mode = p1;
    } else {
      return new Response(isHead ? null : 'Not Found\n', { status: 404 });
    }
  } else if (parts.length > 2 || !key) {
    return new Response(isHead ? null : 'Not Found\n', { status: 404 });
  }

  // 3. Find matching profile
  const profile = findMatchingProfile(appConfig.profiles, key);
  if (!profile) {
    return new Response(isHead ? null : 'Not Found\n', { status: 404 });
  }

  const relay = profile.relay || appConfig.relay;

  // 4. Handle /usage query (Plaintext by default, JSON on ?json / ?format=json / Accept: application/json)
  if (isUsage) {
    try {
      const accept = request.headers.get('accept') || '';
      const wantsJson =
        url.searchParams.get('format') === 'json' ||
        url.searchParams.has('json') ||
        (accept.includes('application/json') && !accept.includes('text/html'));

      const usageData = await fetchProfileUsage(profile.name, profile.subscriptions || [], relay);

      if (wantsJson) {
        return new Response(isHead ? null : JSON.stringify(usageData, null, 2), {
          status: 200,
          headers: {
            'Content-Type': 'application/json; charset=utf-8',
            ...SECURITY_HEADERS,
          },
        });
      }

      const textOutput = formatUsageText(usageData);
      return new Response(isHead ? null : textOutput, {
        status: 200,
        headers: {
          'Content-Type': 'text/plain; charset=utf-8',
          ...SECURITY_HEADERS,
        },
      });
    } catch (err: any) {
      console.error('[aptor] usage fetch error:', err);
      const safeMsg = sanitizeErrorMessage(err?.message || 'Usage fetch failed');
      return new Response(isHead ? null : `Error: ${safeMsg}\n`, {
        status: 500,
        headers: {
          'Content-Type': 'text/plain; charset=utf-8',
          ...SECURITY_HEADERS,
        },
      });
    }
  }

  const targetMode = (mode || profile.inbound_mode || 'tun').toLowerCase();
  if (targetMode !== 'tun' && targetMode !== 'tproxy') {
    return new Response(isHead ? null : 'Invalid mode: must be "tun" or "tproxy"\n', {
      status: 400,
      headers: {
        'Content-Type': 'text/plain; charset=utf-8',
        ...SECURITY_HEADERS,
      },
    });
  }

  // 5. Fetch subscriptions & assemble sing-box configuration
  try {
    const subResult = await fetchSubscriptionsWithMeta(
      profile.subscriptions || [],
      relay,
      profile.rename ?? true
    );
    const output = assemble({
      template: profile.template || appConfig.template,
      mode: targetMode,
      customNodes: profile.custom_nodes || [],
      subNodes: subResult.nodes,
      rules: profile.rules,
      rule_set: profile.rule_set || profile.rule_sets,
      defaultOutbound: profile.default_outbound,
      groupDefaults: profile.group_defaults,
      urltest: profile.urltest,
    });

    const headers: Record<string, string> = {
      'Content-Type': 'application/json; charset=utf-8',
      ...SECURITY_HEADERS,
    };

    const userInfoHeader = aggregateUserInfoHeaders(subResult.userInfoHeaders);
    if (userInfoHeader) {
      headers['Subscription-Userinfo'] = userInfoHeader;
    }
    if (profile.name) {
      headers['Profile-Title'] = encodeProfileTitle(profile.name);
    }

    return new Response(isHead ? null : JSON.stringify(output, null, 2), {
      status: 200,
      headers,
    });
  } catch (err: any) {
    console.error('[aptor] assembly error:', err);
    const safeMsg = sanitizeErrorMessage(err?.message || 'Internal Server Error');
    return new Response(isHead ? null : safeMsg, {
      status: 502,
      headers: {
        'Content-Type': 'text/plain; charset=utf-8',
        ...SECURITY_HEADERS,
      },
    });
  }
}
