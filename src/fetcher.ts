import { SubscriptionInput, NormalizedSubscription, RelayConfig } from './types';
import { fetchWithRelayFallback, sanitizeUrl } from './http';
import { parseSubscriptionContent } from './parser';

export interface SubscriptionFetchResult {
  nodes: Record<string, any>[];
  userInfoHeader?: string;
}

export interface SubscriptionsFetchResult {
  nodes: Record<string, any>[];
  userInfoHeaders: string[];
  warnings: string[];
}

export function normalizeSubscription(
  sub: SubscriptionInput,
  defaultRename = true
): NormalizedSubscription {
  if (typeof sub === 'string') {
    return { url: sub, groups: ['Proxy'], rename: defaultRename };
  }
  const toArray = (v?: string | string[]) => {
    if (!v) return undefined;
    return Array.isArray(v) ? v.filter(Boolean) : [v];
  };

  return {
    name: sub.name,
    url: sub.url,
    tag_prefix: sub.tag_prefix,
    groups: sub.groups && sub.groups.length > 0 ? sub.groups : ['Proxy'],
    exclude: toArray(sub.exclude),
    include: toArray(sub.include),
    rename: sub.rename ?? defaultRename,
  };
}

export async function fetchSubscriptionWithMeta(
  sub: NormalizedSubscription,
  relay?: RelayConfig
): Promise<SubscriptionFetchResult> {
  const { response } = await fetchWithRelayFallback(sub.url, relay, {
    directCacheTtl: 600,
  });

  const userInfoHeader = response.headers.get('subscription-userinfo') || undefined;
  const text = await response.text();
  let rawNodes = parseSubscriptionContent(text);

  if (sub.exclude && sub.exclude.length > 0) {
    rawNodes = rawNodes.filter(node => {
      const tag = String(node.tag || '');
      const server = String(node.server || '');
      const hay = `${tag} ${server}`.toLowerCase();
      return !sub.exclude!.some(kw => hay.includes(kw.toLowerCase()));
    });
  }

  if (sub.include && sub.include.length > 0) {
    rawNodes = rawNodes.filter(node => {
      const tag = String(node.tag || '');
      const server = String(node.server || '');
      const hay = `${tag} ${server}`.toLowerCase();
      return sub.include!.some(kw => hay.includes(kw.toLowerCase()));
    });
  }

  const nodes = rawNodes.map(node => ({
    ...node,
    ...(sub.tag_prefix && { _tag_prefix: sub.tag_prefix }),
    ...(sub.rename === false && { _rename: false }),
    _groups: sub.groups,
  }));

  return { nodes, userInfoHeader };
}

export async function fetchSubscription(
  sub: NormalizedSubscription,
  relay?: RelayConfig
): Promise<Record<string, any>[]> {
  const result = await fetchSubscriptionWithMeta(sub, relay);
  return result.nodes;
}

export async function fetchSubscriptionsWithMeta(
  subscriptions: SubscriptionInput[],
  relay?: RelayConfig,
  defaultRename = true
): Promise<SubscriptionsFetchResult> {
  const normalized = subscriptions.map(s => normalizeSubscription(s, defaultRename));
  const results = await Promise.allSettled(
    normalized.map(sub => fetchSubscriptionWithMeta(sub, relay))
  );

  const allNodes: Record<string, any>[] = [];
  const userInfoHeaders: string[] = [];
  const warnings: string[] = [];
  let lastError: Error | null = null;

  results.forEach((result, idx) => {
    if (result.status === 'fulfilled') {
      allNodes.push(...result.value.nodes);
      if (result.value.userInfoHeader) {
        userInfoHeaders.push(result.value.userInfoHeader);
      }
    } else {
      const err = result.reason instanceof Error ? result.reason : new Error(String(result.reason));
      lastError = err;
      const label = normalized[idx].name || sanitizeUrl(normalized[idx].url);
      const msg = `${label}: ${err.message}`;
      warnings.push(msg);
      console.warn('[aptor] subscription fetch warning:', msg);
    }
  });

  if (allNodes.length === 0 && lastError) {
    throw lastError;
  }

  return { nodes: allNodes, userInfoHeaders, warnings };
}

export async function fetchSubscriptions(
  subscriptions: SubscriptionInput[],
  relay?: RelayConfig,
  defaultRename = true
): Promise<Record<string, any>[]> {
  const result = await fetchSubscriptionsWithMeta(subscriptions, relay, defaultRename);
  return result.nodes;
}
