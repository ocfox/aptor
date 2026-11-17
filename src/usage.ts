import { SubscriptionInput, RelayConfig } from './types';
import { normalizeSubscription } from './fetcher';
import { fetchWithRelayFallback } from './http';
import { decodeBase64Flexible, safeDecodeURIComponent } from './parser';

export interface UserInfoFields {
  upload: number;
  download: number;
  total: number;
  expire?: number;
}

export interface SubscriptionUsage {
  name?: string;
  url: string;
  upload: number;
  download: number;
  used: number;
  total: number;
  remaining: number;
  upload_formatted: string;
  download_formatted: string;
  used_formatted: string;
  total_formatted: string;
  remaining_formatted: string;
  usage_percent: string;
  expire?: number;
  expire_time?: string;
  has_info: boolean;
  error?: string;
}

export interface ProfileUsageResult {
  profile?: string;
  summary: {
    total_used_formatted: string;
    total_limit_formatted: string;
    total_remaining_formatted: string;
    total_usage_percent: string;
    total_used_bytes: number;
    total_limit_bytes: number;
    total_remaining_bytes: number;
  };
  subscriptions: SubscriptionUsage[];
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
  const i = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const val = (bytes / Math.pow(1024, i)).toFixed(2);
  return `${val} ${units[i]}`;
}

function getDisplayHost(rawUrl: string): string {
  try {
    return new URL(rawUrl).hostname;
  } catch {
    return rawUrl;
  }
}

export function formatUsageText(result: ProfileUsageResult): string {
  const now = Math.floor(Date.now() / 1000);
  const blocks: string[] = [];

  for (const sub of result.subscriptions) {
    const name = sub.name || getDisplayHost(sub.url);

    if (sub.error) {
      blocks.push(`[${name}]\n  Error:   ${sub.error}`);
      continue;
    }

    if (!sub.has_info) {
      blocks.push(`[${name}]\n  Usage:   Unlimited\n  Expire:  no expiry`);
      continue;
    }

    let expireStr = 'no expiry';
    if (sub.expire && sub.expire > 0) {
      const days = Math.ceil((sub.expire - now) / 86400);
      const dateStr = new Date(sub.expire * 1000).toISOString().slice(0, 10);
      if (days > 0) {
        expireStr = `${days}d left (${dateStr})`;
      } else if (days === 0) {
        expireStr = `expires today (${dateStr})`;
      } else {
        expireStr = `expired ${Math.abs(days)}d ago (${dateStr})`;
      }
    }

    const usageStr = `${sub.used_formatted} / ${sub.total_formatted} (${sub.usage_percent})`;
    blocks.push(`[${name}]\n  Usage:   ${usageStr}\n  Expire:  ${expireStr}`);
  }

  if (result.subscriptions.length > 1 && result.summary.total_limit_bytes > 0) {
    const totalUsage = `${result.summary.total_used_formatted} / ${result.summary.total_limit_formatted} (${result.summary.total_usage_percent})`;
    blocks.push(`[TOTAL]\n  Usage:   ${totalUsage}\n  Remain:  ${result.summary.total_remaining_formatted}`);
  }

  return blocks.length > 0 ? `${blocks.join('\n\n')}\n` : 'No subscriptions configured.\n';
}

function parseNonNegInt(raw: string | undefined): number {
  if (!raw) return 0;
  const num = Number(raw);
  return Number.isFinite(num) && num > 0 ? Math.floor(num) : 0;
}

export function parseUserInfoFields(header: string): UserInfoFields {
  const map: Record<string, string> = {};
  for (const part of header.split(';')) {
    const eqIdx = part.indexOf('=');
    if (eqIdx === -1) continue;
    const k = part.slice(0, eqIdx).trim().toLowerCase();
    const v = part.slice(eqIdx + 1).trim();
    if (k && v) map[k] = v;
  }

  const upload = parseNonNegInt(map.upload);
  const download = parseNonNegInt(map.download);
  const total = parseNonNegInt(map.total);
  const expire = map.expire ? parseNonNegInt(map.expire) : undefined;

  return { upload, download, total, expire };
}

export function formatUserInfoHeader(fields: UserInfoFields): string {
  const parts = [
    `upload=${Math.max(0, Math.floor(fields.upload))}`,
    `download=${Math.max(0, Math.floor(fields.download))}`,
    `total=${Math.max(0, Math.floor(fields.total))}`,
  ];
  if (fields.expire && fields.expire > 0) {
    parts.push(`expire=${Math.floor(fields.expire)}`);
  }
  return parts.join('; ');
}

export function aggregateUserInfoHeaders(headers: string[]): string | undefined {
  if (headers.length === 0) return undefined;

  let upload = 0;
  let download = 0;
  let total = 0;
  let minExpire: number | undefined;

  for (const h of headers) {
    const parsed = parseUserInfoFields(h);
    upload += parsed.upload;
    download += parsed.download;
    total += parsed.total;
    if (parsed.expire && parsed.expire > 0) {
      minExpire = minExpire === undefined ? parsed.expire : Math.min(minExpire, parsed.expire);
    }
  }

  return formatUserInfoHeader({ upload, download, total, expire: minExpire });
}

function parseUserInfoHeader(header: string, url: string, name?: string): SubscriptionUsage {
  const { upload, download, total, expire } = parseUserInfoFields(header);
  const used = upload + download;
  const remaining = Math.max(0, total - used);

  let expire_time: string | undefined;
  if (expire && expire > 0) {
    expire_time = new Date(expire * 1000).toISOString().replace('T', ' ').slice(0, 19);
  }

  return {
    name,
    url,
    upload,
    download,
    used,
    total,
    remaining,
    upload_formatted: formatBytes(upload),
    download_formatted: formatBytes(download),
    used_formatted: formatBytes(used),
    total_formatted: total > 0 ? formatBytes(total) : 'Unlimited',
    remaining_formatted: total > 0 ? formatBytes(remaining) : 'Unlimited',
    usage_percent: total > 0 ? `${((used / total) * 100).toFixed(2)}%` : '0%',
    expire,
    expire_time,
    has_info: true,
  };
}

export function extractNameFromHeaders(headers: Headers): string | undefined {
  const profileTitle = headers.get('profile-title');
  if (profileTitle) {
    if (profileTitle.startsWith('base64:')) {
      const decoded = decodeBase64Flexible(profileTitle.slice(7));
      if (decoded) return decoded.trim();
    }
    return profileTitle.trim();
  }

  const disposition = headers.get('content-disposition');
  if (disposition) {
    const extMatch = disposition.match(/filename\*\s*=\s*(?:utf-8|UTF-8)?''([^;\s]+)/i);
    if (extMatch?.[1]) {
      return safeDecodeURIComponent(extMatch[1].replace(/^["']|["']$/g, '').trim());
    }
    const match = disposition.match(/filename\s*=\s*["']?([^"';]+)["']?/i);
    if (match?.[1]) {
      return safeDecodeURIComponent(match[1].trim());
    }
  }

  return undefined;
}

export async function fetchSingleUsage(
  sub: { name?: string; url: string; tag_prefix?: string },
  relay?: RelayConfig
): Promise<SubscriptionUsage> {
  const subUrl = sub.url;
  const fallbackName = sub.name || sub.tag_prefix?.replace(/[-_]$/, '');

  let res: Response;
  try {
    const result = await fetchWithRelayFallback(subUrl, relay);
    res = result.response;
  } catch (err: any) {
    return {
      name: fallbackName,
      url: subUrl,
      upload: 0,
      download: 0,
      used: 0,
      total: 0,
      remaining: 0,
      upload_formatted: '0 B',
      download_formatted: '0 B',
      used_formatted: '0 B',
      total_formatted: '0 B',
      remaining_formatted: '0 B',
      usage_percent: '0%',
      has_info: false,
      error: err?.message || String(err),
    };
  }

  const name = sub.name || extractNameFromHeaders(res.headers) || fallbackName;
  const userInfoHeader = res.headers.get('subscription-userinfo');
  await res.body?.cancel().catch(() => {});

  if (userInfoHeader) {
    return parseUserInfoHeader(userInfoHeader, subUrl, name);
  }

  return {
    name,
    url: subUrl,
    upload: 0,
    download: 0,
    used: 0,
    total: 0,
    remaining: 0,
    upload_formatted: '0 B',
    download_formatted: '0 B',
    used_formatted: '0 B',
    total_formatted: 'Unlimited',
    remaining_formatted: 'Unlimited',
    usage_percent: '0%',
    has_info: false,
  };
}

export async function fetchProfileUsage(
  profileName: string | undefined,
  subscriptions: SubscriptionInput[],
  relay?: RelayConfig
): Promise<ProfileUsageResult> {
  const normalized = subscriptions.map(s => normalizeSubscription(s));
  const results = await Promise.all(normalized.map(s => fetchSingleUsage(s, relay)));

  let totalUsed = 0;
  let totalLimit = 0;
  let totalRemaining = 0;

  for (const item of results) {
    if (item.has_info && item.total > 0) {
      totalUsed += item.used;
      totalLimit += item.total;
      totalRemaining += item.remaining;
    }
  }

  return {
    profile: profileName,
    summary: {
      total_used_formatted: formatBytes(totalUsed),
      total_limit_formatted: totalLimit > 0 ? formatBytes(totalLimit) : 'Unlimited',
      total_remaining_formatted: totalLimit > 0 ? formatBytes(totalRemaining) : 'Unlimited',
      total_usage_percent: totalLimit > 0 ? `${((totalUsed / totalLimit) * 100).toFixed(2)}%` : '0%',
      total_used_bytes: totalUsed,
      total_limit_bytes: totalLimit,
      total_remaining_bytes: totalRemaining,
    },
    subscriptions: results,
  };
}
