import { describe, it, expect, vi, afterEach } from 'vitest';
import { buildRelayUrl, fetchWithRelayFallback, sanitizeUrl } from '../src/http';
import { fetchSubscriptionsWithMeta } from '../src/fetcher';
import { aggregateUserInfoHeaders, extractNameFromHeaders, fetchProfileUsage, formatUsageText } from '../src/usage';

afterEach(() => {
  vi.restoreAllMocks();
});

describe('http / fetcher / usage', () => {
  it('builds relay URLs preserving base path and redacts URL secrets', () => {
    expect(buildRelayUrl('https://relay.example.com/proxy/', 'https://sub.test/api/sub/secret?token=abc')).toBe(
      'https://relay.example.com/proxy/api/sub/secret?token=abc'
    );
    expect(sanitizeUrl('https://sub.test/api/sub/secret?token=abc')).toBe('sub.test');
  });

  it('falls back to relay on HTML WAF 200 response without edge-caching relay', async () => {
    const calls: Array<{ url: string; init: any }> = [];
    vi.stubGlobal('fetch', async (url: string, init: any) => {
      calls.push({ url, init });
      if (calls.length === 1) {
        return new Response('<html>CF challenge</html>', {
          status: 200,
          headers: { 'content-type': 'text/html; charset=utf-8' },
        });
      }
      return new Response('trojan://pw@1.2.3.4:443#HK01', { status: 200 });
    });

    const res = await fetchWithRelayFallback(
      'https://sub.test/api/v1/subscribe?token=secret123',
      { url: 'https://relay.test', token: 'rtok' },
      { directCacheTtl: 600 }
    );

    expect(res.viaRelay).toBe(true);
    expect(calls[0].init.cf).toEqual({ cacheTtl: 600, cacheEverything: true });
    expect(calls[1].url).toBe('https://relay.test/api/v1/subscribe?token=secret123');
    expect(calls[1].init.cf).toBeUndefined();
    expect(calls[1].init.headers['X-Target-Host']).toBe('sub.test');
    expect(calls[1].init.headers['Authorization']).toBe('Bearer rtok');
  });

  it('uses separate default timeouts for direct (8s) and relay (15s) requests', async () => {
    const timeoutSpy = vi.spyOn(AbortSignal, 'timeout');
    let count = 0;
    vi.stubGlobal('fetch', async () => {
      count++;
      if (count === 1) {
        return new Response('Forbidden', { status: 403, statusText: 'Forbidden' });
      }
      return new Response('trojan://pw@1.2.3.4:443#HK01', { status: 200 });
    });

    await fetchWithRelayFallback('https://sub.test/sub', { url: 'https://relay.test', token: 'rtok' });

    expect(timeoutSpy).toHaveBeenNthCalledWith(1, 8000);
    expect(timeoutSpy).toHaveBeenNthCalledWith(2, 15000);
  });

  it('logs partial subscription failures while preserving valid nodes and userinfo headers', async () => {
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
    vi.stubGlobal('fetch', async (url: string) => {
      if (url.includes('good.test')) {
        return new Response('trojan://pw@1.1.1.1:443#HK01', {
          status: 200,
          headers: { 'subscription-userinfo': 'upload=100; download=200; total=1000; expire=2000000000' },
        });
      }
      return new Response('Forbidden', { status: 403, statusText: 'Forbidden' });
    });

    const result = await fetchSubscriptionsWithMeta([
      { name: 'Good', url: 'https://good.test/sub?token=1' },
      { name: 'Bad', url: 'https://bad.test/sub?token=2' },
    ]);

    expect(result.nodes).toHaveLength(1);
    expect(result.userInfoHeaders).toHaveLength(1);
    expect(result.warnings).toHaveLength(1);
    expect(result.warnings[0]).toContain('Bad');
    expect(result.warnings[0]).not.toContain('token=2');
    expect(warnSpy).toHaveBeenCalledOnce();
  });

  it('renders error instead of Unlimited in formatUsageText and aggregates userinfo headers', async () => {
    vi.stubGlobal('fetch', async (url: string) => {
      if (url.includes('ok.test')) {
        return new Response('', {
          status: 200,
          headers: {
            'subscription-userinfo': 'upload=1e3; download=2000; total=10000; expire=2000000000',
            'content-disposition': "attachment; filename*=UTF-8''%E6%9C%BA%E5%9C%BA%E4%B8%80",
          },
        });
      }
      return new Response('Error', { status: 500, statusText: 'Server Error' });
    });

    const usage = await fetchProfileUsage('my-prof', [
      'https://ok.test/sub',
      { name: 'BrokenSub', url: 'https://fail.test/sub?token=abc' },
    ]);

    expect(usage.subscriptions[0].name).toBe('机场一');
    expect(usage.subscriptions[0].used).toBe(3000);
    expect(usage.subscriptions[1].error).toContain('fail.test');
    expect(usage.subscriptions[1].error).not.toContain('token=abc');

    const text = formatUsageText(usage);
    expect(text).toContain('[机场一]');
    expect(text).toContain('[BrokenSub]\n  Error:');
    expect(text).not.toContain('[BrokenSub]\n  Usage:   Unlimited');

    expect(
      aggregateUserInfoHeaders([
        'upload=10; download=20; total=100; expire=2000',
        'upload=5; download=15; total=200; expire=1500',
      ])
    ).toBe('upload=15; download=35; total=300; expire=1500');

    const h = new Headers({ 'content-disposition': "inline; filename*=utf-8''My%20Sub" });
    expect(extractNameFromHeaders(h)).toBe('My Sub');
  });
});
