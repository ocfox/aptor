import { describe, it, expect, vi, afterEach } from 'vitest';
import { handleRequest, normalizeConfig, timingSafeEqual } from '../src/router';

afterEach(() => {
  vi.restoreAllMocks();
});

describe('router', () => {
  it('supports timingSafeEqual across equal and unequal lengths', () => {
    expect(timingSafeEqual('secret-abc', 'secret-abc')).toBe(true);
    expect(timingSafeEqual('secret-abc', 'secret-abd')).toBe(false);
    expect(timingSafeEqual('short', 'much-longer-key')).toBe(false);
  });

  it('respects profile.inbound_mode when ?mode is omitted and validates mode', async () => {
    vi.stubGlobal('fetch', async () => new Response('trojan://pw@1.2.3.4:443#HK01', { status: 200 }));

    const cfg = normalizeConfig({
      profiles: {
        tproxyProf: {
          token: 'tok-tproxy',
          inbound_mode: 'tproxy',
          subscriptions: ['https://sub.test/a'],
        },
        emptyTokenProf: {
          token: '',
          subscriptions: ['https://sub.test/a'],
        },
      },
    });

    const res = await handleRequest(new Request('https://aptor.test/tok-tproxy'), cfg);
    expect(res.status).toBe(200);
    expect(res.headers.get('cache-control')).toBe('private, no-store');
    expect(res.headers.get('x-content-type-options')).toBe('nosniff');
    expect(res.headers.get('x-robots-tag')).toBe('noindex, nofollow');
    expect(res.headers.get('profile-title')).toBe('tproxyProf');

    const body = (await res.json()) as any;
    expect(body.inbounds.some((i: any) => i.type === 'tproxy')).toBe(true);
    expect(body.route.default_mark).toBe(255);

    const invalidMode = await handleRequest(new Request('https://aptor.test/tok-tproxy?mode=socks'), cfg);
    expect(invalidMode.status).toBe(400);

    const deepPath = await handleRequest(new Request('https://aptor.test/a/b/c?key=tok-tproxy'), cfg);
    expect(deepPath.status).toBe(404);

    const emptyAuth = await handleRequest(new Request('https://aptor.test/?key='), cfg);
    expect(emptyAuth.status).toBe(404);
  });

  it('supports HEAD requests and forwards aggregated Subscription-Userinfo', async () => {
    vi.stubGlobal('fetch', async () => {
      return new Response('trojan://pw@1.2.3.4:443#HK01', {
        status: 200,
        headers: { 'subscription-userinfo': 'upload=100; download=200; total=1000; expire=1900000000' },
      });
    });

    const cfg = normalizeConfig({
      profiles: {
        中文配置: {
          token: 'tok-1',
          subscriptions: ['https://sub.test/a'],
        },
      },
    });

    const headRes = await handleRequest(new Request('https://aptor.test/tok-1', { method: 'HEAD' }), cfg);
    expect(headRes.status).toBe(200);
    expect(headRes.headers.get('subscription-userinfo')).toBe(
      'upload=100; download=200; total=1000; expire=1900000000'
    );
    expect(headRes.headers.get('profile-title')?.startsWith('base64:')).toBe(true);
    expect(await headRes.text()).toBe('');
  });

  it('respects explicit Accept: application/json on /usage even for curl User-Agent', async () => {
    vi.stubGlobal('fetch', async () => {
      return new Response('', {
        status: 200,
        headers: { 'subscription-userinfo': 'upload=50; download=50; total=1000' },
      });
    });

    const cfg = normalizeConfig({
      profiles: {
        main: { token: 'tok-u', subscriptions: ['https://sub.test/a'] },
      },
    });

    const res = await handleRequest(
      new Request('https://aptor.test/usage/tok-u', {
        headers: {
          'user-agent': 'curl/8.5.0',
          accept: 'application/json',
        },
      }),
      cfg
    );

    expect(res.status).toBe(200);
    expect(res.headers.get('content-type')).toContain('application/json');
    const data = (await res.json()) as any;
    expect(data.summary.total_used_bytes).toBe(100);
  });

  it('preserves original node tags when profile rename is false', async () => {
    vi.stubGlobal('fetch', async () => new Response('trojan://pw@1.2.3.4:443#HK-IEPL-0.2x', { status: 200 }));

    const cfg = normalizeConfig({
      profiles: {
        keepNames: {
          token: 'tok-keep',
          rename: false,
          subscriptions: [{ url: 'https://sub.test/a', tag_prefix: 'p-' }],
        },
      },
    });

    const res = await handleRequest(new Request('https://aptor.test/tok-keep'), cfg);
    expect(res.status).toBe(200);
    const body = (await res.json()) as any;
    const node = body.outbounds.find((o: any) => o.type === 'trojan');
    expect(node.tag).toBe('p-HK-IEPL-0.2x');
  });
});
