import { describe, it, expect } from 'vitest';
import { assemble, normalizeCustomNodes } from '../src/assemble';

describe('assemble', () => {
  it('preserves extra fields on custom node objects', () => {
    const nodes = normalizeCustomNodes([
      {
        node: 'vless://uuid@1.2.3.4:443#n1',
        groups: ['AI'],
        tcp_fast_open: true,
        domain_resolver: 'domestic-ali',
      },
    ]);
    expect(nodes[0]).toMatchObject({
      type: 'vless',
      tag: 'n1',
      tcp_fast_open: true,
      domain_resolver: 'domestic-ali',
      _groups: ['AI'],
    });
  });

  it('sets route.default_mark in tproxy mode and skips routing_mark on detoured nodes', () => {
    const cfg = assemble({
      mode: 'tproxy',
      customNodes: [
        { node: 'vless://uuid@1.2.3.4:443#landing', detour: 'Transit', groups: ['Landing'] },
      ],
      subNodes: [
        { type: 'trojan', tag: 'HK 01', server: '2.2.2.2', server_port: 443, password: 'pw', _groups: ['Transit'] },
      ],
    });

    expect(cfg.route.default_mark).toBe(255);
    expect(cfg.inbounds.some((i: any) => i.type === 'tproxy')).toBe(true);

    const directOut = cfg.outbounds.find((o: any) => o.tag === 'direct');
    const landingOut = cfg.outbounds.find((o: any) => o.tag === 'landing');
    const transitOut = cfg.outbounds.find((o: any) => o.tag === 'hk-trojan-01');

    expect(directOut.routing_mark).toBe(255);
    expect(landingOut.routing_mark).toBeUndefined();
    expect(transitOut.routing_mark).toBe(255);
  });

  it('prevents node tags from colliding with selector tags and supports defaultOutbound & urltest', () => {
    const cfg = assemble({
      customNodes: [
        { node: 'vless://u1@1.1.1.1:443#Proxy', groups: ['Proxy'] },
        { node: 'vless://u2@2.2.2.2:443#hk-vless-01', groups: ['Proxy'] },
      ],
      subNodes: [
        { type: 'vless', tag: 'HK 01', server: '3.3.3.3', server_port: 443, uuid: 'u3', _groups: ['Proxy'] },
      ],
      defaultOutbound: 'hk-vless-01',
      urltest: true,
    });

    const tags = cfg.outbounds.map((o: any) => o.tag);
    expect(new Set(tags).size).toBe(tags.length);
    expect(tags).toContain('Proxy-2');
    expect(tags).toContain('hk-vless-01-2');
    expect(tags).toContain('auto');

    const proxy = cfg.outbounds.find((o: any) => o.tag === 'Proxy');
    expect(proxy.default).toBe('hk-vless-01');
    expect(proxy.outbounds[0]).toBe('auto');
  });

  it('throws on missing detour target', () => {
    expect(() =>
      assemble({
        customNodes: [
          { node: 'vless://u1@1.1.1.1:443#landing', detour: 'MissingTransit', groups: ['Proxy'] },
        ],
      })
    ).toThrow(/Invalid detour target "MissingTransit"/);
  });

  it('deduplicates overridden rule_set tags including array-tag rule sets and inserts rules at the right spot', () => {
    const template = {
      route: {
        rule_set: [
          { type: 'remote', format: 'binary', tag: ['geosite-openai', 'geosite-cn'], url: 'https://example.com/{tag}.srs' },
          { type: 'remote', format: 'binary', tag: 'geoip-cn', url: 'https://example.com/geoip.srs' },
        ],
        rules: [
          { action: 'sniff' },
          { protocol: 'dns', action: 'hijack-dns' },
          { rule_set: ['geosite-cn'], action: 'route', outbound: 'CN' },
          { protocol: 'dns', action: 'hijack-dns' }, // Should NOT pull insertIdx past business rule
        ],
      },
    };

    const cfg = assemble({
      template,
      rule_set: [{ type: 'remote', format: 'binary', tag: 'geosite-openai', url: 'https://custom/openai.srs' }],
      rules: [{ domain: ['custom.dev'], action: 'route', outbound: 'Proxy' }],
    });

    expect(cfg.route.rule_set).toEqual([
      { type: 'remote', format: 'binary', tag: 'geosite-openai', url: 'https://custom/openai.srs' },
      { type: 'remote', format: 'binary', tag: ['geosite-cn'], url: 'https://example.com/{tag}.srs' },
      { type: 'remote', format: 'binary', tag: 'geoip-cn', url: 'https://example.com/geoip.srs' },
    ]);

    expect(cfg.route.rules[2]).toEqual({ domain: ['custom.dev'], action: 'route', outbound: 'Proxy' });
  });

  it('assembles landing-chain detour selectors with valid default outbounds', () => {
    const cfg = assemble({
      customNodes: [
        {
          node: 'vless://u1@1.2.3.4:443?security=reality&sni=example.com&pbk=pk#landing-node',
          detour: 'Transit',
          groups: ['Chest', 'AI', 'Proxy'],
        },
      ],
      subNodes: [
        { type: 'trojan', tag: 'HK 01', server: '2.2.2.2', server_port: 443, password: 'pw', _groups: ['Transit', 'Proxy'] },
      ],
    });

    const proxy = cfg.outbounds.find((o: any) => o.tag === 'Proxy');
    const ai = cfg.outbounds.find((o: any) => o.tag === 'AI');
    const chest = cfg.outbounds.find((o: any) => o.tag === 'Chest');
    const transit = cfg.outbounds.find((o: any) => o.tag === 'Transit');

    expect(proxy.outbounds).toContain(proxy.default);
    expect(proxy.default).toBe('landing-node');
    expect(ai.outbounds).toContain(ai.default);
    expect(chest.outbounds).toEqual(['landing-node', 'direct']);
    expect(transit.outbounds).toEqual(['hk-trojan-01', 'direct']);
  });

  it('orders domestic, WeChat, QUIC, SSH, AI, and DNS probe rules cleanly in default template', () => {
    const cfg = assemble({
      rules: [{ domain: ['custom.dev'], action: 'route', outbound: 'Proxy' }],
    });

    const routeRules: Record<string, any>[] = cfg.route.rules;
    const customIdx = routeRules.findIndex(r => r.domain?.includes('custom.dev'));
    const privateIdx = routeRules.findIndex(r => r.ip_is_private === true);
    const appIdx = routeRules.findIndex(
      r =>
        r.type === 'logical' &&
        r.rules?.some((sub: any) => sub.process_name?.includes('WeChat.exe')) &&
        r.rules?.some((sub: any) => sub.package_name?.includes('com.tencent.mm'))
    );
    const aiIdx = routeRules.findIndex(r => r.outbound === 'AI');
    const cnDomainIdx = routeRules.findIndex(
      r => r.outbound === 'CN' && r.domain_suffix?.includes('weixin.qq.com')
    );
    const cnRuleSetIdx = routeRules.findIndex(
      r => r.outbound === 'CN' && r.rule_set?.includes('geosite-tencent')
    );
    const geoipCnIdx = routeRules.findIndex(
      r => r.outbound === 'CN' && r.rule_set?.includes('geoip-cn')
    );
    const udp443RejectIdx = routeRules.findIndex(
      r => r.port === 443 && r.network === 'udp' && r.action === 'reject'
    );
    const sshIdx = routeRules.findIndex(r => r.port === 22 && r.outbound === 'Proxy');
    const nonCnIdx = routeRules.findIndex(
      r => r.outbound === 'Others' && r.rule_set?.includes('geosite-geolocation-!cn')
    );

    expect(customIdx).toBe(2);
    expect(privateIdx).toBeGreaterThan(customIdx);
    expect(appIdx).toBeGreaterThan(privateIdx);
    expect(aiIdx).toBeGreaterThan(appIdx);
    expect(routeRules[aiIdx].rule_set).toContain('geosite-deepseek');
    expect(cnDomainIdx).toBeGreaterThan(aiIdx);
    expect(cnRuleSetIdx).toBeGreaterThan(cnDomainIdx);
    expect(geoipCnIdx).toBeGreaterThan(cnRuleSetIdx);
    expect(udp443RejectIdx).toBeGreaterThan(geoipCnIdx);
    expect(sshIdx).toBeGreaterThan(udp443RejectIdx);
    expect(nonCnIdx).toBeGreaterThan(sshIdx);

    const dnsRules: Record<string, any>[] = cfg.dns.rules;
    const probeIdx = dnsRules.findIndex(
      r => r.match_response === 'probe-ali' && r.rule_set?.includes('geoip-cn') && r.action === 'respond'
    );
    const fallbackFakeipIdx = dnsRules.findIndex(
      r => Array.isArray(r.query_type) && r.server === 'fakeip' && r.action === 'route'
    );
    expect(probeIdx).toBeGreaterThan(-1);
    expect(fallbackFakeipIdx).toBeGreaterThan(probeIdx);
  });

  it('applies group_defaults to custom and standard selectors while ignoring invalid targets', () => {
    const cfg = assemble({
      customNodes: [
        { node: 'vless://u1@1.1.1.1:443#chest', groups: ['Attribution', 'AI', 'Proxy'] },
        { node: 'vless://u2@2.2.2.2:443#wren', groups: ['Attribution', 'AI', 'Proxy'] },
      ],
      groupDefaults: {
        Attribution: 'direct',
        Others: 'direct',
        MissingTarget: 'nonexistent',
        AI: 'nonexistent',
      },
    });

    const attribution = cfg.outbounds.find((o: any) => o.tag === 'Attribution');
    const others = cfg.outbounds.find((o: any) => o.tag === 'Others');
    const ai = cfg.outbounds.find((o: any) => o.tag === 'AI');

    expect(attribution.default).toBe('direct');
    expect(attribution.outbounds).toEqual(['chest', 'wren', 'direct']);
    expect(others.default).toBe('direct');
    expect(ai.default).toBe('chest');
  });
});
