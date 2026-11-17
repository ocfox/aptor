import { describe, it, expect } from 'vitest';
import { parseSubscriptionContent, parseURI } from '../src/parser';

describe('parser', () => {
  it('parses VLESS reality with IPv6 host and malformed percent in tag', () => {
    const uri =
      'vless://uuid-123@[2001:db8::1]:443?security=reality&sni=example.com&fp=chrome&pbk=pub123&sid=ab12&flow=xtls-rprx-vision#Node%20100%';
    const node = parseURI(uri);
    expect(node).toEqual({
      type: 'vless',
      tag: 'Node%20100%',
      server: '2001:db8::1',
      server_port: 443,
      uuid: 'uuid-123',
      packet_encoding: 'xudp',
      flow: 'xtls-rprx-vision',
      tls: {
        enabled: true,
        server_name: 'example.com',
        utls: { enabled: true, fingerprint: 'chrome' },
        reality: {
          enabled: true,
          public_key: 'pub123',
          short_id: 'ab12',
        },
      },
    });
  });

  it('parses VLESS WS with early data (?ed=2048) and HTTPUpgrade', () => {
    const wsNode = parseURI(
      'vless://uuid-1@1.2.3.4:443?security=tls&sni=cdn.example.com&alpn=h2,http/1.1&type=ws&host=ws.example.com&path=/ws?ed=2048#ws'
    );
    expect(wsNode?.tls?.alpn).toEqual(['h2', 'http/1.1']);
    expect(wsNode?.transport).toEqual({
      type: 'ws',
      path: '/ws',
      headers: { Host: 'ws.example.com' },
      max_early_data: 2048,
      early_data_header_name: 'Sec-WebSocket-Protocol',
    });

    const upgradeNode = parseURI(
      'vless://uuid-1@1.2.3.4:80?type=httpupgrade&host=up.example.com&path=/up#up'
    );
    expect(upgradeNode?.transport).toEqual({
      type: 'httpupgrade',
      path: '/up',
      host: 'up.example.com',
    });
  });

  it('parses Hysteria2 mport without conflicting server_port, plus obfs and bandwidth', () => {
    const uri =
      'hysteria2://user:pass@1.2.3.6:443?sni=example.com&mport=20000-50000,60000:60100&obfs=salamander&obfs-password=obfspw&upmbps=100&downmbps=200&hop-interval=45s&insecure=1#my-hy2';
    const node = parseURI(uri);
    expect(node).toEqual({
      type: 'hysteria2',
      tag: 'my-hy2',
      server: '1.2.3.6',
      password: 'user:pass',
      server_ports: ['20000-50000', '60000-60100'],
      hop_interval: '45s',
      obfs: { type: 'salamander', password: 'obfspw' },
      up_mbps: 100,
      down_mbps: 200,
      tls: {
        enabled: true,
        server_name: 'example.com',
        insecure: true,
      },
    });
    expect(node?.server_port).toBeUndefined();
  });

  it('parses Trojan password containing colon and gRPC transport', () => {
    const uri =
      'trojan://abc:def@[::1]:443?sni=t.example.com&type=grpc&serviceName=grpcSvc&allowInsecure=1#tr';
    const node = parseURI(uri);
    expect(node).toEqual({
      type: 'trojan',
      tag: 'tr',
      server: '::1',
      server_port: 443,
      password: 'abc:def',
      tls: {
        enabled: true,
        server_name: 't.example.com',
        insecure: true,
      },
      transport: {
        type: 'grpc',
        service_name: 'grpcSvc',
      },
    });
  });

  it('parses Shadowsocks legacy, plugin query, SIP002, and SS-2022', () => {
    // Legacy with ?plugin=
    const legacyB64 = btoa('aes-256-gcm:secret@1.2.3.4:8388');
    const legacyNode = parseURI(`ss://${legacyB64}?plugin=obfs-local;obfs=http;obfs-host=bing.com#ss1`);
    expect(legacyNode).toEqual({
      type: 'shadowsocks',
      tag: 'ss1',
      server: '1.2.3.4',
      server_port: 8388,
      method: 'aes-256-gcm',
      password: 'secret',
      plugin: 'obfs-local',
      plugin_opts: 'obfs=http;obfs-host=bing.com',
    });

    // SS-2022 SIP002 base64 userinfo
    const ss2022B64 = btoa('2022-blake3-aes-128-gcm:k3yB64==');
    const ss2022Node = parseURI(`ss://${ss2022B64}@5.6.7.8:9000#ss2022`);
    expect(ss2022Node).toEqual({
      type: 'shadowsocks',
      tag: 'ss2022',
      server: '5.6.7.8',
      server_port: 9000,
      method: '2022-blake3-aes-128-gcm',
      password: 'k3yB64==',
    });
  });

  it('parses VMess JSON (with outside remark and alpn) and URL-style VMess', () => {
    const jsonPayload = btoa(
      JSON.stringify({
        v: '2',
        ps: '',
        add: '[2001:db8::2]',
        port: 443,
        id: 'vm-uuid',
        aid: 0,
        scy: 'auto',
        net: 'ws',
        host: 'ws.vmess.com',
        path: '/vm',
        tls: 'tls',
        alpn: 'h2,http/1.1',
        allowInsecure: 1,
      })
    );
    const jsonNode = parseURI(`vmess://${jsonPayload}#FallbackName`);
    expect(jsonNode).toMatchObject({
      type: 'vmess',
      tag: 'FallbackName',
      server: '2001:db8::2',
      server_port: 443,
      tls: {
        enabled: true,
        server_name: 'ws.vmess.com',
        alpn: ['h2', 'http/1.1'],
        insecure: true,
      },
    });

    const urlNode = parseURI('vmess://vm-uuid-2@example.com:8443?security=tls&sni=example.com&type=ws&path=/a#url-vm');
    expect(urlNode).toMatchObject({
      type: 'vmess',
      tag: 'url-vm',
      server: 'example.com',
      server_port: 8443,
      uuid: 'vm-uuid-2',
      tls: { enabled: true, server_name: 'example.com' },
      transport: { type: 'ws', path: '/a' },
    });
  });

  it('parses TUIC and AnyTLS URIs', () => {
    const tuicNode = parseURI(
      'tuic://u1:p1@1.2.3.4:443?congestion_control=bbr&udp_relay_mode=native&zero_rtt_handshake=1&alpn=h3&sni=tuic.example.com#tuic1'
    );
    expect(tuicNode).toEqual({
      type: 'tuic',
      tag: 'tuic1',
      server: '1.2.3.4',
      server_port: 443,
      uuid: 'u1',
      password: 'p1',
      congestion_control: 'bbr',
      udp_relay_mode: 'native',
      zero_rtt_handshake: true,
      tls: {
        enabled: true,
        server_name: 'tuic.example.com',
        alpn: ['h3'],
      },
    });

    const anytlsNode = parseURI('anytls://secret@1.2.3.5:8443?sni=any.example.com&fp=chrome#any1');
    expect(anytlsNode).toEqual({
      type: 'anytls',
      tag: 'any1',
      server: '1.2.3.5',
      server_port: 8443,
      password: 'secret',
      tls: {
        enabled: true,
        server_name: 'any.example.com',
        utls: { enabled: true, fingerprint: 'chrome' },
      },
    });
  });

  it('parses base64 and JSON subscription payloads', () => {
    const raw = [
      'trojan://pw@1.1.1.1:443#t1',
      'anytls://pw2@2.2.2.2:443#a1',
    ].join('\n');
    const b64 = btoa(raw);
    expect(parseSubscriptionContent(b64)).toHaveLength(2);

    const json = JSON.stringify({ outbounds: [{ type: 'vless', tag: 'v1' }] });
    expect(parseSubscriptionContent(json)).toEqual([{ type: 'vless', tag: 'v1' }]);
  });
});
