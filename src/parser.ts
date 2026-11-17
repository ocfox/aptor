export function decodeBase64Flexible(str: string): string {
  let s = str.trim().replace(/-/g, '+').replace(/_/g, '/');
  const pad = s.length % 4;
  if (pad) {
    s += '='.repeat(4 - pad);
  }
  try {
    const binary = atob(s);
    const bytes = Uint8Array.from(binary, c => c.charCodeAt(0));
    return new TextDecoder().decode(bytes);
  } catch {
    return '';
  }
}

export function safeDecodeURIComponent(str: string): string {
  try {
    return decodeURIComponent(str);
  } catch {
    return str;
  }
}

function stripBrackets(host: string): string {
  return host.replace(/^\[|\]$/g, '');
}

function extractTag(u: URL, fallbackHost: string): string {
  const raw = u.hash.replace(/^#/, '');
  return (raw ? safeDecodeURIComponent(raw) : '') || fallbackHost;
}

function extractAuth(u: URL): string {
  const user = safeDecodeURIComponent(u.username);
  if (u.password) {
    return `${user}:${safeDecodeURIComponent(u.password)}`;
  }
  return user;
}

function isTruthyFlag(val: string | number | boolean | null | undefined): boolean {
  return val === true || val === 1 || val === '1' || val === 'true';
}

function parseAlpnList(raw: string | null | undefined): string[] | undefined {
  if (!raw) return undefined;
  const list = raw
    .split(',')
    .map(s => s.trim())
    .filter(Boolean);
  return list.length > 0 ? list : undefined;
}

interface TlsOptions {
  sni?: string | null;
  fp?: string | null;
  alpn?: string | null;
  insecure?: string | number | boolean | null;
  isReality?: boolean;
  pbk?: string | null;
  sid?: string | null;
}

function buildTls(opts: TlsOptions): Record<string, any> {
  const tls: Record<string, any> = { enabled: true };
  if (opts.sni) tls.server_name = opts.sni;
  const alpn = parseAlpnList(opts.alpn);
  if (alpn) tls.alpn = alpn;
  if (isTruthyFlag(opts.insecure)) tls.insecure = true;
  if (opts.fp) {
    tls.utls = { enabled: true, fingerprint: opts.fp };
  }
  if (opts.isReality) {
    tls.reality = {
      enabled: true,
      ...(opts.pbk && { public_key: opts.pbk }),
      ...(opts.sid && { short_id: opts.sid }),
    };
  }
  return tls;
}

interface TransportOptions {
  path?: string | null;
  host?: string | null;
  serviceName?: string | null;
}

function buildTransport(netType: string | null | undefined, opts: TransportOptions): Record<string, any> | undefined {
  if (!netType) return undefined;

  if (netType === 'ws') {
    let path = opts.path || '/';
    let maxEarlyData: number | undefined;
    const qIdx = path.indexOf('?');
    if (qIdx !== -1) {
      const qs = new URLSearchParams(path.slice(qIdx + 1));
      const ed = Number(qs.get('ed'));
      if (Number.isFinite(ed) && ed > 0) {
        maxEarlyData = ed;
        qs.delete('ed');
        const remaining = qs.toString();
        path = remaining ? `${path.slice(0, qIdx)}?${remaining}` : path.slice(0, qIdx) || '/';
      }
    }

    const transport: Record<string, any> = {
      type: 'ws',
      path,
      ...(opts.host && { headers: { Host: opts.host } }),
    };
    if (maxEarlyData !== undefined) {
      transport.max_early_data = maxEarlyData;
      transport.early_data_header_name = 'Sec-WebSocket-Protocol';
    }
    return transport;
  }

  if (netType === 'grpc') {
    return {
      type: 'grpc',
      service_name: opts.serviceName || '',
    };
  }

  if (netType === 'http' || netType === 'h2') {
    const hosts = opts.host
      ? opts.host.split(',').map(s => s.trim()).filter(Boolean)
      : undefined;
    return {
      type: 'http',
      path: opts.path || '/',
      ...(hosts && hosts.length > 0 && { host: hosts }),
    };
  }

  if (netType === 'httpupgrade') {
    const firstHost = opts.host?.split(',')[0]?.trim();
    return {
      type: 'httpupgrade',
      path: opts.path || '/',
      ...(firstHost && { host: firstHost }),
    };
  }

  return undefined;
}

export function parseSubscriptionContent(content: string): Record<string, any>[] {
  const trimmed = content.trim();
  if (!trimmed) return [];

  // 1. Direct JSON (Sing-Box config format with outbounds, or node array)
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      const parsed = JSON.parse(trimmed);
      if (Array.isArray(parsed?.outbounds)) {
        return parsed.outbounds.filter((item: any) => item && typeof item === 'object');
      }
      if (Array.isArray(parsed)) {
        return parsed.filter((item: any) => item && typeof item === 'object');
      }
    } catch {
      // Not valid JSON, continue to next parsers
    }
  }

  // 2. Base64 Encoded URI links
  const decoded = decodeBase64Flexible(trimmed);
  if (decoded) {
    const nodes = parseURIs(decoded);
    if (nodes.length > 0) return nodes;
  }

  // 3. Plain text URI links line-by-line
  const nodes = parseURIs(trimmed);
  if (nodes.length > 0) return nodes;

  return [];
}

export function parseURIs(content: string): Record<string, any>[] {
  const lines = content.replace(/\r\n/g, '\n').split('\n');
  const nodes: Record<string, any>[] = [];

  for (let line of lines) {
    line = line.trim();
    if (!line || line.startsWith('#')) continue;
    const node = parseURI(line);
    if (node) nodes.push(node);
  }

  return nodes;
}

export function parseURI(rawURI: string): Record<string, any> | null {
  try {
    if (rawURI.startsWith('vless://')) return parseVlessURI(rawURI);
    if (rawURI.startsWith('vmess://')) return parseVmessURI(rawURI);
    if (rawURI.startsWith('trojan://')) return parseTrojanURI(rawURI);
    if (rawURI.startsWith('ss://')) return parseShadowsocksURI(rawURI);
    if (rawURI.startsWith('hysteria2://') || rawURI.startsWith('hy2://')) {
      return parseHysteria2URI(rawURI);
    }
    if (rawURI.startsWith('tuic://')) return parseTuicURI(rawURI);
    if (rawURI.startsWith('anytls://')) return parseAnytlsURI(rawURI);
  } catch {
    return null;
  }
  return null;
}

function parseVlessURI(rawURI: string): Record<string, any> | null {
  const u = new URL(rawURI);
  const q = u.searchParams;
  const server = stripBrackets(u.hostname);
  if (!server) return null;

  const security = q.get('security');
  const isReality = security === 'reality';
  const isTls = isReality || security === 'tls';

  const node: Record<string, any> = {
    type: 'vless',
    tag: extractTag(u, server),
    server,
    server_port: Number(u.port) || 443,
    uuid: safeDecodeURIComponent(u.username),
    packet_encoding: 'xudp',
  };

  const flow = q.get('flow');
  if (flow) node.flow = flow;

  if (isTls) {
    node.tls = buildTls({
      sni: q.get('sni'),
      fp: q.get('fp'),
      alpn: q.get('alpn'),
      insecure: q.get('insecure') || q.get('allowInsecure'),
      isReality,
      pbk: q.get('pbk'),
      sid: q.get('sid'),
    });
  }

  const transport = buildTransport(q.get('type'), {
    path: q.get('path'),
    host: q.get('host'),
    serviceName: q.get('serviceName'),
  });
  if (transport) node.transport = transport;

  return node;
}

function parseVmessURI(rawURI: string): Record<string, any> | null {
  const withoutScheme = rawURI.replace(/^vmess:\/\//i, '');
  const hashIdx = withoutScheme.indexOf('#');
  const remark = hashIdx !== -1 ? safeDecodeURIComponent(withoutScheme.slice(hashIdx + 1)) : '';
  const bodyBeforeHash = hashIdx !== -1 ? withoutScheme.slice(0, hashIdx) : withoutScheme;
  const qIdx = bodyBeforeHash.indexOf('?');
  const b64 = qIdx !== -1 ? bodyBeforeHash.slice(0, qIdx) : bodyBeforeHash;

  const decoded = decodeBase64Flexible(b64);
  if (decoded && decoded.trim().startsWith('{')) {
    const data = JSON.parse(decoded);
    const server = stripBrackets(String(data.add || ''));
    if (!server) return null;

    const node: Record<string, any> = {
      type: 'vmess',
      tag: data.ps || remark || server,
      server,
      server_port: Number(data.port) || 443,
      uuid: data.id,
      security: data.scy || 'auto',
      alter_id: Number(data.aid) || 0,
      packet_encoding: 'xudp',
    };

    if (data.tls === 'tls' || isTruthyFlag(data.tls)) {
      node.tls = buildTls({
        sni: data.sni || data.host || server,
        fp: data.fp,
        alpn: data.alpn,
        insecure: data.allowInsecure ?? data.insecure,
      });
    }

    const transport = buildTransport(data.net, {
      path: data.path,
      host: data.host,
      serviceName: data.path,
    });
    if (transport) node.transport = transport;

    return node;
  }

  // Fallback: URL-style VMess URI (vmess://uuid@host:port?type=ws&security=tls#tag)
  if (!withoutScheme.includes('@')) return null;
  const u = new URL(rawURI);
  const q = u.searchParams;
  const server = stripBrackets(u.hostname);
  if (!server) return null;

  const node: Record<string, any> = {
    type: 'vmess',
    tag: extractTag(u, server),
    server,
    server_port: Number(u.port) || 443,
    uuid: safeDecodeURIComponent(u.username),
    security: q.get('encryption') || 'auto',
    alter_id: Number(q.get('alterId') || q.get('aid')) || 0,
    packet_encoding: 'xudp',
  };

  if (q.get('security') === 'tls' || isTruthyFlag(q.get('tls'))) {
    node.tls = buildTls({
      sni: q.get('sni') || q.get('host'),
      fp: q.get('fp'),
      alpn: q.get('alpn'),
      insecure: q.get('insecure') || q.get('allowInsecure'),
    });
  }

  const transport = buildTransport(q.get('type'), {
    path: q.get('path'),
    host: q.get('host'),
    serviceName: q.get('serviceName'),
  });
  if (transport) node.transport = transport;

  return node;
}

function parseTrojanURI(rawURI: string): Record<string, any> | null {
  const u = new URL(rawURI);
  const q = u.searchParams;
  const server = stripBrackets(u.hostname);
  if (!server) return null;

  const node: Record<string, any> = {
    type: 'trojan',
    tag: extractTag(u, server),
    server,
    server_port: Number(u.port) || 443,
    password: extractAuth(u),
    tls: buildTls({
      sni: q.get('sni'),
      fp: q.get('fp'),
      alpn: q.get('alpn'),
      insecure: q.get('insecure') || q.get('allowInsecure'),
    }),
  };

  const transport = buildTransport(q.get('type'), {
    path: q.get('path'),
    host: q.get('host'),
    serviceName: q.get('serviceName'),
  });
  if (transport) node.transport = transport;

  return node;
}

function parseHysteria2URI(rawURI: string): Record<string, any> | null {
  const u = new URL(rawURI);
  const q = u.searchParams;
  const server = stripBrackets(u.hostname);
  if (!server) return null;

  const node: Record<string, any> = {
    type: 'hysteria2',
    tag: extractTag(u, server),
    server,
    password: extractAuth(u),
    tls: buildTls({
      sni: q.get('sni'),
      alpn: q.get('alpn'),
      insecure: q.get('insecure') || q.get('allowInsecure'),
    }),
  };

  const mport = q.get('mport');
  if (mport) {
    const ports = mport
      .split(',')
      .map(s => s.trim().replace(/:/g, '-'))
      .filter(Boolean);
    if (ports.length > 0) {
      node.server_ports = ports;
    } else {
      node.server_port = Number(u.port) || 443;
    }
  } else {
    node.server_port = Number(u.port) || 443;
  }

  const hopInterval = q.get('hop_interval') || q.get('hop-interval');
  if (hopInterval) node.hop_interval = hopInterval;

  const obfs = q.get('obfs');
  if (obfs && obfs !== 'none') {
    const obfsPassword = q.get('obfs-password');
    node.obfs = {
      type: obfs,
      ...(obfsPassword && { password: obfsPassword }),
    };
  }

  const up = Number(q.get('upmbps') || q.get('up'));
  if (Number.isFinite(up) && up > 0) node.up_mbps = up;

  const down = Number(q.get('downmbps') || q.get('down'));
  if (Number.isFinite(down) && down > 0) node.down_mbps = down;

  return node;
}

function parseShadowsocksURI(rawURI: string): Record<string, any> | null {
  let uri = rawURI;
  const hashIdx = uri.indexOf('#');
  const hash = hashIdx !== -1 ? uri.slice(hashIdx) : '';
  const body = hashIdx !== -1 ? uri.slice(0, hashIdx) : uri;

  // Handle legacy ss://base64(method:password@server:port)[?query][#tag]
  const ssBody = body.replace(/^ss:\/\//i, '');
  if (!ssBody.includes('@')) {
    const qIdx = ssBody.indexOf('?');
    const encodedPart = qIdx !== -1 ? ssBody.slice(0, qIdx) : ssBody;
    const queryPart = qIdx !== -1 ? ssBody.slice(qIdx) : '';
    const decoded = decodeBase64Flexible(encodedPart);
    if (decoded && decoded.includes('@')) {
      uri = `ss://${decoded}${queryPart}${hash}`;
    }
  }

  let u: URL;
  try {
    u = new URL(uri);
  } catch {
    return null;
  }

  const server = stripBrackets(u.hostname);
  if (!server) return null;

  let method = '';
  let password = '';

  if (u.username) {
    const userStr = safeDecodeURIComponent(u.username);
    const passStr = u.password ? safeDecodeURIComponent(u.password) : '';

    if (!passStr) {
      const decodedUserInfo = decodeBase64Flexible(userStr);
      if (decodedUserInfo && decodedUserInfo.includes(':')) {
        const idx = decodedUserInfo.indexOf(':');
        method = decodedUserInfo.slice(0, idx);
        password = decodedUserInfo.slice(idx + 1);
      } else {
        method = userStr;
      }
    } else {
      method = userStr;
      password = passStr;
    }
  }

  const node: Record<string, any> = {
    type: 'shadowsocks',
    tag: extractTag(u, server),
    server,
    server_port: Number(u.port) || 8388,
    method,
    password,
  };

  const pluginParam = u.searchParams.get('plugin');
  if (pluginParam) {
    const semiIdx = pluginParam.indexOf(';');
    if (semiIdx !== -1) {
      node.plugin = pluginParam.slice(0, semiIdx);
      node.plugin_opts = pluginParam.slice(semiIdx + 1);
    } else {
      node.plugin = pluginParam;
    }
  }

  return node;
}

function parseTuicURI(rawURI: string): Record<string, any> | null {
  const u = new URL(rawURI);
  const q = u.searchParams;
  const server = stripBrackets(u.hostname);
  if (!server) return null;

  const node: Record<string, any> = {
    type: 'tuic',
    tag: extractTag(u, server),
    server,
    server_port: Number(u.port) || 443,
    uuid: safeDecodeURIComponent(u.username),
    password: safeDecodeURIComponent(u.password),
    tls: buildTls({
      sni: q.get('sni'),
      alpn: q.get('alpn'),
      insecure: q.get('insecure') || q.get('allow_insecure') || q.get('allowInsecure'),
    }),
  };

  const cc = q.get('congestion_control');
  if (cc) node.congestion_control = cc;

  const udpMode = q.get('udp_relay_mode');
  if (udpMode) node.udp_relay_mode = udpMode;

  if (isTruthyFlag(q.get('zero_rtt_handshake'))) {
    node.zero_rtt_handshake = true;
  }

  return node;
}

function parseAnytlsURI(rawURI: string): Record<string, any> | null {
  const u = new URL(rawURI);
  const q = u.searchParams;
  const server = stripBrackets(u.hostname);
  if (!server) return null;

  return {
    type: 'anytls',
    tag: extractTag(u, server),
    server,
    server_port: Number(u.port) || 443,
    password: extractAuth(u),
    tls: buildTls({
      sni: q.get('sni'),
      fp: q.get('fp'),
      alpn: q.get('alpn'),
      insecure: q.get('insecure') || q.get('allowInsecure'),
    }),
  };
}
