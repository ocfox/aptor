import defaultTemplate from '../template.json';
import { normalizeNodes } from './normalize';
import { parseURI } from './parser';
import { CustomNodeInput, UrltestConfig } from './types';

export interface AssembleOptions {
  template?: Record<string, any>;
  mode?: string;
  customNodes?: CustomNodeInput[];
  subNodes?: Record<string, any>[];
  rules?: Record<string, any>[];
  rule_set?: Record<string, any>[];
  ruleSet?: Record<string, any>[];
  defaultOutbound?: string;
  groupDefaults?: Record<string, string>;
  urltest?: boolean | UrltestConfig;
}

const STANDARD_SELECTOR_TAGS = new Set(['Proxy', 'AI', 'Others', 'CN', 'direct', 'block']);

export function normalizeCustomNodes(customNodes: CustomNodeInput[]): Record<string, any>[] {
  const result: Record<string, any>[] = [];

  for (const item of customNodes) {
    if (typeof item === 'string') {
      const parsed = parseURI(item);
      if (parsed) {
        result.push({ ...parsed, _groups: ['Proxy'] });
      } else {
        console.warn('[aptor] failed to parse custom node URI');
      }
    } else if (item && typeof item === 'object') {
      if (typeof item.node === 'string' || typeof item.uri === 'string') {
        const rawUri = item.node || item.uri;
        const parsed = parseURI(rawUri!);
        if (parsed) {
          const { node: _n, uri: _u, groups, tag, detour, ...extra } = item;
          result.push({
            ...parsed,
            ...extra,
            ...(tag && { tag }),
            ...(detour && { detour }),
            _groups: Array.isArray(groups) && groups.length > 0 ? groups : ['Proxy'],
          });
        } else {
          console.warn('[aptor] failed to parse custom node URI object');
        }
      } else if (item.type) {
        const nodeObj = structuredClone(item);
        if (Array.isArray(item.groups) && item.groups.length > 0) {
          nodeObj._groups = item.groups;
        }
        result.push(nodeObj);
      }
    }
  }

  return result;
}

function extractNodeGroups(node: Record<string, any>): string[] {
  let groups: string[] = [];
  if (Array.isArray(node._groups) && node._groups.length > 0) {
    groups = node._groups.filter((g): g is string => typeof g === 'string' && g.length > 0);
  } else if (Array.isArray(node.groups) && node.groups.length > 0) {
    groups = node.groups.filter((g): g is string => typeof g === 'string' && g.length > 0);
  }
  return groups.length > 0 ? groups : ['Proxy'];
}

function isInfrastructureRule(rule: Record<string, any>): boolean {
  if (rule.action === 'sniff' || rule.action === 'hijack-dns' || rule.action === 'resolve') {
    return true;
  }
  const hasPort443 =
    rule.port === 443 || (Array.isArray(rule.port) && rule.port.includes(443));
  const isUdpOrQuic = rule.network === 'udp' || rule.protocol === 'quic';
  return rule.action === 'reject' && isUdpOrQuic && (hasPort443 || rule.protocol === 'quic');
}

function mergeRuleSets(
  existing: Record<string, any>[],
  extraRuleSets: Record<string, any>[]
): Record<string, any>[] {
  const overriddenTags = new Set<string>();
  for (const rs of extraRuleSets) {
    if (typeof rs?.tag === 'string') {
      overriddenTags.add(rs.tag);
    } else if (Array.isArray(rs?.tag)) {
      for (const t of rs.tag) {
        if (typeof t === 'string') overriddenTags.add(t);
      }
    }
  }

  const filteredExisting: Record<string, any>[] = [];
  for (const rs of existing) {
    if (typeof rs?.tag === 'string') {
      if (!overriddenTags.has(rs.tag)) {
        filteredExisting.push(rs);
      }
    } else if (Array.isArray(rs?.tag)) {
      const remaining = rs.tag.filter((t: any) => !overriddenTags.has(t));
      if (remaining.length > 0) {
        filteredExisting.push({ ...rs, tag: remaining });
      }
    } else {
      filteredExisting.push(rs);
    }
  }

  return [...extraRuleSets, ...filteredExisting];
}

export function assemble({
  template = defaultTemplate,
  mode = 'tun',
  customNodes = [],
  subNodes = [],
  rules = [],
  rule_set,
  ruleSet,
  defaultOutbound,
  groupDefaults,
  urltest,
}: AssembleOptions): Record<string, any> {
  const config = structuredClone(template);
  const isTproxy = (mode || '').toLowerCase() === 'tproxy';

  // 1. Configure Inbounds & TProxy default mark
  if (isTproxy) {
    config.inbounds = [
      { type: 'mixed', tag: 'mixed-in', listen: '::', listen_port: 7890 },
      { type: 'tproxy', tag: 'tproxy-in', listen: '::', listen_port: 7895 },
    ];
    if (!config.route) config.route = {};
    config.route.default_mark = 255;
  } else {
    config.inbounds = [
      { type: 'mixed', tag: 'mixed-in', listen: '::', listen_port: 7890 },
      {
        type: 'tun',
        tag: 'tun-in',
        address: ['172.19.0.1/30', 'fdfe:dcba:9876::1/126'],
        mtu: 1500,
        auto_route: true,
        strict_route: true,
        stack: 'mixed',
      },
    ];
  }

  // 2. Prepare Nodes & Reserved Selector Tags
  const resolvedCustom = normalizeCustomNodes(customNodes);
  const normalizedSub = normalizeNodes(subNodes);
  const combinedNodes = [...resolvedCustom, ...normalizedSub];

  const urltestTag = urltest
    ? (typeof urltest === 'object' && urltest.tag ? urltest.tag : 'auto')
    : undefined;

  const reservedTags = new Set<string>(STANDARD_SELECTOR_TAGS);
  if (urltestTag) reservedTags.add(urltestTag);

  const nodeGroupList: string[][] = [];
  for (const node of combinedNodes) {
    const groups = extractNodeGroups(node);
    nodeGroupList.push(groups);
    for (const g of groups) {
      reservedTags.add(g);
    }
  }

  const allNodes: Record<string, any>[] = [];
  const allTags: string[] = [];
  const groupTags: Record<string, string[]> = {};
  const usedTags = new Set<string>(reservedTags);
  const baseCounts = new Map<string, number>();

  for (let i = 0; i < combinedNodes.length; i++) {
    const node = combinedNodes[i];
    const groups = nodeGroupList[i];

    delete node._groups;
    delete node.groups;

    if (isTproxy && !node.detour) {
      node.routing_mark = 255;
    } else if (!isTproxy) {
      delete node.routing_mark;
    }

    let tag = node.tag;
    if (!tag || typeof tag !== 'string') continue;

    // Collision-safe deduplication against both node tags and selector/reserved tags
    if (usedTags.has(tag)) {
      let n = (baseCounts.get(tag) ?? 1) + 1;
      while (usedTags.has(`${tag}-${n}`)) {
        n++;
      }
      baseCounts.set(tag, n);
      tag = `${tag}-${n}`;
      node.tag = tag;
    }
    usedTags.add(tag);

    allNodes.push(node);
    allTags.push(tag);

    for (const g of groups) {
      if (!groupTags[g]) groupTags[g] = [];
      groupTags[g].push(tag);
    }
  }

  // 3. Resolve Outbound Selectors
  const customGroupNames = Object.keys(groupTags).filter(
    g => !STANDARD_SELECTOR_TAGS.has(g) && g !== urltestTag
  );

  const resolveGroupDefault = (
    groupTag: string,
    outbounds: string[],
    fallback?: string
  ): string | undefined => {
    const override = groupDefaults?.[groupTag];
    if (override && outbounds.includes(override)) {
      return override;
    }
    return fallback;
  };

  const customSelectors: Record<string, any>[] = [];
  for (const g of customGroupNames) {
    const tags = groupTags[g];
    if (!tags || tags.length === 0) continue;
    const outbounds = Array.from(new Set([...tags, 'direct']));
    customSelectors.push({
      type: 'selector',
      tag: g,
      outbounds,
      default: resolveGroupDefault(g, outbounds, tags[0]),
    });
  }

  const urltestOutbound =
    urltest && urltestTag && allTags.length > 0
      ? {
          type: 'urltest',
          tag: urltestTag,
          outbounds: [...allTags],
          url: (typeof urltest === 'object' && urltest.url) || 'https://www.gstatic.com/generate_204',
          interval: (typeof urltest === 'object' && urltest.interval) || '3m',
          tolerance:
            typeof urltest === 'object' && typeof urltest.tolerance === 'number'
              ? urltest.tolerance
              : 50,
        }
      : null;

  // Resolve Proxy tags & default
  const hasExplicitProxyGroup = !!groupTags['Proxy']?.length;
  const baseProxyTags = hasExplicitProxyGroup
    ? groupTags['Proxy']
    : customGroupNames.length === 0
      ? allTags
      : [];

  const proxyOutboundsSet = new Set<string>();
  if (urltestOutbound) {
    proxyOutboundsSet.add(urltestOutbound.tag);
  }
  if (!hasExplicitProxyGroup) {
    for (const cg of customGroupNames) {
      proxyOutboundsSet.add(cg);
    }
  }
  for (const t of baseProxyTags) {
    proxyOutboundsSet.add(t);
  }
  proxyOutboundsSet.add('direct');
  const proxyOutbounds = Array.from(proxyOutboundsSet);

  const defNode =
    defaultOutbound && proxyOutbounds.includes(defaultOutbound)
      ? defaultOutbound
      : resolveGroupDefault('Proxy', proxyOutbounds, proxyOutbounds[0] || 'direct')!;

  // Resolve AI tags & default
  let aiOutbounds: string[];
  let aiDef: string;
  const aiTags = groupTags['AI'];
  if (defaultOutbound && customGroupNames.includes(defaultOutbound)) {
    const aiSet = new Set<string>([defaultOutbound]);
    if (aiTags) {
      for (const t of aiTags) aiSet.add(t);
    }
    aiSet.add('Proxy');
    aiSet.add('direct');
    aiOutbounds = Array.from(aiSet);
    aiDef = resolveGroupDefault('AI', aiOutbounds, defaultOutbound)!;
  } else if (aiTags && aiTags.length > 0) {
    aiOutbounds = Array.from(new Set([...aiTags, 'Proxy', 'direct']));
    aiDef = resolveGroupDefault('AI', aiOutbounds, aiTags[0])!;
  } else {
    aiOutbounds = Array.from(new Set([defNode, 'Proxy', 'direct']));
    aiDef = resolveGroupDefault('AI', aiOutbounds, defNode)!;
  }

  const directOut: Record<string, any> = { type: 'direct', tag: 'direct' };
  if (isTproxy) {
    directOut.routing_mark = 255;
  }

  const othersOutbounds = ['Proxy', 'direct'];
  const othersDefault = resolveGroupDefault('Others', othersOutbounds);
  const cnOutbounds = ['direct', 'Proxy'];
  const cnDefault = resolveGroupDefault('CN', cnOutbounds);

  config.outbounds = [
    {
      type: 'selector',
      tag: 'Proxy',
      outbounds: proxyOutbounds,
      default: defNode,
    },
    {
      type: 'selector',
      tag: 'AI',
      outbounds: aiOutbounds,
      default: aiDef,
    },
    ...(urltestOutbound ? [urltestOutbound] : []),
    ...customSelectors,
    {
      type: 'selector',
      tag: 'Others',
      outbounds: othersOutbounds,
      ...(othersDefault ? { default: othersDefault } : {}),
    },
    {
      type: 'selector',
      tag: 'CN',
      outbounds: cnOutbounds,
      ...(cnDefault ? { default: cnDefault } : {}),
    },
    directOut,
    {
      type: 'block',
      tag: 'block',
    },
    ...allNodes,
  ];

  // Validate detour references to catch missing transit groups early
  const validOutboundTags = new Set<string>(
    config.outbounds.map((o: any) => o.tag).filter((t: any): t is string => typeof t === 'string')
  );
  for (const node of allNodes) {
    if (node.detour && !validOutboundTags.has(node.detour)) {
      throw new Error(
        `Invalid detour target "${node.detour}" on outbound "${node.tag}": outbound tag not found`
      );
    }
  }

  // 4. Inject Profile-level Rule Sets & Rules
  const extraRuleSets = ruleSet || rule_set || [];
  if (Array.isArray(extraRuleSets) && extraRuleSets.length > 0) {
    if (!config.route) config.route = {};
    if (!config.route.rule_set) config.route.rule_set = [];
    config.route.rule_set = mergeRuleSets(config.route.rule_set, extraRuleSets);
  }

  if (Array.isArray(rules) && rules.length > 0) {
    if (!config.route) config.route = {};
    if (!config.route.rules) config.route.rules = [];

    // Find insertion index right after contiguous leading infrastructure rules
    let insertIdx = 0;
    for (let i = 0; i < config.route.rules.length; i++) {
      if (isInfrastructureRule(config.route.rules[i])) {
        insertIdx = i + 1;
      } else {
        break;
      }
    }
    config.route.rules.splice(insertIdx, 0, ...rules);
  }

  return config;
}
