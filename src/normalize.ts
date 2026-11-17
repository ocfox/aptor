const EXCLUDE_KEYWORDS = [
  '剩余流量',
  '总流量',
  '流量重置',
  '重置流量',
  '下次重置',
  '距离下次重置',
  '到期',
  '过期',
  '套餐',
  '有效期',
  '官方网址',
  '最新官网',
  '官网地址',
  '发布页',
  '更新订阅',
  '订阅转换',
  '通知群',
  '电报群',
  '交流群',
  'tg群',
  'remaining traffic',
  'traffic reset',
  'expire date',
  'days left',
];

const REGION_PATTERNS: [RegExp, string][] = [
  [/香港|hong\s*kong|🇭🇰|(?<![a-z])hk(?![a-z])/i, 'hk'],
  [/日本|东京|大阪|名古屋|福冈|tokyo|osaka|nagoya|fukuoka|🇯🇵|(?<![a-z])jpn?(?![a-z])/i, 'jp'],
  [/新加坡|狮城|singapore|🇸🇬|(?<![a-z])sgp?(?![a-z])/i, 'sg'],
  [/美国|洛杉矶|圣何塞|西雅图|硅谷|达拉斯|芝加哥|纽约|加州|united\s*states|los\s*angeles|san\s*jose|seattle|silicon\s*valley|dallas|chicago|new\s*york|california|ashburn|phoenix|atlanta|miami|🇺🇸|(?<![a-z])usa?(?![a-z])/i, 'us'],
  [/韩国|首尔|seoul|korea|🇰🇷|(?<![a-z])kr(?![a-z])/i, 'kr'],
  [/台湾|台北|新北|高雄|taiwan|taipei|🇹🇼|(?<![a-z])tw(?![a-z])/i, 'tw'],
  [/英国|伦敦|london|united\s*kingdom|britain|🇬🇧|(?<![a-z])(?:gb|uk)(?![a-z])/i, 'gb'],
  [/德国|法兰克福|frankfurt|germany|🇩🇪|(?<![a-z])de(?![a-z])/i, 'de'],
  [/法国|巴黎|paris|france|🇫🇷|(?<![a-z])fr(?![a-z])/i, 'fr'],
  [/加拿大|多伦多|温哥华|蒙特利尔|toronto|vancouver|montreal|canada|🇨🇦|(?<![a-z])ca(?![a-z])/i, 'ca'],
  [/荷兰|阿姆斯特丹|amsterdam|netherlands|🇳🇱|(?<![a-z])nl(?![a-z])/i, 'nl'],
  [/澳大利亚|澳洲|悉尼|墨尔本|sydney|melbourne|australia|🇦🇺|(?<![a-z])au(?![a-z])/i, 'au'],
  [/俄罗斯|莫斯科|moscow|russia|🇷🇺|(?<![a-z])ru(?![a-z])/i, 'ru'],
  [/印度|孟买|mumbai|india|🇮🇳/i, 'in'],
];

const PROXY_PROTOCOLS = new Set([
  'vless',
  'vmess',
  'hysteria2',
  'shadowsocks',
  'trojan',
  'tuic',
  'wireguard',
  'shadowtls',
  'anytls',
]);

export function normalizeNodes(nodes: Record<string, any>[]): Record<string, any>[] {
  const counters = new Map<string, number>();
  const clean: Record<string, any>[] = [];

  for (const node of nodes) {
    const proto = node.type;
    const tag = node.tag;

    if (!tag || typeof tag !== 'string' || !PROXY_PROTOCOLS.has(proto)) {
      continue;
    }

    const lowerTag = tag.toLowerCase();
    if (EXCLUDE_KEYWORDS.some(kw => lowerTag.includes(kw))) {
      continue;
    }

    const prefix = node._tag_prefix || '';
    const shouldRename = node._rename !== false;

    let finalTag: string;
    if (shouldRename) {
      const protoCode = proto === 'hysteria2' ? 'hy2' : proto === 'shadowsocks' ? 'ss' : proto;

      let reg = 'node';
      for (const [pattern, code] of REGION_PATTERNS) {
        if (pattern.test(tag)) {
          reg = code;
          break;
        }
      }

      const key = `${prefix}${reg}-${protoCode}`;
      const count = (counters.get(key) ?? 0) + 1;
      counters.set(key, count);
      finalTag = `${key}-${String(count).padStart(2, '0')}`;
    } else {
      finalTag = `${prefix}${tag}`;
    }

    const cleanNode: Record<string, any> = {
      ...node,
      tag: finalTag,
    };
    delete cleanNode._tag_prefix;
    delete cleanNode._rename;
    clean.push(cleanNode);
  }

  return clean;
}
