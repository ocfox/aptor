import { describe, it, expect } from 'vitest';
import { normalizeNodes } from '../src/normalize';

describe('normalizeNodes', () => {
  it('avoids region substring false positives while matching codes with digits', () => {
    const input = [
      { type: 'vless', tag: 'Russia 01' },
      { type: 'vless', tag: 'Australia Sydney' },
      { type: 'vless', tag: 'Ukraine 01' },
      { type: 'vless', tag: 'Fukuoka 01' },
      { type: 'vless', tag: 'Frankfurt 01' },
      { type: 'vless', tag: 'San Jose, California' },
      { type: 'vless', tag: 'Sweden 01' },
      { type: 'vless', tag: 'Hong Kong 01' },
      { type: 'vless', tag: 'HK01' },
      { type: 'vless', tag: 'US1' },
      { type: 'anytls', tag: '🇸🇬 SG-01' },
    ];

    const out = normalizeNodes(input);
    expect(out.map(n => n.tag)).toEqual([
      'ru-vless-01',
      'au-vless-01',
      'node-vless-01', // Ukraine does not match uk or kr
      'jp-vless-01',   // Fukuoka matches jp, not gb
      'de-vless-01',   // Frankfurt matches de, not fr
      'us-vless-01',   // California matches us, not ca
      'node-vless-02', // Sweden does not match de
      'hk-vless-01',   // Hong Kong with space
      'hk-vless-02',   // HK01
      'us-vless-02',   // US1
      'sg-anytls-01',  // anytls supported
    ]);
  });

  it('filters info pseudo-nodes without dropping valid nodes containing generic words', () => {
    const input = [
      { type: 'vless', tag: '剩余流量：120 GB' },
      { type: 'vless', tag: '套餐到期：2026-12-31' },
      { type: 'vless', tag: '最新官网：example.com' },
      { type: 'vless', tag: '日本 0.2x流量' },
      { type: 'vless', tag: '香港 | 更新线路' },
    ];

    const out = normalizeNodes(input);
    expect(out.map(n => n.tag)).toEqual(['jp-vless-01', 'hk-vless-01']);
  });

  it('preserves original tag with optional prefix when _rename is false', () => {
    const input = [
      { type: 'vless', tag: 'HK-IEPL-0.2x', _tag_prefix: 'aws-', _rename: false },
    ];
    const out = normalizeNodes(input);
    expect(out).toEqual([{ type: 'vless', tag: 'aws-HK-IEPL-0.2x' }]);
  });
});
