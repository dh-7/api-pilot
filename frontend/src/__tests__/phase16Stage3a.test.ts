import { describe, expect, it } from 'vitest';
import { buildModuleTree, filterModuleTree } from '@/utils/moduleTree';
import { appendSsrfGuidance } from '@/utils/ssrfHint';

describe('Phase 16 Stage 3A helpers (moduleTree & ssrfHint)', () => {
  it('builds hierarchical module tree with aggregated counts and default fallback', () => {
    const tree = buildModuleTree(
      [
        { module: 'orders', count: 2, draft_count: 1, approved_count: 1, rejected_count: 0 },
        { module: '/orders/create/', count: 5, draft_count: 2, approved_count: 3, rejected_count: 0 },
        { module: 'orders\\refund', count: 3, draft_count: 0, approved_count: 2, rejected_count: 1 },
        { module: '', count: 1, draft_count: 0, approved_count: 1, rejected_count: 0 },
        { module: 'default', count: 2, draft_count: 1, approved_count: 1, rejected_count: 0 },
      ],
      (seg) => (seg === 'default' ? '默认模块' : seg),
    );

    expect(tree.map((n) => n.fullPath)).toEqual(['default', 'orders']);

    const defaultNode = tree[0];
    expect(defaultNode.displaySegment).toBe('默认模块');
    expect(defaultNode.count).toBe(3);
    expect(defaultNode.draftCount).toBe(1);
    expect(defaultNode.hasChildren).toBe(false);

    const ordersNode = tree[1];
    expect(ordersNode.hasChildren).toBe(true);
    expect(ordersNode.count).toBe(10);
    expect(ordersNode.draftCount).toBe(3);
    expect(ordersNode.approvedCount).toBe(6);
    expect(ordersNode.rejectedCount).toBe(1);
    expect(ordersNode.children?.map((c) => c.fullPath)).toEqual([
      'orders/create',
      'orders/refund',
    ]);

    const filtered = filterModuleTree(tree, 'refund');
    expect(filtered).toHaveLength(1);
    expect(filtered[0].fullPath).toBe('orders');
    expect(filtered[0].children?.map((c) => c.fullPath)).toEqual(['orders/refund']);
  });

  it('appends SSRF guidance idempotently for local/private hosts and skips metadata', () => {
    const cases = [
      "Outbound IP rejected (blocked non-global/private IP 127.0.0.1): '127.0.0.1'",
      "Blocked private/local host: 'localhost'",
      "Outbound URL 'opencode.ai' resolved to blocked non-global/private IP 198.18.0.84",
      "HTTP request failed: Outbound IP rejected (blocked non-global/private IP 10.0.0.1): '10.0.0.1'",
    ];

    for (const msg of cases) {
      const once = appendSsrfGuidance(msg);
      expect(once).toContain('ALLOWED_TARGET_HOSTS');
      expect(once).toContain('排障提示：');
      // 幂等校验：二次调用不得重复拼接
      expect(appendSsrfGuidance(once)).toBe(once);
    }

    // 云元数据地址永远禁止放行，绝不误导用户加白名单
    const metaMsg = "Blocked metadata host: '169.254.169.254'";
    expect(appendSsrfGuidance(metaMsg)).toBe(metaMsg);

    // 普通报错不追加提示
    const normalMsg = 'Expected status_code 200, got 404';
    expect(appendSsrfGuidance(normalMsg)).toBe(normalMsg);
  });
});
