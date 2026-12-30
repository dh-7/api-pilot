import { describe, expect, it } from 'vitest';
import type {
  AiGenerationJobRead,
  EndpointDomainContextRead,
  EndpointRead,
} from '@/api/types';
import { createEndpointDomainDrawerGuard } from '@/views/EndpointsView.vue';
import { isPreviewAlreadySaved } from '@/components/ai/AiGenerationJobsDrawer.vue';
import { resolveBatchDdtDefault } from '@/components/endpoints/EndpointGenerateModal.vue';
import {
  buildBoundedFramePreview as buildSseFramePreview,
  buildBoundedPrettyText as buildSsePrettyText,
} from '@/components/cases/SseTimelineViewer.vue';
import {
  buildBoundedFramePreview as buildWsFramePreview,
  buildBoundedPrettyText as buildWsPrettyText,
} from '@/components/cases/WsTimelineViewer.vue';
import { createEmptyDomainContext } from '@/utils/domainContext';

interface Deferred<T> {
  promise: Promise<T>;
  resolve: (value: T) => void;
  reject: (reason?: unknown) => void;
}

function deferred<T>(): Deferred<T> {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function deferredQueue<T>() {
  const items: Array<Deferred<T>> = [];
  return {
    enqueue(): Deferred<T> {
      const item = deferred<T>();
      items.push(item);
      return item;
    },
    next(): Promise<T> {
      const item = items.shift();
      if (!item) {
        throw new Error('unexpected API call');
      }
      return item.promise;
    },
  };
}

function makeEndpoint(id: number, rules: string[]): EndpointRead {
  return {
    id,
    project_id: 1,
    method: 'GET',
    path: `/api/items/${id}`,
    summary: `endpoint ${id}`,
    tags: [],
    request_schema: {},
    response_schema: {},
    domain_context: { ...createEmptyDomainContext(), business_rules: [...rules] },
    created_at: '2026-01-01T00:00:00Z',
  };
}

function makeEndpointDomainRead(
  endpointId: number,
  rules: string[],
): EndpointDomainContextRead {
  const chars = rules.join(',').length;
  return {
    endpoint_id: endpointId,
    project_id: 1,
    domain_context: { ...createEmptyDomainContext(), business_rules: [...rules] },
    stats: {
      business_rules_count: rules.length,
      state_machines_count: 0,
      error_codes_count: 0,
      role_matrix_count: 0,
      has_code_summary: false,
      total_chars: chars,
      max_total_chars: 16000,
    },
    budget_preview: {
      generate_chars: chars,
      generate_budget: 1000,
      generate_truncated: false,
      diagnose_chars: chars,
      diagnose_budget: 1000,
      diagnose_truncated: false,
      repair_chars: chars,
      repair_budget: 1000,
      repair_truncated: false,
    },
  };
}

function makeJobWithSummary(
  id: number,
  summary: Record<string, unknown>,
): Pick<AiGenerationJobRead, 'id' | 'result_summary'> {
  return {
    id,
    result_summary: summary as unknown as AiGenerationJobRead['result_summary'],
  };
}

describe('R1-WP18 端点领域抽屉守卫、AI 预览幂等保存与 DDT 开关', () => {
  it('EndpointsView 领域抽屉丢弃乱序迟到响应、拦截加载期保存且保存目标不受旧端点污染', async () => {
    const domainQ = deferredQueue<EndpointDomainContextRead>();
    const saveRequests: Array<{ id: number; rules: string[] }> = [];
    const updatedEndpoints: Array<{ id: number; rules: string[] }> = [];

    const guard = createEndpointDomainDrawerGuard({
      getEndpointDomainContext: () => domainQ.next(),
      updateEndpointDomainContext: async (endpointId, payload) => {
        saveRequests.push({ id: endpointId, rules: [...payload.business_rules] });
        return makeEndpointDomainRead(endpointId, payload.business_rules);
      },
      onEndpointUpdated: (endpointId, domainContext) => {
        updatedEndpoints.push({ id: endpointId, rules: [...domainContext.business_rules] });
      },
    });

    const epA = makeEndpoint(1, ['A 初始规则']);
    const epB = makeEndpoint(2, ['B 初始规则']);

    // A 加载在途时直接切到 B
    const aLoad = domainQ.enqueue();
    const openA = guard.openDrawer(epA);
    expect(guard.visible.value).toBe(true);
    expect(guard.target.value?.id).toBe(1);
    expect(guard.draft.value.business_rules).toEqual(['A 初始规则']);
    expect(guard.loading.value).toBe(true);
    expect(guard.locked.value).toBe(true);

    // 加载中点击保存与关闭都必须被拦截
    await expect(guard.handleSave()).resolves.toBe(false);
    expect(saveRequests).toHaveLength(0);
    expect(guard.requestClose()).toBe(false);
    expect(guard.visible.value).toBe(true);

    const bLoad = domainQ.enqueue();
    const openB = guard.openDrawer(epB);
    expect(guard.target.value?.id).toBe(2);
    expect(guard.draft.value.business_rules).toEqual(['B 初始规则']);

    bLoad.resolve(makeEndpointDomainRead(2, ['B 服务端规则']));
    await openB;
    expect(guard.loading.value).toBe(false);
    expect(guard.draft.value.business_rules).toEqual(['B 服务端规则']);
    expect(guard.budgetPreview.value?.generate_chars).toBe('B 服务端规则'.length);

    // A 的迟到响应必须被丢弃，不得覆写 B 的草稿与预算预览
    aLoad.resolve(makeEndpointDomainRead(1, ['A 迟到规则很长的内容']));
    await openA;
    expect(guard.target.value?.id).toBe(2);
    expect(guard.draft.value.business_rules).toEqual(['B 服务端规则']);
    expect(guard.budgetPreview.value?.generate_chars).toBe('B 服务端规则'.length);

    // 保存仅提交当前目标 B 的草稿
    await expect(guard.handleSave()).resolves.toBe(true);
    expect(saveRequests).toEqual([{ id: 2, rules: ['B 服务端规则'] }]);
    expect(updatedEndpoints).toEqual([{ id: 2, rules: ['B 服务端规则'] }]);
    expect(guard.visible.value).toBe(false);
    expect(guard.locked.value).toBe(false);
  });

  it('AiGenerationJobsDrawer 识别后端持久化 preview_saved，刷新清空本地缓存后仍阻止重复保存', () => {
    const persisted = makeJobWithSummary(11, {
      preview_saved: true,
      preview_specs: [{ case_name: 'demo' }],
      saved_case_ids: [101],
    });
    expect(isPreviewAlreadySaved(persisted, {})).toBe(true);
    expect(isPreviewAlreadySaved(persisted, { 11: false })).toBe(true);

    const unsavedWithSpecs = makeJobWithSummary(12, {
      preview_saved: false,
      preview_specs: [{ case_name: 'demo' }],
      saved_case_ids: [],
    });
    expect(isPreviewAlreadySaved(unsavedWithSpecs, {})).toBe(false);

    // 历史任务：无 preview_specs 但已有 saved_case_ids 视为已入库
    const legacySaved = makeJobWithSummary(13, { saved_case_ids: [201, 202] });
    expect(isPreviewAlreadySaved(legacySaved, {})).toBe(true);

    // 显式 preview_saved=false 且仍有预览规格时允许再次保存
    const explicitUnsaved = makeJobWithSummary(14, {
      preview_saved: false,
      preview_specs: [{ case_name: 'demo' }],
      saved_case_ids: [301],
    });
    expect(isPreviewAlreadySaved(explicitUnsaved, {})).toBe(false);

    // 本地保存成功标记仅作兜底
    expect(
      isPreviewAlreadySaved(makeJobWithSummary(15, { preview_specs: [{}] }), { 15: true }),
    ).toBe(true);
  });

  it('EndpointGenerateModal 深度覆盖档位默认启用批量 DDT 矩阵', () => {
    expect(resolveBatchDdtDefault('exhaustive')).toBe(true);
    expect(resolveBatchDdtDefault('standard')).toBe(false);
    expect(resolveBatchDdtDefault('fast')).toBe(false);
  });
});

describe('R1-WP18 时间线按需展开与有界截断预览', () => {
  interface TimelineHelper {
    name: string;
    preview: (data: unknown, json: unknown, maxChars?: number) => string;
    pretty: (data: unknown, json: unknown, maxChars?: number) => string;
  }

  const helpers: TimelineHelper[] = [
    { name: 'SSE', preview: buildSseFramePreview, pretty: buildSsePrettyText },
    { name: 'WS', preview: buildWsFramePreview, pretty: buildWsPrettyText },
  ];

  function makeLargePayload(): { data: string; json: Record<string, unknown> } {
    const chunk = 'x'.repeat(1024);
    const json: Record<string, unknown> = {
      type: 'message',
      items: Array.from({ length: 210 }, (_, idx) => ({
        idx,
        payload: `${chunk}-${idx}`,
      })),
    };
    return { data: JSON.stringify(json), json };
  }

  for (const helper of helpers) {
    it(`${helper.name} 时间线 50 帧超大 JSON 预览严格有界、毫秒级完成且展开文本按 16KB 截断`, () => {
      const large = makeLargePayload();
      expect(large.data.length).toBeGreaterThan(200 * 1024);
      const frames = Array.from({ length: 50 }, () => ({
        data: large.data,
        json: large.json,
      }));

      const previewStart = performance.now();
      const previews = frames.map((frame) => helper.preview(frame.data, frame.json));
      const previewElapsed = performance.now() - previewStart;
      expect(previews).toHaveLength(50);
      for (const preview of previews) {
        expect(preview.length).toBeLessThanOrEqual(141);
        expect(preview).toContain('…');
        expect(preview).not.toContain(large.data.slice(0, 200));
      }
      expect(previewElapsed).toBeLessThan(200);

      // 仅 data 字符串路径同样先截断，不输出完整大 JSON
      const dataOnlyPreview = helper.preview(large.data, undefined);
      expect(dataOnlyPreview.length).toBeLessThanOrEqual(141);

      // 无 data 仅有 json 时走有界浅层序列化早停
      const jsonOnlyStart = performance.now();
      const jsonOnlyPreviews = frames.map((frame) => helper.preview('', frame.json));
      const jsonOnlyElapsed = performance.now() - jsonOnlyStart;
      for (const preview of jsonOnlyPreviews) {
        expect(preview.length).toBeLessThanOrEqual(141);
      }
      expect(jsonOnlyElapsed).toBeLessThan(200);

      // 展开文本默认截断至 16_384 字符并带截断提示
      const expandedStart = performance.now();
      const expandedTexts = frames.map((frame) => helper.pretty(frame.data, frame.json));
      const expandedElapsed = performance.now() - expandedStart;
      for (const text of expandedTexts) {
        expect(text.length).toBeLessThanOrEqual(16_384);
        expect(text).toContain('已截断');
      }
      expect(expandedElapsed).toBeLessThan(1000);

      // 小对象保持完整 pretty 格式化
      const smallJson = { ok: true, nested: { id: 7, tags: ['a', 'b'] } };
      expect(helper.pretty(JSON.stringify(smallJson), smallJson)).toBe(
        JSON.stringify(smallJson, null, 2),
      );
    });
  }
});
