import { describe, expect, it } from 'vitest';
import type { AssertionRule, ExtractRule, PreVarHelperStep } from '@/api/types';
import { createDrawerDebugController } from '@/components/cases/CaseFormDrawer.vue';
import {
  appendExtractRule,
  appendRedisArg,
  appendSubAssertion,
  canAddExtract,
  canAddRedisArg,
  canAddSubAssertion,
  canRemoveRedisArg,
  removeRedisArgAt,
} from '@/components/cases/CaseDataChecksEditor.vue';
import {
  createHelperBodyLocalState,
  formatHelperBody,
  helperBodyValueKey,
  parseHelperJsonBodyInput,
  resolveStoredHelperBodyError,
  syncHelperBodyLocalState,
} from '@/components/common/PreVarsEditor.vue';
import { collectEnvironmentVarKeys } from '@/components/suites/SuiteCaseSorter.vue';
import { formatDateTime } from '@/utils/format';
import { extractReferencedVars } from '@/utils/templateVars';

function makeHelperStep(jsonBody: unknown): PreVarHelperStep {
  return {
    kind: 'helper',
    helper: 'signer',
    path: '',
    query: {},
    json_body: jsonBody,
    extract: [{ var_name: 'sig', source: 'json', expression: '$.sig', required: true }],
    sensitive: false,
  };
}

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

describe('R2-FIX7 FINAL-P2-078 模板依赖分析对齐后端口径与生产 UI 接线', () => {
  it('extractReferencedVars 识别路径单花括号参数与变量断言 target 根变量，并排除运行期元变量', () => {
    const refs = extractReferencedVars({
      request: {
        method: 'POST',
        path: '/orders/{order_id}/items/{{existing_id}}',
        headers: { 'X-Trace': '{{trace_id}}' },
        query: {},
        json_body: null,
      },
      assertions: [
        { type: 'status_code', target: '', expected: 200 },
        { type: 'var_eq', target: 'flag_var', expected: '1' },
        { type: 'var_contains', target: 'decoded_body', expected: 'ok' },
        { type: 'var_jsonpath_eq', target: 'decoded_json:$.code', expected: 0 },
        { type: 'var_eq', target: 'user.profile.role', expected: 'admin' },
        { type: 'var_eq', target: '_resp_status', expected: 200 },
        { type: 'var_contains', target: '_req_path', expected: '/orders' },
        { type: 'jsonpath_eq', target: '$.data.id', expected: '{{expected_id}}' },
      ],
    });

    expect(refs).toContain('order_id');
    expect(refs).toContain('existing_id');
    expect(refs).toContain('trace_id');
    expect(refs).toContain('flag_var');
    expect(refs).toContain('decoded_body');
    expect(refs).toContain('decoded_json');
    expect(refs).toContain('user');
    expect(refs).toContain('expected_id');
    expect(refs).not.toContain('_resp_status');
    expect(refs).not.toContain('_req_path');
  });

  it('SuiteCaseSorter 环境变量键纳入 auto_apply 预设产出，且不纳入仅命名引用的预设', () => {
    const keys = collectEnvironmentVarKeys({
      global_vars: { tenant_id: 't1' },
      secret_keys: ['api_secret'],
      pre_var_presets: {
        auto_sig: {
          auto_apply: true,
          steps: [
            { kind: 'expr', name: 'auto_ts', expr: '{{$timestamp()}}' },
            {
              kind: 'helper',
              helper: 'signer',
              extract: [{ var_name: 'auto_sig_var', source: 'json', expression: '$.sig' }],
            },
          ],
        },
        named_sig: {
          auto_apply: false,
          steps: [{ kind: 'expr', name: 'named_only_var', expr: '{{$md5(x)}}' }],
        },
      },
    });

    expect(keys).toEqual(
      expect.arrayContaining(['tenant_id', 'api_secret', 'auto_ts', 'auto_sig_var']),
    );
    expect(keys).not.toContain('named_only_var');
  });
});

describe('R2-FIX7 FINAL-P2-097 抽屉调试清理旧结果与关闭作废在途请求', () => {
  it('先成功写入结果，再触发校验失败时旧结果立即清空且不发请求', async () => {
    const state = { result: null as string | null, debugging: false };
    const controller = createDrawerDebugController<string>(state);

    const first = await controller.execute<string>({
      prepare: () => 'draft-ok',
      run: async () => 'old-success',
    });
    expect(first).toBe(true);
    expect(state.result).toBe('old-success');

    let runCalls = 0;
    const second = await controller.execute<string>({
      prepare: () => null,
      run: async () => {
        runCalls += 1;
        return 'should-not-run';
      },
    });
    expect(second).toBe(false);
    expect(state.result).toBeNull();
    expect(runCalls).toBe(0);
    expect(state.debugging).toBe(false);
  });

  it('请求在途时关闭抽屉 invalidate，延迟回包被丢弃不回写 debugResult', async () => {
    const gate = deferred<string>();
    const state = { result: null as string | null, debugging: false };
    const controller = createDrawerDebugController<string>(state);

    const running = controller.execute<string>({
      prepare: () => 'draft-pending',
      run: () => gate.promise,
    });
    expect(state.debugging).toBe(true);
    expect(controller.inFlight).toBe(true);

    // 抽屉关闭瞬间作废在途请求
    controller.invalidate();
    expect(state.debugging).toBe(false);
    expect(controller.inFlight).toBe(false);

    gate.resolve('late-response');
    await expect(running).resolves.toBe(false);
    expect(state.result).toBeNull();
    expect(state.debugging).toBe(false);

    // 作废后可立即发起新请求并正常写入结果
    const fresh = controller.start();
    expect(fresh).not.toBeNull();
    expect(controller.applyResult(fresh!, 'fresh-result')).toBe(true);
    expect(state.result).toBe('fresh-result');
    expect(controller.finish(fresh!)).toBe(true);
    expect(state.debugging).toBe(false);
  });
});

describe('R2-FIX7 FINAL-P2-101 Helper JSON 字符串值与跨用例草稿隔离', () => {
  it('合法 JSON 字符串 "hello" 解析并带引号回显零错误，遗留非法容器文本仍报错', () => {
    const parsed = parseHelperJsonBodyInput('"hello"');
    expect(parsed).toEqual({ status: 'ok', value: 'hello' });

    const committedKey = helperBodyValueKey('hello');
    expect(committedKey).toBe('"hello"');
    expect(formatHelperBody('hello')).toBe('"hello"');
    expect(resolveStoredHelperBodyError({ json_body: 'hello' }, committedKey ?? undefined)).toBe('');

    // 已成功解析写入的字符串值即使以 { 开头也不得误判为遗留非法 JSON
    expect(
      resolveStoredHelperBodyError(
        { json_body: '{bad' },
        helperBodyValueKey('{bad') ?? undefined,
      ),
    ).toBe('');

    const step = makeHelperStep('hello');
    const emptyState = createHelperBodyLocalState();
    expect(emptyState).toEqual({ drafts: {}, errors: {}, committed: {} });
    const synced = syncHelperBodyLocalState(
      {
        ...emptyState,
        drafts: { 0: '"hello"' },
        committed: { 0: committedKey! },
      },
      [step],
      false,
    );
    expect(synced.errors[0]).toBeUndefined();
    expect(synced.drafts[0]).toBe('"hello"');
    expect(synced.committed[0]).toBe('"hello"');
  });

  it('非法 "{bad" 报错且不覆盖模型值', () => {
    const parsed = parseHelperJsonBodyInput('{bad');
    expect(parsed.status).toBe('error');
    expect(parsed).not.toHaveProperty('value');

    const modelStep = makeHelperStep({ keep: true });
    const synced = syncHelperBodyLocalState(
      {
        drafts: { 0: '{bad' },
        errors: { 0: parsed.status === 'error' ? parsed.error : '' },
        committed: {},
      },
      [modelStep],
      false,
    );
    expect(synced.drafts[0]).toBe('{bad');
    expect(synced.errors[0]).toContain('JSON');
    expect(modelStep.json_body).toEqual({ keep: true });
  });

  it('外部替换用例列表后旧草稿与错误被彻底清空，仅保留新用例自身状态', () => {
    const oldCaseState = {
      drafts: { 0: '{bad' },
      errors: { 0: 'JSON 语法错误：bad' },
      committed: { 0: '"hello"' },
    };

    // 组件自身 emit 导致的更新保留草稿
    const ownUpdate = syncHelperBodyLocalState(oldCaseState, [makeHelperStep({})], false);
    expect(ownUpdate.drafts[0]).toBe('{bad');

    // 切换用例（数组引用替换）彻底清零旧草稿
    const switched = syncHelperBodyLocalState(
      oldCaseState,
      [makeHelperStep({ other: true })],
      true,
    );
    expect(switched.drafts).toEqual({});
    expect(switched.errors).toEqual({});
    expect(switched.committed).toEqual({});

    // 切换后的新用例若含遗留非法容器文本，仅保留其自身错误且不带入旧草稿
    const switchedLegacy = syncHelperBodyLocalState(
      oldCaseState,
      [makeHelperStep('{bad')],
      true,
    );
    expect(switchedLegacy.drafts).toEqual({});
    expect(switchedLegacy.errors[0]).toContain('JSON');
  });
});

describe('R2-FIX7 FINAL-P2-105 数据校验编辑器上限与 Redis 最少参数守卫', () => {
  it('Redis 参数 19→20 通过、20→21 拒绝，2→1 通过、1→0 拒绝', () => {
    const args19 = Array.from({ length: 19 }, (_, idx) => `k${idx}`);
    expect(canAddRedisArg(19)).toBe(true);
    expect(appendRedisArg(args19)).toHaveLength(20);
    expect(canAddRedisArg(20)).toBe(false);
    expect(
      appendRedisArg(Array.from({ length: 20 }, (_, idx) => `k${idx}`)),
    ).toBeNull();

    expect(canRemoveRedisArg(2)).toBe(true);
    expect(removeRedisArgAt(['key', 'field'], 1)).toEqual(['key']);
    expect(canRemoveRedisArg(1)).toBe(false);
    expect(removeRedisArgAt(['key'], 0)).toBeNull();
  });

  it('extract 9→10 通过、10→11 拒绝，assertions 19→20 通过、20→21 拒绝', () => {
    const extract9: ExtractRule[] = Array.from({ length: 9 }, (_, idx): ExtractRule => ({
      var_name: `v${idx}`,
    }));
    expect(canAddExtract(9)).toBe(true);
    expect(appendExtractRule(extract9)).toHaveLength(10);
    expect(canAddExtract(10)).toBe(false);
    expect(
      appendExtractRule(
        Array.from({ length: 10 }, (_, idx): ExtractRule => ({ var_name: `v${idx}` })),
      ),
    ).toBeNull();

    const assertions19: AssertionRule[] = Array.from(
      { length: 19 },
      (): AssertionRule => ({
        type: 'status_code',
        target: '',
        expected: 200,
      }),
    );
    expect(canAddSubAssertion(19)).toBe(true);
    expect(appendSubAssertion(assertions19)).toHaveLength(20);
    expect(canAddSubAssertion(20)).toBe(false);
    const assertions20: AssertionRule[] = Array.from(
      { length: 20 },
      (): AssertionRule => ({
        type: 'status_code',
        target: '',
        expected: 200,
      }),
    );
    expect(appendSubAssertion(assertions20)).toBeNull();
  });
});

describe('R2-FIX7 FINAL-P2-010 formatDateTime 无偏移 ISO 串按 UTC 解析', () => {
  it('无偏移 ISO 串与显式 Z 产出完全一致，且保留已有偏移串正确解析', () => {
    const naive = formatDateTime('2026-01-02T03:04:05');
    const explicitUtc = formatDateTime('2026-01-02T03:04:05Z');
    expect(naive).not.toBe('-');
    expect(naive).toBe(explicitUtc);
    expect(formatDateTime('2026-01-02 03:04:05')).toBe(explicitUtc);
    expect(formatDateTime('2026-01-02T11:04:05+08:00')).toBe(explicitUtc);
    expect(formatDateTime(null)).toBe('-');
  });
});
