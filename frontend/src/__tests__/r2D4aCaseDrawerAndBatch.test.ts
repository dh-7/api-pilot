import { describe, expect, it } from 'vitest';
import type { EnvironmentRead } from '@/api/types';
import { hasEffectiveBatchUpdateChanges } from '@/components/cases/CaseBatchUpdateModal.vue';
import caseBatchUpdateModalSource from '@/components/cases/CaseBatchUpdateModal.vue?raw';
import caseFormDrawerSource from '@/components/cases/CaseFormDrawer.vue?raw';
import caseRequestExtractTabSource from '@/components/cases/CaseRequestExtractTab.vue?raw';
import {
  deriveExpectedResultFromAssertions,
  normalizeExtractSourceSwitch,
  sanitizeExtractRules,
} from '@/utils/caseFormHelpers';
import { collectAvailableVariables } from '@/utils/templateCatalog';

describe('R2-D4a FINAL-P2-096 清空预期结果自动按断言重推导', () => {
  it('根据状态码与 JSONPath 断言生成非空中文预期摘要', () => {
    const summary = deriveExpectedResultFromAssertions([
      { type: 'status_code', target: '', expected: 200 },
      { type: 'jsonpath_eq', target: '$.data.id', expected: 42 },
    ]);
    expect(summary).toContain('HTTP 状态码为 200');
    expect(summary).toContain('$.data.id 等于');
    expect(summary).toContain('42');
    expect(summary.length).toBeGreaterThan(0);
  });

  it('无断言时回退默认文案，exists 断言语义与后端保持一致', () => {
    expect(deriveExpectedResultFromAssertions([])).toBe('请求返回符合预期');
    expect(deriveExpectedResultFromAssertions(null)).toBe('请求返回符合预期');

    const existsSummary = deriveExpectedResultFromAssertions([
      { type: 'jsonpath_exists', target: '$.id', expected: '' },
      { type: 'jsonpath_exists', target: '$.secret', expected: 'false' },
      { type: 'header_exists', target: 'Server', expected: false },
    ]);
    expect(existsSummary).toContain('$.id 存在');
    expect(existsSummary).toContain('$.secret 不存在');
    expect(existsSummary).toContain('响应头 Server 不存在');
  });

  it('CaseFormDrawer 更新提交在预期结果为空时先按断言推导再下发', () => {
    expect(caseFormDrawerSource).toContain('deriveExpectedResultFromAssertions(');
    expect(caseFormDrawerSource).toContain('deriveExpectedResultFromAssertions(payload.assertions ?? [])');
    expect(caseFormDrawerSource).toContain('expected_result: resolvedExpectedResult,');
  });
});

describe('R2-D4a FINAL-P2-099 Binary 提取表达式归一化', () => {
  it('sanitizeExtractRules 将 binary 非法表达式修正为 sha256 并保留合法枚举', () => {
    const cleaned = sanitizeExtractRules([
      { var_name: 'bad_expr', source: 'binary', expression: '$.token', match_mode: 'first' },
      { var_name: 'file_hash', source: 'binary', expression: 'sha256', match_mode: 'first' },
      { var_name: 'file_size', source: 'binary', expression: 'byte_length', match_mode: 'first' },
      { var_name: 'file_name', source: 'binary', expression: 'filename', match_mode: 'first' },
      { var_name: 'empty_hash', source: 'binary', expression: '', match_mode: 'first' },
    ]);
    expect(cleaned).toHaveLength(5);
    expect(cleaned.map((rule) => rule.expression)).toEqual([
      'sha256',
      'sha256',
      'byte_length',
      'filename',
      'sha256',
    ]);
  });

  it('切换来源时 binary 非法值重置 sha256，切回 json 恢复 $.', () => {
    expect(
      normalizeExtractSourceSwitch({ source: 'json', expression: '$.token' }, 'binary'),
    ).toEqual({ source: 'binary', expression: 'sha256' });
    expect(
      normalizeExtractSourceSwitch({ source: 'json', expression: '$.token' }, 'json'),
    ).toEqual({ source: 'json' });

    const keepValid = normalizeExtractSourceSwitch(
      { source: 'binary', expression: 'byte_length' },
      'binary',
    );
    expect(keepValid).toEqual({ source: 'binary', expression: 'byte_length' });

    const backToJson = normalizeExtractSourceSwitch(
      { source: 'binary', expression: 'filename' },
      'json',
    );
    expect(backToJson.source).toBe('json');
    expect(backToJson.expression).toBe('$.');
    expect(backToJson.jsonpath).toBe('$.');
  });

  it('CaseRequestExtractTab 来源切换统一走 normalizeExtractSourceSwitch', () => {
    expect(caseRequestExtractTabSource).toContain(
      'normalizeExtractSourceSwitch(rule, val as ExtractSource)',
    );
  });
});

describe('R2-D4a FINAL-P2-102 拦截空批量更新', () => {
  function makeDraft() {
    return {
      applyModule: false,
      module: '',
      applyPriority: false,
      priority: 'P1',
      applyAuthProfile: false,
      authProfile: null as string | null,
      addHeaders: {} as Record<string, unknown>,
      removeHeaderKeysRaw: '',
    };
  }

  it('未勾选任何字段或仅填写空白值时返回 false', () => {
    expect(hasEffectiveBatchUpdateChanges(makeDraft())).toBe(false);
    expect(
      hasEffectiveBatchUpdateChanges({
        ...makeDraft(),
        applyModule: true,
        module: '   ',
      }),
    ).toBe(false);
    expect(
      hasEffectiveBatchUpdateChanges({
        ...makeDraft(),
        addHeaders: { '   ': '1' },
      }),
    ).toBe(false);
    expect(
      hasEffectiveBatchUpdateChanges({
        ...makeDraft(),
        removeHeaderKeysRaw: ' , , ',
      }),
    ).toBe(false);
  });

  it('有效模块、优先级、角色槽位与请求头变更返回 true', () => {
    expect(
      hasEffectiveBatchUpdateChanges({
        ...makeDraft(),
        applyModule: true,
        module: ' orders / checkout ',
      }),
    ).toBe(true);
    expect(
      hasEffectiveBatchUpdateChanges({ ...makeDraft(), applyPriority: true }),
    ).toBe(true);
    expect(
      hasEffectiveBatchUpdateChanges({ ...makeDraft(), applyAuthProfile: true }),
    ).toBe(true);
    expect(
      hasEffectiveBatchUpdateChanges({
        ...makeDraft(),
        addHeaders: { 'X-Batch': '1' },
      }),
    ).toBe(true);
    expect(
      hasEffectiveBatchUpdateChanges({
        ...makeDraft(),
        removeHeaderKeysRaw: 'X-Legacy, X-Debug',
      }),
    ).toBe(true);
  });

  it('CaseBatchUpdateModal 禁用空更新按钮并在提交入口二次拦截', () => {
    expect(caseBatchUpdateModalSource).toContain(
      ':disabled="saving || !hasEffectiveChanges"',
    );
    expect(caseBatchUpdateModalSource).toContain('hasEffectiveBatchUpdateChanges(state)');
  });
});

describe('R2-D4a FINAL-P2-097 & FINAL-P2-098 调试守卫与断言可用变量', () => {
  it('handleRunDebug 入口校验 show 且发起前清空旧结果，watcher 代际序号守卫双点校验', () => {
    expect(caseFormDrawerSource).toMatch(
      /async function handleRunDebug\(\): Promise<void> \{\s*if \(!props\.show\) return;/,
    );
    expect(caseFormDrawerSource).toContain('debugResult.value = null;');
    expect(caseFormDrawerSource).toContain('const seq = ++drawerWatchSeq;');
    const staleGuards =
      caseFormDrawerSource.match(/seq !== drawerWatchSeq \|\| !props\.show/g) ?? [];
    expect(staleGuards.length).toBeGreaterThanOrEqual(2);
  });

  it('post_vars 与 auth_profile 产出变量进入断言可用变量列表', () => {
    const env: EnvironmentRead = {
      id: 1,
      project_id: 1,
      name: 'staging',
      base_url: 'http://127.0.0.1:8001',
      global_vars: { app_id: 'a1' },
      secret_keys: [],
      auth_config: null,
      auth_profiles: {
        admin: {
          type: 'http_login',
          path_or_url: '/login',
          extract_expr: '$.token',
          export_var: 'admin_token',
        },
      },
      created_at: '2026-01-01T00:00:00Z',
    };

    const assertionVariables = collectAvailableVariables(
      env,
      [],
      [],
      [],
      [
        {
          kind: 'expr',
          name: 'decrypted_body',
          expr: '{{$aes_cbc_decrypt({{aes_key_b64}}, {{_resp_text}})}}',
        },
      ],
      'admin',
    );
    const names = assertionVariables.map((item) => item.name);
    expect(names).toContain('decrypted_body');
    expect(names).toContain('admin_token');
    const postVar = assertionVariables.find((item) => item.name === 'decrypted_body');
    expect(postVar?.snippet).toBe('{{decrypted_body}}');
    expect(postVar?.sourceLabel).toContain('post_vars');
    const authVar = assertionVariables.find((item) => item.name === 'admin_token');
    expect(authVar?.origin).toBe('auth');

    expect(caseFormDrawerSource).toMatch(
      /collectAvailableVariables\([\s\S]*?form\.extract,\s*form\.pre_vars,\s*\[\],\s*form\.auth_profile,/,
    );
    expect(caseFormDrawerSource).toContain('assertionAvailableVariables');
    expect(caseFormDrawerSource).toContain(
      ':available-variables="assertionAvailableVariables"',
    );
  });
});
