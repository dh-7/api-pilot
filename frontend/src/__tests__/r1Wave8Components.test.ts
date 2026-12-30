import { describe, expect, it } from 'vitest';
import {
  buildSafeKvObject,
  findDuplicateKeys,
  type KvRow,
} from '@/components/common/KeyValueEditor.vue';
import { evaluateAuthModeSwitch } from '@/components/environments/AuthConfigEditor.vue';
import {
  canCloseCaseDrawer,
  canHandleCaseDrawerKeydown,
  canStartCaseDebug,
  canStartCaseSubmit,
  createDebugRequestSeqGuard,
  createYamlDirtyBaselineTracker,
  type CaseDrawerGuardState,
} from '@/components/cases/CaseFormDrawer.vue';
import { createDdtYamlDirtyGuard } from '@/components/common/DdtGridEditor.vue';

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

describe('R1-WP17 KeyValueEditor 重复键检测与不覆写保护', () => {
  it('rawString=true / false 下均检出重复 Authorization 且保留首次值', () => {
    const duplicateEmptyRows: KvRow[] = [
      { id: 1, key: 'Authorization', value: 'Bearer {{token}}' },
      { id: 2, key: 'Authorization', value: '' },
    ];
    expect(findDuplicateKeys(duplicateEmptyRows)).toEqual(['Authorization']);
    expect(buildSafeKvObject(duplicateEmptyRows, true)).toEqual({
      Authorization: 'Bearer {{token}}',
    });
    expect(buildSafeKvObject(duplicateEmptyRows, false)).toEqual({
      Authorization: 'Bearer {{token}}',
    });

    const duplicateOverwriteRows: KvRow[] = [
      { id: 3, key: 'Authorization', value: 'Bearer {{token}}' },
      { id: 4, key: ' Authorization ', value: 'Bearer malicious' },
    ];
    expect(findDuplicateKeys(duplicateOverwriteRows)).toEqual(['Authorization']);
    expect(buildSafeKvObject(duplicateOverwriteRows, true)).toEqual({
      Authorization: 'Bearer {{token}}',
    });

    // 空键不计入重复；多个重复键按首次重复出现顺序返回
    expect(
      findDuplicateKeys([
        { id: 5, key: '  ', value: '' },
        { id: 6, key: '', value: '' },
        { id: 7, key: 'B', value: '1' },
        { id: 8, key: 'A', value: '2' },
        { id: 9, key: 'B', value: '3' },
        { id: 10, key: 'A', value: '4' },
      ]),
    ).toEqual(['B', 'A']);
  });

  it('消解重复键后正常输出并兼容 rawString=false 类型解析', () => {
    const rows: KvRow[] = [
      { id: 1, key: 'Authorization', value: 'Bearer {{token}}' },
      { id: 2, key: 'X-Retry', value: '3' },
      { id: 3, key: 'X-Enabled', value: 'true' },
      { id: 4, key: 'X-Meta', value: '{"role":"admin"}' },
    ];
    expect(findDuplicateKeys(rows)).toEqual([]);
    expect(buildSafeKvObject(rows, true)).toEqual({
      Authorization: 'Bearer {{token}}',
      'X-Retry': '3',
      'X-Enabled': 'true',
      'X-Meta': '{"role":"admin"}',
    });
    expect(buildSafeKvObject(rows, false)).toEqual({
      Authorization: 'Bearer {{token}}',
      'X-Retry': 3,
      'X-Enabled': true,
      'X-Meta': { role: 'admin' },
    });
  });
});

describe('R1-WP17 AuthConfigEditor 模式切换决策', () => {
  it('非法 JSON（语法错误/非对象）切往任意模式均被阻止并保持 json', () => {
    for (const nextMode of [
      'oauth2_client_credentials',
      'http_login',
      'none',
    ] as const) {
      const decision = evaluateAuthModeSwitch('json', nextMode, '{ "type": "http_login" ');
      expect(decision.allowed).toBe(false);
      expect(decision.mode).toBe('json');
      expect(decision.emit).toBe(false);
      expect(decision.hydrate).toBe(false);
      expect(decision.parsed).toBeNull();
      expect(decision.rawJsonError).toContain('JSON');
      expect(decision.notice).toContain('JSON');
    }

    const nonObject = evaluateAuthModeSwitch('json', 'http_login', '[1, 2, 3]');
    expect(nonObject.allowed).toBe(false);
    expect(nonObject.mode).toBe('json');
    expect(nonObject.emit).toBe(false);
    expect(nonObject.rawJsonError).toContain('对象');
  });

  it('跨类型不匹配阻止静默 hydrate，匹配类型才允许切换', () => {
    const httpLoginJson = JSON.stringify({
      type: 'http_login',
      path_or_url: '/api/login',
      extract_expr: '$.token',
    });
    const mismatch = evaluateAuthModeSwitch(
      'json',
      'oauth2_client_credentials',
      httpLoginJson,
    );
    expect(mismatch.allowed).toBe(false);
    expect(mismatch.mode).toBe('json');
    expect(mismatch.hydrate).toBe(false);
    expect(mismatch.emit).toBe(false);
    expect(mismatch.parsed).toBeNull();
    expect(mismatch.notice).toContain('http_login');
    expect(mismatch.notice).toContain('oauth2_client_credentials');

    const matched = evaluateAuthModeSwitch('json', 'http_login', httpLoginJson);
    expect(matched.allowed).toBe(true);
    expect(matched.mode).toBe('http_login');
    expect(matched.hydrate).toBe(true);
    expect(matched.emit).toBe(true);
    expect(matched.parsed?.type).toBe('http_login');
  });

  it('空 JSON 与非 json 往返、显式切 none 均正确决策', () => {
    const empty = evaluateAuthModeSwitch('json', 'oauth2_client_credentials', '   ');
    expect(empty.allowed).toBe(true);
    expect(empty.mode).toBe('oauth2_client_credentials');
    expect(empty.emit).toBe(true);
    expect(empty.hydrate).toBe(false);

    const toNone = evaluateAuthModeSwitch(
      'json',
      'none',
      JSON.stringify({ type: 'http_login' }),
    );
    expect(toNone.allowed).toBe(true);
    expect(toNone.mode).toBe('none');
    expect(toNone.emit).toBe(true);
    expect(toNone.hydrate).toBe(false);

    const structuredToJson = evaluateAuthModeSwitch('http_login', 'json', '');
    expect(structuredToJson.allowed).toBe(true);
    expect(structuredToJson.mode).toBe('json');
    expect(structuredToJson.emit).toBe(true);
    expect(structuredToJson.hydrate).toBe(false);
  });
});

describe('R1-WP17 CaseFormDrawer 脏基线与在途重入锁', () => {
  function simulateYamlRoundTrip(options: {
    initialSnapshot: string;
    currentSnapshot: string;
    editYaml?: boolean;
  }): { shouldReset: boolean; isDirty: boolean } {
    const tracker = createYamlDirtyBaselineTracker();
    let initialSnapshot = options.initialSnapshot;
    let currentSnapshot = options.currentSnapshot;
    tracker.markEnteringYaml(currentSnapshot, initialSnapshot);

    const yamlBaseline = 'yaml-dumped';
    let yamlSource = yamlBaseline;
    if (options.editYaml) {
      yamlSource = `${yamlBaseline}\n- changed: true`;
      currentSnapshot = 'yaml-applied-to-form';
    }

    const shouldReset = tracker
      .shouldResetBaselineOnLeaveYaml(yamlSource, yamlBaseline);
    if (shouldReset) {
      initialSnapshot = currentSnapshot;
    }
    return { shouldReset, isDirty: currentSnapshot !== initialSnapshot };
  }

  it('脏表单往返 YAML 不丢未保存提示；干净表单往返后保持干净', () => {
    // 脏表单 -> 切 YAML（不改）-> 切回表单：保持原持久化基线，仍为脏
    expect(
      simulateYamlRoundTrip({
        initialSnapshot: 'saved-form',
        currentSnapshot: 'unsaved-dirty-form',
      }),
    ).toEqual({ shouldReset: false, isDirty: true });

    // 干净表单 -> 切 YAML（不改）-> 切回表单：重设基线，仍为干净
    expect(
      simulateYamlRoundTrip({
        initialSnapshot: 'saved-form',
        currentSnapshot: 'saved-form',
      }),
    ).toEqual({ shouldReset: true, isDirty: false });

    // 干净表单 -> 修改 YAML -> 切回表单：存在 YAML 改动，必须视为脏
    expect(
      simulateYamlRoundTrip({
        initialSnapshot: 'saved-form',
        currentSnapshot: 'saved-form',
        editYaml: true,
      }),
    ).toEqual({ shouldReset: false, isDirty: true });
  });

  it('并发 Ctrl+S/handleSubmit 仅执行 1 次，高危确认期间与保存中阻止重入/关闭', async () => {
    const state: CaseDrawerGuardState = {
      show: true,
      saving: false,
      debugging: false,
      highRiskConfirmOpen: false,
    };
    const gate = deferred<void>();
    let submitCalls = 0;

    const handleSubmit = async (): Promise<boolean> => {
      if (!canStartCaseSubmit(state)) return false;
      state.saving = true;
      submitCalls += 1;
      try {
        await gate.promise;
        return true;
      } finally {
        state.saving = false;
      }
    };

    const handleKeydownSave = (): boolean => {
      if (!canHandleCaseDrawerKeydown(state)) return false;
      void handleSubmit();
      return true;
    };

    expect(handleKeydownSave()).toBe(true);
    await expect(handleSubmit()).resolves.toBe(false);
    expect(submitCalls).toBe(1);
    expect(canCloseCaseDrawer(state)).toBe(false);

    gate.resolve();
    await Promise.resolve();
    await Promise.resolve();
    expect(state.saving).toBe(false);
    expect(canCloseCaseDrawer(state)).toBe(true);

    // 高危确认弹窗打开期间：屏蔽提交与快捷键
    state.highRiskConfirmOpen = true;
    expect(canStartCaseSubmit(state)).toBe(false);
    expect(canHandleCaseDrawerKeydown(state)).toBe(false);
    await expect(handleSubmit()).resolves.toBe(false);
    expect(submitCalls).toBe(1);

    state.highRiskConfirmOpen = false;
    expect(canStartCaseSubmit(state)).toBe(true);
    expect(canHandleCaseDrawerKeydown(state)).toBe(true);
  });

  it('handleRunDebug 在途锁生效且迟到响应不覆写 debugResult', async () => {
    const guard = createDebugRequestSeqGuard();
    const debugState = { debugging: false };
    const staleGate = deferred<string>();
    let debugCalls = 0;
    let debugResult = '';

    const handleRunDebug = async (payload: Promise<string>): Promise<boolean> => {
      if (!canStartCaseDebug(debugState)) return false;
      const token = guard.tryStart();
      if (token === null) return false;
      debugState.debugging = true;
      debugCalls += 1;
      try {
        const result = await payload;
        if (guard.isCurrent(token)) debugResult = result;
        return true;
      } finally {
        if (guard.finish(token)) debugState.debugging = false;
      }
    };

    const staleRun = handleRunDebug(staleGate.promise);
    await expect(handleRunDebug(Promise.resolve('second'))).resolves.toBe(false);
    expect(debugCalls).toBe(1);

    // 抽屉重开/切项目使在途序号失效
    guard.invalidate();
    debugState.debugging = false;
    await expect(handleRunDebug(Promise.resolve('fresh'))).resolves.toBe(true);
    expect(debugResult).toBe('fresh');

    // 旧请求迟到返回不得覆盖新结果
    staleGate.resolve('stale');
    await expect(staleRun).resolves.toBe(true);
    expect(debugResult).toBe('fresh');
    expect(debugState.debugging).toBe(false);
  });
});

describe('R1-WP17 DdtGridEditor yamlDirty 草稿保护', () => {
  it('YAML 脏时外部 modelValue 与 Tab 往返不覆盖草稿，应用或还原后恢复同步', () => {
    const guard = createDdtYamlDirtyGuard();
    guard.markSynced('[]');
    expect(guard.yamlDirty.value).toBe(false);
    expect(guard.shouldSyncFromModel('yaml')).toBe(true);
    expect(guard.shouldInterceptLeaveYaml('yaml', 'grid')).toBe(false);

    // 用户编辑 YAML 草稿
    const draft = '- id: 1\n  name: demo\n';
    guard.markUserEdit(draft);
    expect(guard.yamlDirty.value).toBe(true);
    expect(guard.shouldSyncFromModel('yaml')).toBe(false);
    expect(guard.shouldInterceptLeaveYaml('yaml', 'grid')).toBe(true);
    expect(guard.shouldInterceptLeaveYaml('yaml', 'yaml')).toBe(false);
    expect(guard.shouldInterceptLeaveYaml('grid', 'yaml')).toBe(false);

    // 模拟 watch：外部 modelValue 更新时因 shouldSync=false 不重写 yamlText
    let yamlText = draft;
    const externalRows = [{ id: 2, name: 'external' }];
    if (guard.shouldSyncFromModel('yaml')) {
      yamlText = JSON.stringify(externalRows);
    }
    expect(yamlText).toBe(draft);

    // 选择留在本页 / 保留草稿：未应用内容 100% 完好
    expect(yamlText).toBe('- id: 1\n  name: demo\n');

    // 应用成功后复位脏标记，后续 modelValue 可重新同步
    guard.markApplied(yamlText);
    expect(guard.yamlDirty.value).toBe(false);
    expect(guard.shouldSyncFromModel('yaml')).toBe(true);
    expect(guard.shouldInterceptLeaveYaml('yaml', 'grid')).toBe(false);

    // 手动改回同步基准则自动清除脏标记
    guard.markSynced('- a: 1\n');
    guard.markUserEdit('- b: 2\n');
    expect(guard.yamlDirty.value).toBe(true);
    guard.markUserEdit('- a: 1\n');
    expect(guard.yamlDirty.value).toBe(false);
  });
});
