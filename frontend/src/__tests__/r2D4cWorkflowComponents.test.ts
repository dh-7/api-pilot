import { describe, expect, it } from 'vitest';
import {
  REMOVE_DEPRECATED_WARNING,
  resetDeprecatedOptions,
  resolveDeprecatedToggle,
  shouldConfirmRemoveDeprecated,
  type DeprecatedImportOptions,
} from '@/components/endpoints/EndpointImportModal.vue';
import {
  shouldApplyAuthTestResult,
  type AuthEditorMode,
} from '@/components/environments/AuthConfigEditor.vue';
import {
  collectEnvironmentVarKeys,
  resolvePreviewEnvId,
} from '@/components/suites/SuiteCaseSorter.vue';
import endpointImportModalSource from '@/components/endpoints/EndpointImportModal.vue?raw';
import authConfigEditorSource from '@/components/environments/AuthConfigEditor.vue?raw';
import generateFlowWizardSource from '@/components/endpoints/GenerateFlowWizard.vue?raw';
import suiteCaseSorterSource from '@/components/suites/SuiteCaseSorter.vue?raw';

const SAFE_OPTIONS: DeprecatedImportOptions = {
  sync_deprecated: true,
  remove_deprecated: false,
};

describe('R2-D4c FINAL-P2-103 废弃标记与破坏性删除互斥、确认与复位', () => {
  it('开启破坏性删除自动关闭废弃标记，开启废弃标记自动关闭破坏性删除', () => {
    const removing = resolveDeprecatedToggle(SAFE_OPTIONS, 'remove_deprecated', true);
    expect(removing).toEqual({ sync_deprecated: false, remove_deprecated: true });

    const syncing = resolveDeprecatedToggle(removing, 'sync_deprecated', true);
    expect(syncing).toEqual({ sync_deprecated: true, remove_deprecated: false });

    // 关闭操作不误清另一个已关闭的开关
    expect(resolveDeprecatedToggle(removing, 'remove_deprecated', false)).toEqual({
      sync_deprecated: false,
      remove_deprecated: false,
    });
    expect(resolveDeprecatedToggle(syncing, 'sync_deprecated', false)).toEqual({
      sync_deprecated: false,
      remove_deprecated: false,
    });
  });

  it('仅开启 remove_deprecated 时触发导入前二次确认', () => {
    expect(shouldConfirmRemoveDeprecated(SAFE_OPTIONS)).toBe(false);
    expect(
      shouldConfirmRemoveDeprecated({ sync_deprecated: false, remove_deprecated: true }),
    ).toBe(true);
  });

  it('弹窗开关或成功导入后复位破坏性开关并恢复安全同步默认值', () => {
    expect(resetDeprecatedOptions({ sync_deprecated: false, remove_deprecated: true })).toEqual({
      sync_deprecated: true,
      remove_deprecated: false,
    });
    expect(resetDeprecatedOptions(SAFE_OPTIONS)).toEqual(SAFE_OPTIONS);
    expect(
      resetDeprecatedOptions({ sync_deprecated: false, remove_deprecated: false }),
    ).toEqual({
      sync_deprecated: false,
      remove_deprecated: false,
    });
  });

  it('组件模板展示醒目红色警告并通过 dialog.warning 二次确认', () => {
    expect(REMOVE_DEPRECATED_WARNING).toContain('endpoint_id 被置空且不可恢复');
    expect(endpointImportModalSource).toContain('dialog.warning(');
    expect(endpointImportModalSource).toContain('confirmRemoveDeprecated(urlForm)');
    expect(endpointImportModalSource).toContain('confirmRemoveDeprecated(graphqlForm)');
    expect(endpointImportModalSource).toContain('type="error"');
    expect(endpointImportModalSource).toContain('{{ removeDeprecatedWarning }}');
    // 打开/关闭弹窗与成功导入后均需复位 remove_deprecated
    expect(endpointImportModalSource).toContain('resetUrlDeprecatedOptions()');
    expect(endpointImportModalSource).toContain('resetGraphqlDeprecatedOptions()');
  });
});

describe('R2-D4c FINAL-P2-104 鉴权配置变更使自检失效与过期响应过滤', () => {
  it('配置变更（编辑/切模式/baseUrl）递增序号使旧请求失效', () => {
    let testReqSeq = 0;
    const firstSeq = ++testReqSeq;
    const mode: AuthEditorMode = 'oauth2_client_credentials';
    expect(shouldApplyAuthTestResult(firstSeq, testReqSeq, mode, mode)).toBe(true);

    // 编辑/切换模式/baseUrl 变化统一走 invalidate -> testReqSeq += 1
    testReqSeq += 1;
    expect(shouldApplyAuthTestResult(firstSeq, testReqSeq, mode, mode)).toBe(false);

    const secondSeq = ++testReqSeq;
    expect(secondSeq).toBeGreaterThan(firstSeq);
    expect(shouldApplyAuthTestResult(secondSeq, testReqSeq, mode, mode)).toBe(true);
    expect(shouldApplyAuthTestResult(firstSeq, testReqSeq, mode, mode)).toBe(false);
  });

  it('仅序号最新且鉴权模式一致的自检响应允许写入结果', () => {
    const testReqSeq = 2;
    const seq = 2;
    const mode: AuthEditorMode = 'oauth2_client_credentials';

    expect(shouldApplyAuthTestResult(seq, testReqSeq, mode, mode)).toBe(true);
    // 请求在途切换模式（即使未走 invalidate）也不允许应用
    expect(shouldApplyAuthTestResult(seq, testReqSeq, mode, 'http_login')).toBe(false);
    // 字段编辑触发 invalidate 后，旧序号响应被丢弃
    expect(shouldApplyAuthTestResult(seq, testReqSeq + 1, mode, mode)).toBe(false);
  });

  it('测试期间禁用模式切换并在配置编辑路径清空自检结果', () => {
    expect(authConfigEditorSource).toContain(':disabled="testing"');
    expect(authConfigEditorSource).toContain('let testReqSeq = 0');
    expect(authConfigEditorSource).toContain('const seq = ++testReqSeq');
    expect(authConfigEditorSource).toContain('const modeSnapshot = mode.value');
    expect(authConfigEditorSource).toContain('shouldApplyAuthTestResult(');
    expect(authConfigEditorSource).toMatch(
      /function invalidateAuthTest\(\): void \{[\s\S]*?testResult\.value = null/,
    );
    expect(authConfigEditorSource).toMatch(
      /function emitUpdate\(\): void \{[\s\S]*?invalidateAuthTest\(\)/,
    );
    expect(authConfigEditorSource).toMatch(
      /function handleModeChange\([\s\S]*?invalidateAuthTest\(\)/,
    );
    expect(authConfigEditorSource).toMatch(
      /watch\(\s*\(\) => props\.baseUrl,[\s\S]*?invalidateAuthTest\(\)/,
    );
  });
});

describe('R2-D4c FINAL-P2-107 GenerateFlowWizard 两步向导死代码清理', () => {
  it('不再残留 handleSavePreview 死函数、第三步分支与 result 死状态', () => {
    expect(generateFlowWizardSource).not.toContain('handleSavePreview');
    expect(generateFlowWizardSource).not.toContain('currentStep === 3');
    expect(generateFlowWizardSource).not.toContain('resultMeta');
    expect(generateFlowWizardSource).not.toContain('resultSuiteId');
    expect(generateFlowWizardSource).not.toContain('resultSaved');
    expect(generateFlowWizardSource).not.toContain('resultCases');
    expect(generateFlowWizardSource).not.toContain('resultDropped');
    expect(generateFlowWizardSource).not.toContain('resultWarnings');
    expect(generateFlowWizardSource).not.toContain('resultProbes');
    expect(generateFlowWizardSource).not.toContain('savingPreview');
    expect(generateFlowWizardSource).not.toContain('useRouter');
    expect(generateFlowWizardSource).not.toContain('createCase');
    expect(generateFlowWizardSource).not.toContain('analyzeSuiteDependencies');
  });

  it('步骤条准确展示两步流程并提示在 AI 生成任务抽屉查看进度', () => {
    const stepMatches = generateFlowWizardSource.match(/<NStep\s/g) ?? [];
    expect(stepMatches).toHaveLength(2);
    expect(generateFlowWizardSource).toContain('选择串联接口与顺序');
    expect(generateFlowWizardSource).toContain('配置业务场景并提交后台生成任务');
    expect(generateFlowWizardSource).toContain(
      '提交后可在右上角 AI 生成任务抽屉实时查看进度与保存预览',
    );
  });
});

describe('R2-D4c FINAL-P2-108 切换项目清理用例池与失效 previewEnvId 回退', () => {
  it('环境列表变化后失效的 previewEnvId 自动回退到新列表首项或 null', () => {
    const envs = [{ id: 11 }, { id: 12 }];
    expect(resolvePreviewEnvId(11, envs)).toBe(11);
    expect(resolvePreviewEnvId(99, envs)).toBe(11);
    expect(resolvePreviewEnvId(null, envs)).toBe(11);
    expect(resolvePreviewEnvId(99, [])).toBeNull();
    expect(resolvePreviewEnvId(null, [])).toBeNull();
  });

  it('activeEnvVarKeys 同源纳入默认 auth_config 与 auth_profiles 导出变量', () => {
    const keys = collectEnvironmentVarKeys({
      global_vars: { host: 'example.com' },
      secret_keys: ['api_key'],
      service_urls: { auth: 'http://auth.local' },
      auth_config: { export_var: 'default_token' },
      auth_profiles: {
        admin: { export_var: 'admin_token' },
        guest: {},
      },
    });
    expect(keys).toEqual(
      expect.arrayContaining([
        'host',
        'api_key',
        'service_urls',
        'service_urls.auth',
        'default_token',
        'admin_token',
        'access_token',
      ]),
    );
  });

  it('项目切换立即清空旧用例池、关键字与错误并带序号与项目守卫重拉', () => {
    expect(suiteCaseSorterSource).toContain('poolReqSeq += 1');
    expect(suiteCaseSorterSource).toContain("keyword.value = ''");
    expect(suiteCaseSorterSource).toContain('poolCases.value = []');
    expect(suiteCaseSorterSource).toContain('poolTotal.value = 0');
    expect(suiteCaseSorterSource).toContain("poolError.value = ''");
    expect(suiteCaseSorterSource).toContain('const targetPid = props.projectId');
    expect(suiteCaseSorterSource).toContain('currentSeq !== poolReqSeq || targetPid !== props.projectId');
    expect(suiteCaseSorterSource).toMatch(
      /catch \(err\) \{[\s\S]*?poolCases\.value = \[\];[\s\S]*?poolTotal\.value = 0;/,
    );
    expect(suiteCaseSorterSource).toMatch(
      /watch\(\s*\(\) => props\.environments,[\s\S]*?resolvePreviewEnvId\(/,
    );
  });
});
