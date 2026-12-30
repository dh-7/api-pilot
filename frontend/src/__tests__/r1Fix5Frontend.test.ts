import { describe, expect, it } from 'vitest';
import { confirmSwitchDataFileWhenDirty } from '@/views/DataFilesView.vue';
import {
  shouldHandleCaseShortcut,
  type CaseDrawerGuardState,
} from '@/components/cases/CaseFormDrawer.vue';
import caseFormDrawerSource from '@/components/cases/CaseFormDrawer.vue?raw';
import ddtGridEditorSource from '@/components/common/DdtGridEditor.vue?raw';

describe('R1-FIX5a FINAL-P1-87 数据文件切换未应用 YAML 草稿确认', () => {
  it('脏草稿切换文件必须二次确认，取消拒绝、确认放行', async () => {
    const confirmCalls: Array<string | null> = [];

    const cancelled = await confirmSwitchDataFileWhenDirty(
      'orders.yaml',
      'users.yaml',
      true,
      (currentFilename) => {
        confirmCalls.push(currentFilename);
        return false;
      },
    );
    expect(cancelled).toBe(false);
    expect(confirmCalls).toEqual(['orders.yaml']);

    const confirmed = await confirmSwitchDataFileWhenDirty(
      'orders.yaml',
      'users.yaml',
      true,
      async (currentFilename) => {
        confirmCalls.push(currentFilename);
        return true;
      },
    );
    expect(confirmed).toBe(true);
    expect(confirmCalls).toEqual(['orders.yaml', 'orders.yaml']);
  });

  it('草稿干净或点击当前文件时直接放行且不触发确认弹窗', async () => {
    let confirmCalls = 0;
    const confirmDiscard = (): boolean => {
      confirmCalls += 1;
      return false;
    };

    expect(
      await confirmSwitchDataFileWhenDirty('orders.yaml', 'users.yaml', false, confirmDiscard),
    ).toBe(true);
    expect(
      await confirmSwitchDataFileWhenDirty('orders.yaml', 'orders.yaml', true, confirmDiscard),
    ).toBe(true);
    expect(confirmCalls).toBe(0);
  });
});

describe('R1-FIX5a FINAL-P1-87 / FINAL-P1-84 源码链路耦合校验', () => {
  it('CaseFormDrawer 所有 NTabPane 均显式配置 display-directive="show:lazy" 防止切 Tab 卸载丢草稿', () => {
    const tabPanes = caseFormDrawerSource.match(/<NTabPane\b[^>]*>/g) ?? [];
    expect(tabPanes.length).toBeGreaterThanOrEqual(4);
    for (const pane of tabPanes) {
      expect(pane).toContain('display-directive="show:lazy"');
    }
  });

  it('CaseFormDrawer setup 直接调用四个导出守卫谓词而非内联复制条件', () => {
    const setupMatch = caseFormDrawerSource.match(
      /<script\s+setup[^>]*>([\s\S]*?)<\/script>/,
    );
    expect(setupMatch).not.toBeNull();
    const setupCode = setupMatch?.[1] ?? '';

    const guardCallPatterns = [
      /\bcanStartCaseSubmit\s*\(/,
      /\bcanStartCaseDebug\s*\(/,
      /\bcanCloseCaseDrawer\s*\(/,
      /\bshouldHandleCaseShortcut\s*\(/,
    ];
    for (const pattern of guardCallPatterns) {
      expect(setupCode).toMatch(pattern);
    }
  });

  it('shouldHandleCaseShortcut 在抽屉可见且非保存/调试/高危确认时放行', () => {
    const state: CaseDrawerGuardState = {
      show: true,
      saving: false,
      debugging: false,
      highRiskConfirmOpen: false,
    };
    expect(shouldHandleCaseShortcut(state)).toBe(true);
    expect(shouldHandleCaseShortcut({ ...state, show: false })).toBe(false);
    expect(shouldHandleCaseShortcut({ ...state, saving: true })).toBe(false);
    expect(shouldHandleCaseShortcut({ ...state, debugging: true })).toBe(false);
    expect(shouldHandleCaseShortcut({ ...state, highRiskConfirmOpen: true })).toBe(false);
  });

  it('DdtGridEditor 向外同步 yamlDirty 并暴露只读 isDirty 查询', () => {
    expect(ddtGridEditorSource).toContain("'update:dirty'");
    expect(ddtGridEditorSource).toContain("emit('update:dirty'");
    expect(ddtGridEditorSource).toContain('defineExpose');
    expect(ddtGridEditorSource).toContain('isDirty: () => yamlDirty.value');
  });
});
