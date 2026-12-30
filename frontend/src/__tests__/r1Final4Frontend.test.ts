import { describe, expect, it, vi } from 'vitest';
import {
  createCaseDrawerDirtyGuard,
  evaluateCaseViewModeSwitch,
  isCaseDrawerDirty,
  resolveCaseDrawerCloseDecision,
} from '@/components/cases/CaseFormDrawer.vue';
import {
  buildDataFileDeleteConfirmText,
  confirmSwitchDataFileWhenDirty,
  createDataFileEditorController,
  handleProjectChangeWithDirtyGuard,
} from '@/views/DataFilesView.vue';
import type { DataFileRead, DataFileSummary, DataFileUpsert } from '@/api/types';
import caseAssertionsDdtTabSource from '@/components/cases/CaseAssertionsDdtTab.vue?raw';
import caseFormDrawerSource from '@/components/cases/CaseFormDrawer.vue?raw';

function makeDataFile(
  filename: string,
  rows: Array<Record<string, unknown>> = [],
): DataFileRead {
  return {
    filename,
    data_file: `data/${filename}`,
    row_count: rows.length,
    rows,
  };
}

function makeSummary(filename: string): DataFileSummary {
  return { filename, data_file: `data/${filename}`, row_count: 1 };
}

function makeUpsert(): (
  pid: number,
  filename: string,
  payload: DataFileUpsert,
) => Promise<DataFileRead> {
  return async (_pid, filename, payload) => makeDataFile(filename, payload.rows);
}

describe('R1-FINAL4 FINAL-P1-87 内联 DDT YAML 脏草稿全链路防丢失', () => {
  describe('CaseFormDrawer 纯行为决策', () => {
    it('isCaseDrawerDirty 合并表单脏态与内联 DDT YAML 脏态以触发关闭确认', () => {
      expect(isCaseDrawerDirty(false, false)).toBe(false);
      expect(isCaseDrawerDirty(true, false)).toBe(true);
      expect(isCaseDrawerDirty(false, true)).toBe(true);
      expect(isCaseDrawerDirty(true, true)).toBe(true);
    });

    it('evaluateCaseViewModeSwitch 在内联 DDT YAML 未应用时阻止表单切整用例 YAML', () => {
      const blocked = evaluateCaseViewModeSwitch('form', 'yaml', true);
      expect(blocked.allowed).toBe(false);
      expect(blocked.reason).toBe(
        '内联 DDT 表格存在未应用的 YAML 草稿，请先点击应用或放弃后再切换至整用例 YAML 模式',
      );
      expect(evaluateCaseViewModeSwitch('form', 'yaml', false)).toEqual({ allowed: true });
      expect(evaluateCaseViewModeSwitch('yaml', 'form', true)).toEqual({ allowed: true });
      expect(evaluateCaseViewModeSwitch('form', 'form', true)).toEqual({ allowed: true });
      expect(evaluateCaseViewModeSwitch('yaml', 'yaml', true)).toEqual({ allowed: true });
    });
  });

  describe('confirmSwitchDataFileWhenDirty 门禁', () => {
    it('脏草稿切换不同文件必须二次确认，取消拒绝、确认放行', async () => {
      const confirmCalls: Array<string | null> = [];

      const denied = await confirmSwitchDataFileWhenDirty(
        'a.yaml',
        'b.yaml',
        true,
        (currentFilename) => {
          confirmCalls.push(currentFilename);
          return false;
        },
      );
      expect(denied).toBe(false);

      const allowed = await confirmSwitchDataFileWhenDirty(
        'a.yaml',
        'b.yaml',
        true,
        async (currentFilename) => {
          confirmCalls.push(currentFilename);
          return true;
        },
      );
      expect(allowed).toBe(true);
      expect(confirmCalls).toEqual(['a.yaml', 'a.yaml']);
    });

    it('草稿干净或同一文件直接放行且不触发确认', () => {
      const confirmDiscard = vi.fn(() => false);
      expect(confirmSwitchDataFileWhenDirty('a.yaml', 'b.yaml', false, confirmDiscard)).toBe(true);
      expect(confirmSwitchDataFileWhenDirty('a.yaml', 'a.yaml', true, confirmDiscard)).toBe(true);
      expect(confirmDiscard).not.toHaveBeenCalled();
    });
  });

  describe('DataFilesView 控制器脏态防覆盖', () => {
    it('无选中文件但存在脏草稿时刷新不会自动选中首文件', async () => {
      let dirty = true;
      const getDataFile = vi.fn(async (_pid: number, filename: string) =>
        makeDataFile(filename),
      );
      const controller = createDataFileEditorController({
        getPid: () => 1,
        listDataFiles: vi.fn(async () => [makeSummary('a.yaml'), makeSummary('b.yaml')]),
        getDataFile,
        upsertDataFile: makeUpsert(),
        isYamlDirty: () => dirty,
        setYamlDirty: (next) => {
          dirty = next;
        },
        confirmDiscardYamlDraft: vi.fn(() => true),
      });

      await controller.loadFiles();
      expect(controller.selectedFilename.value).toBeNull();
      expect(getDataFile).not.toHaveBeenCalled();
    });

    it('已选中文件且有脏草稿时刷新不清空选择也不静默切换其他文件', async () => {
      let dirty = false;
      let list: DataFileSummary[] = [makeSummary('a.yaml'), makeSummary('b.yaml')];
      const getDataFile = vi.fn(async (_pid: number, filename: string) =>
        makeDataFile(filename, [{ id: 1 }]),
      );
      const confirmDiscard = vi.fn(() => true);
      const controller = createDataFileEditorController({
        getPid: () => 1,
        listDataFiles: vi.fn(async () => list),
        getDataFile,
        upsertDataFile: makeUpsert(),
        isYamlDirty: () => dirty,
        setYamlDirty: (next) => {
          dirty = next;
        },
        confirmDiscardYamlDraft: confirmDiscard,
      });

      await controller.loadFiles();
      expect(controller.selectedFilename.value).toBe('a.yaml');
      expect(controller.rowsData.value).toEqual([{ id: 1 }]);

      dirty = true;
      list = [makeSummary('b.yaml')];
      await controller.loadFiles();
      expect(controller.selectedFilename.value).toBe('a.yaml');
      expect(controller.rowsData.value).toEqual([{ id: 1 }]);
      expect(getDataFile).toHaveBeenCalledTimes(1);
      expect(confirmDiscard).not.toHaveBeenCalled();
    });

    it('干净态刷新自动选中首文件且不触发确认弹窗', async () => {
      const confirmDiscard = vi.fn(() => false);
      const getDataFile = vi.fn(async (_pid: number, filename: string) =>
        makeDataFile(filename),
      );
      const controller = createDataFileEditorController({
        getPid: () => 1,
        listDataFiles: vi.fn(async () => [makeSummary('a.yaml')]),
        getDataFile,
        upsertDataFile: makeUpsert(),
        confirmDiscardYamlDraft: confirmDiscard,
      });

      await controller.loadFiles();
      expect(controller.selectedFilename.value).toBe('a.yaml');
      expect(getDataFile).toHaveBeenCalledTimes(1);
      expect(confirmDiscard).not.toHaveBeenCalled();
    });

    it('控制器 selectFile 脏态切换先确认，取消保留原文件、确认后切换并复位脏态', async () => {
      let dirty = false;
      let allowSwitch = false;
      const getDataFile = vi.fn(async (_pid: number, filename: string) =>
        makeDataFile(filename),
      );
      const confirmDiscard = vi.fn((currentFilename: string | null) => {
        expect(currentFilename).toBe('a.yaml');
        return allowSwitch;
      });
      const controller = createDataFileEditorController({
        getPid: () => 1,
        listDataFiles: vi.fn(async () => [makeSummary('a.yaml'), makeSummary('b.yaml')]),
        getDataFile,
        upsertDataFile: makeUpsert(),
        isYamlDirty: () => dirty,
        setYamlDirty: (next) => {
          dirty = next;
        },
        confirmDiscardYamlDraft: confirmDiscard,
      });

      await controller.loadFiles();
      expect(controller.selectedFilename.value).toBe('a.yaml');

      dirty = true;
      await controller.selectFile('b.yaml');
      expect(confirmDiscard).toHaveBeenCalledTimes(1);
      expect(controller.selectedFilename.value).toBe('a.yaml');
      expect(dirty).toBe(true);
      expect(getDataFile).toHaveBeenCalledTimes(1);

      allowSwitch = true;
      await controller.selectFile('b.yaml');
      expect(confirmDiscard).toHaveBeenCalledTimes(2);
      expect(controller.selectedFilename.value).toBe('b.yaml');
      expect(dirty).toBe(false);
      expect(getDataFile).toHaveBeenCalledTimes(2);
    });
  });

  describe('跨组件事件接线回归', () => {
    it('CaseAssertionsDdtTab 向上透传 DdtGridEditor 的 update:dirty 事件', () => {
      expect(caseAssertionsDdtTabSource).toContain("'update:ddtYamlDirty'");
      expect(caseAssertionsDdtTabSource).toContain(
        '@update:dirty="emit(\'update:ddtYamlDirty\', $event)"',
      );
    });

    it('CaseFormDrawer 绑定脏态并调用行为决策函数与提交前拦截', () => {
      expect(caseFormDrawerSource).toContain(
        '@update:ddt-yaml-dirty="ddtYamlDirty = $event"',
      );
      expect(caseFormDrawerSource).toMatch(/\bisCaseDrawerDirty\s*\(/);
      expect(caseFormDrawerSource).toMatch(/\bevaluateCaseViewModeSwitch\s*\(/);
      expect(caseFormDrawerSource).toMatch(/if \(ddtYamlDirty\.value\)/);
    });
  });
});

describe('R1-CLOSE3 FINAL-P1-87 脏确认守卫泄漏根治', () => {
  describe('CaseFormDrawer 脏关闭守卫状态机', () => {
    it('resolveCaseDrawerCloseDecision 保存中阻断、一次性跳过放行、脏态触发放弃确认', () => {
      expect(
        resolveCaseDrawerCloseDecision({
          saving: true,
          skipDirtyConfirmOnce: false,
          dirty: true,
        }),
      ).toBe('blocked');
      expect(
        resolveCaseDrawerCloseDecision({
          saving: true,
          skipDirtyConfirmOnce: true,
          dirty: true,
        }),
      ).toBe('blocked');
      expect(
        resolveCaseDrawerCloseDecision({
          saving: false,
          skipDirtyConfirmOnce: true,
          dirty: true,
        }),
      ).toBe('close-immediately');
      expect(
        resolveCaseDrawerCloseDecision({
          saving: false,
          skipDirtyConfirmOnce: false,
          dirty: true,
        }),
      ).toBe('confirm-discard');
      expect(
        resolveCaseDrawerCloseDecision({
          saving: false,
          skipDirtyConfirmOnce: false,
          dirty: false,
        }),
      ).toBe('close-immediately');
    });

    it('首次保存成功关闭 → 重开抽屉 → 修改 DDT YAML → 请求关闭必须命中放弃确认', () => {
      const guard = createCaseDrawerDirtyGuard();

      // 保存成功后同步关闭事件可放行一次，但结束后绝不遗留跳过标记
      let synchronousCloseAction: string | null = null;
      guard.completeSave(() => {
        synchronousCloseAction = guard.requestClose({ saving: false, dirty: true });
      });
      expect(synchronousCloseAction).toBe('close-immediately');
      expect(guard.skipDirtyConfirmOnce).toBe(false);

      // 模拟首次保存成功关闭与再次打开抽屉时 watcher 均强制清零
      guard.markSaveSucceeded();
      guard.resetOnDrawerWatch();
      guard.resetOnDrawerWatch();
      expect(guard.skipDirtyConfirmOnce).toBe(false);

      // 重开抽屉后修改 DDT YAML（未应用）再点击取消/关闭：必须弹出放弃确认
      expect(guard.requestClose({ saving: false, dirty: true })).toBe('confirm-discard');
      expect(guard.requestClose({ saving: true, dirty: true })).toBe('blocked');
      expect(guard.requestClose({ saving: false, dirty: false })).toBe('close-immediately');
    });
  });

  describe('DataFilesView 项目切换脏态守卫', () => {
    it('存在未应用 YAML 草稿切换项目时取消：回切原项目且不重置、保留草稿与脏态', async () => {
      let dirty = true;
      let draft = 'rows:\n  - case_label: sample_row_1';
      let resetCalls = 0;
      const loadedPids: number[] = [];
      const replacedPids: number[] = [];
      const confirmDiscard = vi.fn(async () => false);

      const outcome = await handleProjectChangeWithDirtyGuard({
        prevPid: 1,
        nextPid: 2,
        isYamlDirty: dirty,
        confirmDiscard,
        onDiscard: () => {
          dirty = false;
          draft = '';
          resetCalls += 1;
          loadedPids.push(2);
        },
        onRevert: (prevPid) => {
          replacedPids.push(prevPid);
        },
      });

      expect(outcome).toBe('reverted');
      expect(confirmDiscard).toHaveBeenCalledTimes(1);
      expect(confirmDiscard).toHaveBeenCalledWith(1, 2);
      expect(replacedPids).toEqual([1]);
      expect(resetCalls).toBe(0);
      expect(loadedPids).toEqual([]);
      expect(dirty).toBe(true);
      expect(draft).toBe('rows:\n  - case_label: sample_row_1');
    });

    it('存在未应用 YAML 草稿切换项目时确认放弃：清零脏态、重置并加载新项目文件', async () => {
      let dirty = true;
      let draft = 'rows:\n  - case_label: sample_row_1';
      let resetCalls = 0;
      const loadedPids: number[] = [];
      const replacedPids: number[] = [];
      const confirmDiscard = vi.fn(async () => true);

      const outcome = await handleProjectChangeWithDirtyGuard({
        prevPid: 1,
        nextPid: 2,
        isYamlDirty: dirty,
        confirmDiscard,
        onDiscard: () => {
          dirty = false;
          draft = '';
          resetCalls += 1;
          loadedPids.push(2);
        },
        onRevert: (prevPid) => {
          replacedPids.push(prevPid);
        },
      });

      expect(outcome).toBe('discarded');
      expect(confirmDiscard).toHaveBeenCalledTimes(1);
      expect(dirty).toBe(false);
      expect(draft).toBe('');
      expect(resetCalls).toBe(1);
      expect(loadedPids).toEqual([2]);
      expect(replacedPids).toEqual([]);
    });

    it('草稿干净时切换项目不弹确认，直接重置并加载新项目文件', async () => {
      const confirmDiscard = vi.fn(async () => false);
      let resetCalls = 0;
      const loadedPids: number[] = [];

      const outcome = await handleProjectChangeWithDirtyGuard({
        prevPid: 1,
        nextPid: 2,
        isYamlDirty: false,
        confirmDiscard,
        onDiscard: () => {
          resetCalls += 1;
          loadedPids.push(2);
        },
        onRevert: () => undefined,
      });

      expect(outcome).toBe('clean');
      expect(confirmDiscard).not.toHaveBeenCalled();
      expect(resetCalls).toBe(1);
      expect(loadedPids).toEqual([2]);
    });

    it('删除当前正在编辑且有未应用 YAML 草稿的文件时，确认文案明确提示草稿一并丢失', () => {
      const dirtySelected = buildDataFileDeleteConfirmText('orders.yaml', 'orders.yaml', true);
      expect(dirtySelected).toContain('当前存在未应用的 YAML 草稿，删除后将一并丢失');
      const dirtyOther = buildDataFileDeleteConfirmText('orders.yaml', 'users.yaml', true);
      expect(dirtyOther).not.toContain('未应用的 YAML 草稿');
      const cleanSelected = buildDataFileDeleteConfirmText('orders.yaml', 'orders.yaml', false);
      expect(cleanSelected).not.toContain('未应用的 YAML 草稿');
    });
  });
});
