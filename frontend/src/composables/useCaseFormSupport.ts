import { computed, ref, type Ref } from 'vue';
import type { SelectOption } from 'naive-ui';
import { listCasesPaged } from '@/api/cases';
import { listDataFiles } from '@/api/dataFiles';
import { listEndpointsPaged } from '@/api/endpoints';
import type { DataFileSummary, EndpointRead, TestCaseRead } from '@/api/types';
import { useProjectStore } from '@/stores/project';

interface UseCaseFormSupportOptions {
  projectId: () => number;
  editingCaseId: () => number | undefined;
  propEndpoints: () => EndpointRead[];
  propDataFiles: () => DataFileSummary[];
  prereqCaseIds: Ref<number[]>;
}

/** 管理用例抽屉辅助下拉数据（端点、DDT 数据文件、环境与前置用例候选）的懒加载与衍生选项。 */
export function useCaseFormSupport(options: UseCaseFormSupportOptions) {
  const projectStore = useProjectStore();

  const localEndpoints = ref<EndpointRead[]>([]);
  const localDataFiles = ref<DataFileSummary[]>([]);
  const prereqCases = ref<TestCaseRead[]>([]);
  const prereqTotal = ref(0);
  const prereqLoading = ref(false);

  const effectiveEndpoints = computed(() =>
    options.propEndpoints().length > 0 ? options.propEndpoints() : localEndpoints.value,
  );
  const effectiveDataFiles = computed(() =>
    options.propDataFiles().length > 0 ? options.propDataFiles() : localDataFiles.value,
  );

  const endpointOptions = computed<SelectOption[]>(() =>
    effectiveEndpoints.value.map((ep) => ({ label: `${ep.method} ${ep.path}`, value: ep.id })),
  );
  const dataFileOptions = computed<SelectOption[]>(() =>
    effectiveDataFiles.value.map((item) => ({
      label: `${item.data_file} (${item.row_count} 行)`,
      value: item.data_file,
    })),
  );
  const envSelectOptions = computed<SelectOption[]>(() =>
    projectStore.projectEnvironments.map((env) => ({
      label: `${env.name} (${env.base_url})`,
      value: env.id,
    })),
  );
  const prereqOptions = computed<SelectOption[]>(() => {
    const selfId = options.editingCaseId();
    return prereqCases.value
      .filter((tc) => tc.id !== selfId)
      .map((tc) => {
        const vars = (tc.extract || []).map((r) => r.var_name).filter(Boolean);
        const suffix = vars.length > 0 ? ` → 提取: ${vars.join(', ')}` : '';
        return { label: `[${tc.case_code || `#${tc.id}`}] ${tc.name}${suffix}`, value: tc.id };
      });
  });

  const selectedPrereqCaseObjs = computed(() =>
    prereqCases.value.filter((tc) => options.prereqCaseIds.value.includes(tc.id)),
  );

  async function fetchPrereqCases(keyword: string): Promise<void> {
    const pid = options.projectId();
    if (!pid || pid <= 0) return;
    prereqLoading.value = true;
    try {
      const res = await listCasesPaged(pid, {
        keyword: keyword || undefined,
        limit: 500,
        offset: 0,
        hydrateYaml: false,
      });
      prereqCases.value = res.items;
      prereqTotal.value = res.total;
    } catch {
      // 前置候选拉取失败不阻断表单编辑
    } finally {
      prereqLoading.value = false;
    }
  }

  async function loadWorkbenchSupport(): Promise<void> {
    const pid = options.projectId();
    if (!pid || pid <= 0) return;
    const tasks: Promise<void>[] = [];
    if (projectStore.projectEnvironments.length === 0) {
      tasks.push(projectStore.loadProjectEnvironments(pid));
    }
    if (options.propEndpoints().length === 0 && localEndpoints.value.length === 0) {
      tasks.push(
        listEndpointsPaged(pid, { limit: 500, offset: 0 })
          .then((res) => {
            localEndpoints.value = res.items;
          })
          .catch(() => {}),
      );
    }
    if (options.propDataFiles().length === 0 && localDataFiles.value.length === 0) {
      tasks.push(
        listDataFiles(pid)
          .then((res) => {
            localDataFiles.value = res;
          })
          .catch(() => {}),
      );
    }
    tasks.push(fetchPrereqCases(''));
    await Promise.all(tasks);
  }

  function handlePrereqSearch(query: string): void {
    if (prereqTotal.value > 500) {
      void fetchPrereqCases(query);
    }
  }

  function resetSupportOnProjectChange(): void {
    localEndpoints.value = [];
    localDataFiles.value = [];
    prereqCases.value = [];
    prereqTotal.value = 0;
    options.prereqCaseIds.value = [];
  }

  return {
    localEndpoints,
    localDataFiles,
    prereqCases,
    prereqTotal,
    prereqLoading,
    effectiveEndpoints,
    effectiveDataFiles,
    endpointOptions,
    dataFileOptions,
    envSelectOptions,
    prereqOptions,
    selectedPrereqCaseObjs,
    fetchPrereqCases,
    loadWorkbenchSupport,
    handlePrereqSearch,
    resetSupportOnProjectChange,
  };
}
