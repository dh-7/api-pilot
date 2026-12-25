import { defineStore } from 'pinia';
import { computed, ref } from 'vue';
import { listEnvironments } from '@/api/environments';
import { listProjects } from '@/api/projects';
import type { EnvironmentRead, ProjectRead } from '@/api/types';

const ACTIVE_PROJECT_STORAGE_KEY = 'apipilot_active_project_id';
const ACTIVE_ENV_MAP_STORAGE_KEY = 'apipilot_active_env_map';

function resolveSafeStorage(): Storage | null {
  if (typeof window !== 'undefined' && window.localStorage) {
    return window.localStorage;
  }
  if (typeof globalThis.localStorage !== 'undefined') {
    return globalThis.localStorage;
  }
  return null;
}

function readActiveEnvMap(): Record<string, number> {
  const raw = resolveSafeStorage()?.getItem(ACTIVE_ENV_MAP_STORAGE_KEY);
  if (!raw) {
    return {};
  }
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
      return {};
    }
    const out: Record<string, number> = {};
    for (const [k, v] of Object.entries(parsed)) {
      if (typeof v === 'number' && Number.isInteger(v) && v > 0) {
        out[k] = v;
      }
    }
    return out;
  } catch {
    return {};
  }
}

export const useProjectStore = defineStore('project', () => {
  const projects = ref<ProjectRead[]>([]);
  const loading = ref(false);
  const loadError = ref<string | null>(null);

  const rawStored = resolveSafeStorage()?.getItem(ACTIVE_PROJECT_STORAGE_KEY) ?? null;
  const storedId = rawStored ? Number(rawStored) : NaN;
  const activeProjectId = ref<number | null>(Number.isFinite(storedId) && storedId > 0 ? storedId : null);

  const projectEnvironments = ref<EnvironmentRead[]>([]);
  const envLoading = ref(false);
  const envProjectId = ref<number | null>(null);
  const activeEnvIdByProject = ref<Record<string, number>>(readActiveEnvMap());
  let envLoadSeq = 0;

  const activeProject = computed<ProjectRead | null>(() => {
    if (activeProjectId.value === null) {
      return null;
    }
    return projects.value.find((item) => item.id === activeProjectId.value) ?? null;
  });

  const activeEnvId = computed<number | null>(() => {
    const pid = envProjectId.value ?? activeProjectId.value;
    if (!pid) {
      return null;
    }
    const stored = activeEnvIdByProject.value[String(pid)];
    if (stored && projectEnvironments.value.some((env) => env.id === stored)) {
      return stored;
    }
    return projectEnvironments.value[0]?.id ?? null;
  });

  const activeEnvironment = computed<EnvironmentRead | null>(() => {
    const eid = activeEnvId.value;
    if (eid === null) {
      return null;
    }
    return projectEnvironments.value.find((env) => env.id === eid) ?? null;
  });

  async function loadProjects(): Promise<void> {
    loading.value = true;
    loadError.value = null;
    try {
      projects.value = await listProjects();
      if (
        activeProjectId.value !== null &&
        !projects.value.some((item) => item.id === activeProjectId.value)
      ) {
        setActiveProjectId(null);
        clearProjectEnvironments();
      }
    } catch (error) {
      loadError.value = error instanceof Error ? error.message : '加载项目列表失败';
    } finally {
      loading.value = false;
    }
  }

  function setActiveProjectId(pid: number | null): void {
    activeProjectId.value = pid;
    const storage = resolveSafeStorage();
    if (!storage) {
      return;
    }
    if (pid === null) {
      storage.removeItem(ACTIVE_PROJECT_STORAGE_KEY);
    } else {
      storage.setItem(ACTIVE_PROJECT_STORAGE_KEY, String(pid));
    }
  }

  function persistEnvMap(map: Record<string, number>): void {
    const storage = resolveSafeStorage();
    if (!storage) {
      return;
    }
    if (Object.keys(map).length === 0) {
      storage.removeItem(ACTIVE_ENV_MAP_STORAGE_KEY);
    } else {
      storage.setItem(ACTIVE_ENV_MAP_STORAGE_KEY, JSON.stringify(map));
    }
  }

  function setActiveEnvId(pid: number, envId: number | null): void {
    const next = { ...activeEnvIdByProject.value };
    if (envId === null) {
      delete next[String(pid)];
    } else {
      next[String(pid)] = envId;
    }
    activeEnvIdByProject.value = next;
    persistEnvMap(next);
  }

  async function loadProjectEnvironments(pid: number | null): Promise<void> {
    const seq = ++envLoadSeq;
    if (!pid || !Number.isInteger(pid) || pid <= 0) {
      envProjectId.value = null;
      projectEnvironments.value = [];
      return;
    }
    if (envProjectId.value !== pid) {
      envProjectId.value = pid;
      projectEnvironments.value = [];
    }
    envLoading.value = true;
    try {
      const list = await listEnvironments(pid);
      if (seq !== envLoadSeq) {
        return;
      }
      projectEnvironments.value = list;
      const savedId = activeEnvIdByProject.value[String(pid)];
      if (savedId && !list.some((env) => env.id === savedId)) {
        setActiveEnvId(pid, list[0]?.id ?? null);
      } else if (!savedId && list[0]) {
        setActiveEnvId(pid, list[0].id);
      }
    } catch {
      if (seq === envLoadSeq) {
        projectEnvironments.value = [];
      }
    } finally {
      if (seq === envLoadSeq) {
        envLoading.value = false;
      }
    }
  }

  function clearProjectEnvironments(): void {
    envLoadSeq += 1;
    envProjectId.value = null;
    projectEnvironments.value = [];
    activeEnvIdByProject.value = {};
    persistEnvMap({});
  }

  function resetAll(): void {
    projects.value = [];
    loading.value = false;
    loadError.value = null;
    setActiveProjectId(null);
    clearProjectEnvironments();
  }

  return {
    projects,
    loading,
    loadError,
    activeProjectId,
    activeProject,
    projectEnvironments,
    envLoading,
    activeEnvId,
    activeEnvironment,
    loadProjects,
    setActiveProjectId,
    loadProjectEnvironments,
    setActiveEnvId,
    clearProjectEnvironments,
    resetAll,
  };
});
