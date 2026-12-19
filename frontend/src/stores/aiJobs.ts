import { computed, ref } from 'vue';
import { defineStore } from 'pinia';
import {
  cancelAiJob,
  listProjectAiJobs,
  submitBatchEndpointsGenerationAsync,
  submitEndpointGenerationAsync,
  submitFlowGenerationAsync,
} from '@/api/aiJobs';
import type {
  AiGenerationJobRead,
  AiJobStatus,
  BatchGenerateEndpointsRequest,
  GenerateCasesRequest,
  GenerateFlowRequest,
} from '@/api/types';

const ACTIVE_STATUSES = new Set<AiJobStatus>(['pending', 'running']);

export function isAiJobActive(status: AiJobStatus): boolean {
  return ACTIVE_STATUSES.has(status);
}

export const useAiJobsStore = defineStore('aiJobs', () => {
  const activeProjectId = ref<number | null>(null);
  const jobs = ref<AiGenerationJobRead[]>([]);
  const loading = ref(false);
  const drawerOpen = ref(false);
  const unreadDoneCount = ref(0);
  const lastCompletedStamp = ref(0);
  const lastDiagnoseCompletedStamp = ref(0);

  let generationSeq = 0;
  let pollTimer: ReturnType<typeof setInterval> | null = null;
  let visibilityListenerBound = false;

  const activeJobs = computed(() => jobs.value.filter((j) => isAiJobActive(j.status)));
  const activeCount = computed(() => activeJobs.value.length);
  const badgeCount = computed(() => activeCount.value + unreadDoneCount.value);

  function stopPolling(): void {
    if (pollTimer !== null) {
      clearInterval(pollTimer);
      pollTimer = null;
    }
  }

  function handleVisibilityChange(): void {
    if (typeof document === 'undefined') return;
    if (document.visibilityState === 'hidden') {
      stopPolling();
    } else if (activeProjectId.value && activeCount.value > 0) {
      void refreshJobs();
      ensurePolling();
    }
  }

  function bindVisibilityListener(): void {
    if (visibilityListenerBound || typeof document === 'undefined') return;
    document.addEventListener('visibilitychange', handleVisibilityChange);
    visibilityListenerBound = true;
  }

  function ensurePolling(): void {
    bindVisibilityListener();
    if (typeof document !== 'undefined' && document.visibilityState === 'hidden') {
      return;
    }
    if (activeCount.value <= 0 || !activeProjectId.value) {
      stopPolling();
      return;
    }
    if (pollTimer !== null) return;
    pollTimer = setInterval(() => {
      if (activeCount.value <= 0 || !activeProjectId.value) {
        stopPolling();
        return;
      }
      void refreshJobs();
    }, 1500);
  }

  function mergeJobsSnapshot(incoming: AiGenerationJobRead[]): void {
    const prevActiveIds = new Set(jobs.value.filter((j) => isAiJobActive(j.status)).map((j) => j.id));
    let newlyFinished = 0;
    let newlySaved = 0;
    let newlyDiagnosed = 0;
    for (const item of incoming) {
      if (prevActiveIds.has(item.id) && !isAiJobActive(item.status)) {
        newlyFinished += 1;
        if ((item.result_summary?.saved_case_ids?.length ?? 0) > 0) {
          newlySaved += 1;
        }
        if (item.job_type === 'diagnose_run') {
          newlyDiagnosed += 1;
        }
      }
    }
    jobs.value = incoming;
    if (newlyFinished > 0 && !drawerOpen.value) {
      unreadDoneCount.value += newlyFinished;
    }
    if (newlySaved > 0) {
      lastCompletedStamp.value = Date.now();
    }
    if (newlyDiagnosed > 0) {
      lastDiagnoseCompletedStamp.value = Date.now();
    }
    if (activeCount.value > 0) {
      ensurePolling();
    } else {
      stopPolling();
    }
  }

  function upsertJob(job: AiGenerationJobRead): void {
    if (activeProjectId.value !== null && job.project_id !== activeProjectId.value) {
      return;
    }
    const idx = jobs.value.findIndex((j) => j.id === job.id);
    const next = [...jobs.value];
    if (idx >= 0) {
      next[idx] = job;
    } else {
      next.unshift(job);
    }
    mergeJobsSnapshot(next);
  }

  async function refreshJobs(): Promise<void> {
    const pid = activeProjectId.value;
    if (!pid) return;
    const reqSeq = generationSeq;
    const isInitial = jobs.value.length === 0;
    if (isInitial) loading.value = true;
    try {
      const list = await listProjectAiJobs(pid, { limit: 30, offset: 0 });
      if (reqSeq !== generationSeq || activeProjectId.value !== pid) {
        return;
      }
      mergeJobsSnapshot(list);
    } catch {
      // 轮询失败时保持静默，避免刷屏打扰
    } finally {
      if (isInitial && reqSeq === generationSeq) {
        loading.value = false;
      }
    }
  }

  function bindProject(projectId: number | null): void {
    const normalized = projectId && Number.isInteger(projectId) && projectId > 0 ? projectId : null;
    if (normalized === activeProjectId.value) {
      return;
    }
    generationSeq += 1;
    stopPolling();
    activeProjectId.value = normalized;
    jobs.value = [];
    unreadDoneCount.value = 0;
    if (normalized !== null) {
      void refreshJobs();
    }
  }

  function clear(): void {
    generationSeq += 1;
    stopPolling();
    activeProjectId.value = null;
    jobs.value = [];
    unreadDoneCount.value = 0;
    drawerOpen.value = false;
  }

  function openDrawer(): void {
    drawerOpen.value = true;
    unreadDoneCount.value = 0;
    if (activeProjectId.value) {
      void refreshJobs();
    }
  }

  function closeDrawer(): void {
    drawerOpen.value = false;
  }

  async function submitEndpointJob(
    endpointId: number,
    payload: GenerateCasesRequest,
  ): Promise<AiGenerationJobRead> {
    const job = await submitEndpointGenerationAsync(endpointId, payload);
    if (activeProjectId.value === null) {
      activeProjectId.value = job.project_id;
    }
    upsertJob(job);
    openDrawer();
    return job;
  }

  async function submitFlowJob(
    projectId: number,
    payload: GenerateFlowRequest,
  ): Promise<AiGenerationJobRead> {
    const job = await submitFlowGenerationAsync(projectId, payload);
    if (activeProjectId.value === null) {
      activeProjectId.value = job.project_id;
    }
    upsertJob(job);
    openDrawer();
    return job;
  }

  async function submitBatchJob(
    projectId: number,
    payload: BatchGenerateEndpointsRequest,
  ): Promise<AiGenerationJobRead> {
    const job = await submitBatchEndpointsGenerationAsync(projectId, payload);
    if (activeProjectId.value === null) {
      activeProjectId.value = job.project_id;
    }
    upsertJob(job);
    openDrawer();
    return job;
  }

  async function cancelJob(jobId: number): Promise<AiGenerationJobRead> {
    const updated = await cancelAiJob(jobId);
    upsertJob(updated);
    return updated;
  }

  return {
    activeProjectId,
    jobs,
    loading,
    drawerOpen,
    unreadDoneCount,
    lastCompletedStamp,
    lastDiagnoseCompletedStamp,
    activeJobs,
    activeCount,
    badgeCount,
    bindProject,
    clear,
    openDrawer,
    closeDrawer,
    refreshJobs,
    upsertJob,
    submitEndpointJob,
    submitFlowJob,
    submitBatchJob,
    cancelJob,
  };
});
