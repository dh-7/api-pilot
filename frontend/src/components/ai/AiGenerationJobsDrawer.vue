<script lang="ts">
import type { AiGenerationJobRead as AiGenerationJobRecord } from '@/api/types';

export interface SavePreviewResponse {
  job_id: number;
  already_saved: boolean;
  saved_count: number;
  saved_case_ids: number[];
}

/**
 * 判断预览用例是否已入库：优先信任后端持久化的 preview_saved，
 * 兼容历史任务（无 preview_specs 但已有 saved_case_ids），本地缓存仅作兜底。
 */
export function isPreviewAlreadySaved(
  job: Pick<AiGenerationJobRecord, 'id' | 'result_summary'>,
  localSavedMap: Record<number, boolean> = {},
): boolean {
  const summary = job.result_summary as
    | (AiGenerationJobRecord['result_summary'] & Record<string, unknown>)
    | undefined;
  const previewSaved = Boolean(summary?.preview_saved);
  if (previewSaved) return true;
  const savedCount = summary?.saved_case_ids?.length ?? 0;
  const previewSpecCount = summary?.preview_specs?.length ?? 0;
  if (savedCount > 0 && !(previewSpecCount > 0 && !previewSaved)) {
    return true;
  }
  return Boolean(localSavedMap[job.id]);
}
</script>

<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue';
import { useI18n } from 'vue-i18n';
import { useRouter } from 'vue-router';
import {
  NAlert,
  NButton,
  NCard,
  NCollapse,
  NCollapseItem,
  NDrawer,
  NDrawerContent,
  NEmpty,
  NProgress,
  NSpace,
  NStep,
  NSteps,
  NTag,
  useMessage,
} from 'naive-ui';
import { Ban, CheckCircle2, ExternalLink, RefreshCw, Sparkles } from 'lucide-vue-next';
import { postJson } from '@/api/client';
import { useAsyncAction } from '@/composables/useAsyncAction';
import type {
  AiGenerationJobRead,
  AiJobStage,
  AiJobStatus,
  AiJobType,
  QualityWarningInfo,
} from '@/api/types';
import { isAiJobActive, useAiJobsStore } from '@/stores/aiJobs';
import { formatDateTime } from '@/utils/format';

const router = useRouter();
const { t } = useI18n();
const message = useMessage();
const { runAction } = useAsyncAction(message);
const aiJobsStore = useAiJobsStore();

const cancellingIds = ref<Record<number, boolean>>({});
const savingPreviewIds = ref<Record<number, boolean>>({});
const savedPreviewJobIds = ref<Record<number, boolean>>({});
const nowMs = ref(Date.now());
let clockTimer: ReturnType<typeof setInterval> | null = null;

const drawerVisible = computed({
  get: () => aiJobsStore.drawerOpen,
  set: (val: boolean) => {
    if (val) {
      aiJobsStore.openDrawer();
    } else {
      aiJobsStore.closeDrawer();
    }
  },
});

const STAGE_INDEX: Record<AiJobStage, number> = {
  queued: 1,
  probing: 2,
  generating: 3,
  validating: 4,
  hygiene_and_saving: 5,
  diagnosing: 3,
  repairing: 2,
  done: 6,
};

function getJobTypeLabel(jobType: AiJobType): string {
  if (jobType === 'batch_endpoints') return t('aiJobsDrawer.types.batch_endpoints');
  if (jobType === 'diagnose_run') return t('aiJobsDrawer.types.diagnose_run');
  if (jobType === 'repair_proposal') return t('aiJobsDrawer.types.repair_proposal');
  if (jobType === 'flow') return t('aiJobsDrawer.types.flow');
  return t('aiJobsDrawer.types.single_endpoint');
}

function getStatusLabel(status: AiJobStatus): string {
  const key = `aiJobsDrawer.statuses.${status}`;
  const translated = t(key);
  return translated === key ? status : translated;
}

function getStatusTagType(
  status: AiJobStatus,
): 'default' | 'info' | 'success' | 'warning' | 'error' {
  if (status === 'completed') return 'success';
  if (status === 'partial_completed' || status === 'cancelled') return 'warning';
  if (status === 'failed' || status === 'interrupted') return 'error';
  if (status === 'running') return 'info';
  return 'default';
}

function formatDuration(job: AiGenerationJobRead): string {
  const startRaw = job.started_at ?? job.created_at;
  const startMs = Date.parse(startRaw);
  if (Number.isNaN(startMs)) return '-';
  const endMs = job.finished_at ? Date.parse(job.finished_at) : nowMs.value;
  const sec = Math.max(0, Math.round((endMs - startMs) / 1000));
  if (sec < 60) return `${sec}s`;
  const min = Math.floor(sec / 60);
  const rem = sec % 60;
  return `${min}m ${rem}s`;
}

function groupWarnings(warnings: QualityWarningInfo[] | undefined) {
  const map = new Map<string, QualityWarningInfo[]>();
  for (const w of warnings ?? []) {
    const arr = map.get(w.rule) ?? [];
    arr.push(w);
    map.set(w.rule, arr);
  }
  return Array.from(map.entries()).map(([rule, items]) => ({ rule, items }));
}

async function handleCancel(job: AiGenerationJobRead): Promise<void> {
  cancellingIds.value[job.id] = true;
  await runAction(async () => {
    await aiJobsStore.cancelJob(job.id);
    message.info(t('aiJobsDrawer.cancelSent', { id: job.id }));
  });
  cancellingIds.value[job.id] = false;
}

function isPreviewSavedForJob(job: AiGenerationJobRead): boolean {
  return isPreviewAlreadySaved(job, savedPreviewJobIds.value);
}

async function handleSavePreviewSpecs(job: AiGenerationJobRead): Promise<void> {
  if (
    savingPreviewIds.value[job.id] ||
    isPreviewAlreadySaved(job, savedPreviewJobIds.value)
  ) {
    return;
  }
  if ((job.result_summary?.preview_specs?.length ?? 0) === 0) return;
  savingPreviewIds.value[job.id] = true;
  try {
    await runAction(async () => {
      const res = await postJson<SavePreviewResponse>(
        `/api/v1/ai-jobs/${job.id}/save-preview`,
        {},
      );
      savedPreviewJobIds.value[job.id] = true;
      const latestJob = aiJobsStore.jobs.find((item) => item.id === job.id) ?? job;
      const responseIds = Array.isArray(res.saved_case_ids) ? res.saved_case_ids : [];
      const savedIds =
        responseIds.length > 0
          ? responseIds
          : (latestJob.result_summary?.saved_case_ids ?? []);
      const nextSummary = {
        ...latestJob.result_summary,
        preview_saved: true,
        saved_case_ids: savedIds,
      } as AiGenerationJobRead['result_summary'];
      aiJobsStore.upsertJob({ ...latestJob, result_summary: nextSummary });
      void aiJobsStore.refreshJobs();
      if (res.already_saved) {
        message.info(`该任务预览用例已保存（共 ${res.saved_count} 条），无需重复入库`);
      } else {
        message.success(
          t('aiJobsDrawer.savedPreview', { count: res.saved_count || savedIds.length }),
        );
      }
    });
  } finally {
    savingPreviewIds.value[job.id] = false;
  }
}

function goToCases(job: AiGenerationJobRead): void {
  aiJobsStore.closeDrawer();
  const rawEpId = job.request_payload?.endpoint_id;
  const query = typeof rawEpId === 'number' ? `?endpoint_id=${rawEpId}` : '';
  void router.push(`/projects/${job.project_id}/cases${query}`);
}

function goToSuites(job: AiGenerationJobRead): void {
  aiJobsStore.closeDrawer();
  void router.push(`/projects/${job.project_id}/suites`);
}

watch(
  () => aiJobsStore.activeCount,
  (count) => {
    if (count > 0 && clockTimer === null) {
      clockTimer = setInterval(() => {
        nowMs.value = Date.now();
      }, 1000);
    } else if (count === 0 && clockTimer !== null) {
      clearInterval(clockTimer);
      clockTimer = null;
    }
  },
  { immediate: true },
);

onMounted(() => {
  nowMs.value = Date.now();
});

onBeforeUnmount(() => {
  if (clockTimer !== null) {
    clearInterval(clockTimer);
    clockTimer = null;
  }
});
</script>

<template>
  <NDrawer v-model:show="drawerVisible" width="700" style="max-width: 96vw">
    <NDrawerContent>
      <template #header>
        <NSpace align="center" justify="space-between" style="width: 100%; padding-right: 8px">
          <NSpace align="center" :size="8">
            <Sparkles :size="16" />
            <span>{{ t('aiJobsDrawer.title') }}</span>
            <NTag v-if="aiJobsStore.activeCount > 0" type="info" size="small" round>
              {{ t('aiJobsDrawer.runningCount', { count: aiJobsStore.activeCount }) }}
            </NTag>
          </NSpace>
          <NButton
            size="tiny"
            secondary
            :loading="aiJobsStore.loading"
            @click="aiJobsStore.refreshJobs()"
          >
            <template #icon><RefreshCw :size="12" /></template>
            {{ t('aiJobsDrawer.refresh') }}
          </NButton>
        </NSpace>
      </template>

      <NEmpty
        v-if="aiJobsStore.jobs.length === 0"
        :description="t('aiJobsDrawer.empty')"
        style="padding: 48px 0"
      />

      <NSpace v-else vertical :size="12">
        <NCard
          v-for="job in aiJobsStore.jobs"
          :key="job.id"
          size="small"
          :bordered="true"
        >
          <template #header>
            <NSpace align="center" :size="6" wrap>
              <NTag size="tiny" :bordered="false" class="mono-text">#{{ job.id }}</NTag>
              <NTag size="tiny" type="info" :bordered="false">
                {{ getJobTypeLabel(job.job_type) }}
              </NTag>
              <span style="font-weight: 600; font-size: 13px">{{ job.title }}</span>
            </NSpace>
          </template>
          <template #header-extra>
            <NSpace align="center" :size="8">
              <span class="mono-text" style="font-size: 12px; opacity: 0.72">
                {{ formatDuration(job) }}
              </span>
              <NTag size="small" :type="getStatusTagType(job.status)">
                {{ getStatusLabel(job.status) }}
              </NTag>
              <NButton
                v-if="isAiJobActive(job.status)"
                size="tiny"
                type="error"
                secondary
                :loading="Boolean(cancellingIds[job.id])"
                @click="handleCancel(job)"
              >
                <template #icon><Ban :size="12" /></template>
                {{ t('aiJobsDrawer.cancel') }}
              </NButton>
            </NSpace>
          </template>

          <NSpace vertical :size="10">
            <div style="font-size: 12px; opacity: 0.85">{{ job.stage_message }}</div>

            <NSteps
              v-if="job.job_type === 'repair_proposal'"
              :current="
                job.current_stage === 'done'
                  ? 3
                  : job.current_stage === 'repairing'
                    ? 2
                    : 1
              "
              size="small"
              :status="
                job.status === 'failed' || job.status === 'interrupted'
                  ? 'error'
                  : job.status === 'completed'
                    ? 'finish'
                    : 'process'
              "
            >
              <NStep :title="t('aiJobsDrawer.steps.queued')" />
              <NStep :title="t('aiJobsDrawer.steps.repairPatchVerify')" />
              <NStep :title="t('aiJobsDrawer.steps.repairPersist')" />
            </NSteps>

            <NSteps
              v-else-if="job.job_type !== 'batch_endpoints' && job.job_type !== 'diagnose_run'"
              :current="STAGE_INDEX[job.current_stage] ?? 1"
              size="small"
              :status="
                job.status === 'failed' || job.status === 'interrupted'
                  ? 'error'
                  : job.status === 'completed'
                    ? 'finish'
                    : 'process'
              "
            >
              <NStep :title="t('aiJobsDrawer.steps.queued')" />
              <NStep :title="t('aiJobsDrawer.steps.probe')" />
              <NStep :title="t('aiJobsDrawer.steps.generate')" />
              <NStep :title="t('aiJobsDrawer.steps.validate')" />
              <NStep :title="t('aiJobsDrawer.steps.save')" />
            </NSteps>

            <NProgress
              v-if="job.progress_total > 1"
              type="line"
              :percentage="
                Math.min(
                  100,
                  Math.round((job.progress_completed / Math.max(1, job.progress_total)) * 100),
                )
              "
              :status="
                job.status === 'failed'
                  ? 'error'
                  : job.status === 'completed'
                    ? 'success'
                    : 'default'
              "
            >
              {{ job.progress_completed }} / {{ job.progress_total }}
              {{
                job.job_type === 'diagnose_run'
                  ? t('aiJobsDrawer.progressUnitDiagnose')
                  : t('aiJobsDrawer.progressUnitEndpoint')
              }}
            </NProgress>

            <NAlert v-if="job.error_msg" type="error" :bordered="false" style="font-size: 12px">
              {{ job.error_msg }}
            </NAlert>

            <NSpace
              v-if="!isAiJobActive(job.status)"
              align="center"
              justify="space-between"
              wrap
            >
              <NSpace align="center" :size="8" wrap>
                <template v-if="job.job_type === 'diagnose_run'">
                  <NTag size="tiny" type="success" :bordered="false">
                    {{ t('aiJobsDrawer.diagnosedCount', { count: job.result_summary?.diagnosed_count ?? 0 }) }}
                  </NTag>
                  <NTag
                    v-if="(job.result_summary?.failed_count ?? 0) > 0"
                    size="tiny"
                    type="error"
                    :bordered="false"
                  >
                    {{ t('aiJobsDrawer.failedCount', { count: job.result_summary?.failed_count }) }}
                  </NTag>
                </template>
                <template v-else-if="job.job_type === 'repair_proposal'">
                  <NTag
                    v-if="job.result_summary?.proposal_id"
                    size="tiny"
                    type="success"
                    :bordered="false"
                    class="mono-text"
                  >
                    {{ t('aiJobsDrawer.proposalTag', { id: job.result_summary.proposal_id }) }}
                  </NTag>
                  <NTag
                    v-if="job.result_summary?.target_scope"
                    size="tiny"
                    type="info"
                    :bordered="false"
                  >
                    {{ job.result_summary.target_scope }}
                  </NTag>
                  <span
                    v-if="job.result_summary?.summary"
                    style="font-size: 12px; opacity: 0.85"
                  >
                    {{ job.result_summary.summary }}
                  </span>
                </template>
                <template v-else>
                  <NTag size="tiny" type="success" :bordered="false">
                    {{ t('aiJobsDrawer.generatedCount', { count: job.result_summary?.total_cases ?? 0 }) }}
                  </NTag>
                  <NTag
                    v-if="(job.result_summary?.saved_case_ids?.length ?? 0) > 0"
                    size="tiny"
                    type="info"
                    :bordered="false"
                  >
                    {{ t('aiJobsDrawer.savedDraftCount', { count: job.result_summary?.saved_case_ids?.length }) }}
                  </NTag>
                </template>
                <NTag
                  v-if="job.result_summary?.llm_model"
                  size="tiny"
                  :bordered="false"
                  class="mono-text"
                >
                  {{ job.result_summary.llm_model }}
                </NTag>
              </NSpace>

              <NSpace :size="6">
                <NButton
                  v-if="
                    (job.result_summary?.preview_specs?.length ?? 0) > 0 &&
                    !isPreviewSavedForJob(job)
                  "
                  size="tiny"
                  type="success"
                  :loading="Boolean(savingPreviewIds[job.id])"
                  :disabled="Boolean(savingPreviewIds[job.id])"
                  @click="handleSavePreviewSpecs(job)"
                >
                  <template #icon><CheckCircle2 :size="12" /></template>
                  {{ t('aiJobsDrawer.savePreviewBtn') }}
                </NButton>
                <NButton
                  v-if="
                    (job.job_type === 'diagnose_run' || job.job_type === 'repair_proposal') &&
                    (job.result_summary?.run_id || typeof job.request_payload?.run_id === 'number')
                  "
                  size="tiny"
                  type="primary"
                  secondary
                  @click="
                    () => {
                      const targetRunId =
                        job.result_summary?.run_id ??
                        (typeof job.request_payload?.run_id === 'number'
                          ? job.request_payload.run_id
                          : null);
                      aiJobsStore.closeDrawer();
                      if (targetRunId) {
                        void router.push(`/projects/${job.project_id}/runs/${targetRunId}`);
                      }
                    }
                  "
                >
                  <template #icon><ExternalLink :size="12" /></template>
                  {{ t('aiJobsDrawer.viewRunReportBtn') }}
                </NButton>
                <NButton
                  v-if="
                    job.job_type !== 'diagnose_run' &&
                    job.job_type !== 'repair_proposal' &&
                    ((job.result_summary?.saved_case_ids?.length ?? 0) > 0 ||
                      isPreviewSavedForJob(job))
                  "
                  size="tiny"
                  type="primary"
                  secondary
                  @click="goToCases(job)"
                >
                  <template #icon><ExternalLink :size="12" /></template>
                  {{ t('aiJobsDrawer.goCasesBtn') }}
                </NButton>
                <NButton
                  v-if="job.result_summary?.suite_id"
                  size="tiny"
                  type="info"
                  secondary
                  @click="goToSuites(job)"
                >
                  {{ t('aiJobsDrawer.viewSuiteBtn', { id: job.result_summary.suite_id }) }}
                </NButton>
              </NSpace>
            </NSpace>

            <NCollapse v-if="
              (job.result_summary?.items?.length ?? 0) > 0 ||
              (job.result_summary?.dropped_cases?.length ?? 0) > 0 ||
              (job.result_summary?.quality_warnings?.length ?? 0) > 0 ||
              (job.result_summary?.probe_observations?.length ?? 0) > 0
            ">
              <NCollapseItem :title="t('aiJobsDrawer.detailCollapse')" :name="`detail-${job.id}`">
                <NSpace vertical :size="8">
                  <div style="font-size: 11px; opacity: 0.7">
                    {{ t('aiJobsDrawer.createdAt', { time: formatDateTime(job.created_at) }) }}
                    <span v-if="job.worker_id"> · {{ t('aiJobsDrawer.workerNode', { worker: job.worker_id }) }}</span>
                  </div>

                  <div
                    v-for="item in job.result_summary?.items ?? []"
                    :key="`${job.id}-ep-${item.endpoint_id}`"
                    style="
                      display: flex;
                      align-items: center;
                      justify-content: space-between;
                      gap: 8px;
                      padding: 6px 8px;
                      border-radius: 6px;
                      border: 1px solid var(--ap-border-subtle);
                      font-size: 12px;
                    "
                  >
                    <span class="mono-text">
                      <strong>{{ item.method }}</strong> {{ item.path }}
                    </span>
                    <NSpace :size="6" align="center">
                      <NTag
                        size="tiny"
                        :type="
                          item.status === 'completed'
                            ? 'success'
                            : item.status === 'failed'
                              ? 'error'
                              : 'warning'
                        "
                      >
                        {{
                          item.status === 'completed'
                            ? t('aiJobsDrawer.casesCountTag', { count: item.cases_count })
                            : item.status
                        }}
                      </NTag>
                      <span v-if="item.error_msg" style="color: #ef4444">{{ item.error_msg }}</span>
                    </NSpace>
                  </div>

                  <NAlert
                    v-if="(job.result_summary?.probe_observations?.length ?? 0) > 0"
                    type="info"
                    :title="t('aiJobsDrawer.probeTitle')"
                  >
                    <div
                      v-for="obs in job.result_summary?.probe_observations ?? []"
                      :key="`${obs.endpoint_id}-${obs.path}`"
                      style="font-size: 12px"
                    >
                      <strong>{{ obs.method }} {{ obs.path }}</strong>:
                      <template v-if="obs.status === 'ok'">
                        {{
                          t('aiJobsDrawer.probeOk', {
                            status: obs.status_code,
                            count: obs.skeleton_keys_count ?? 0,
                          })
                        }}
                      </template>
                      <template v-else>
                        {{
                          obs.status === 'skipped'
                            ? t('aiJobsDrawer.probeSkipped')
                            : t('aiJobsDrawer.probeFailed')
                        }} ({{ obs.reason || t('aiJobsDrawer.noDetail') }})
                      </template>
                    </div>
                  </NAlert>

                  <NAlert
                    v-if="(job.result_summary?.dropped_cases?.length ?? 0) > 0"
                    type="warning"
                    :title="
                      t('aiJobsDrawer.droppedTitle', {
                        count: job.result_summary?.dropped_cases?.length,
                      })
                    "
                  >
                    <div
                      v-for="d in job.result_summary?.dropped_cases ?? []"
                      :key="`drop-${d.index}`"
                      style="font-size: 12px"
                    >
                      [{{ d.case_code || `#${d.index + 1}` }}] {{ d.errors.join('; ') }}
                    </div>
                  </NAlert>

                  <NAlert
                    v-if="(job.result_summary?.quality_warnings?.length ?? 0) > 0"
                    type="warning"
                    :title="
                      t('aiJobsDrawer.warningsTitle', {
                        count: job.result_summary?.quality_warnings?.length,
                      })
                    "
                  >
                    <div
                      v-for="grp in groupWarnings(job.result_summary?.quality_warnings)"
                      :key="grp.rule"
                      style="font-size: 12px"
                    >
                      <strong>{{ grp.rule }} ({{ grp.items.length }})</strong>:
                      {{ grp.items.map((w) => `[${w.case_code || w.case_name}] ${w.message}`).join('; ') }}
                    </div>
                  </NAlert>
                </NSpace>
              </NCollapseItem>
            </NCollapse>
          </NSpace>
        </NCard>
      </NSpace>
    </NDrawerContent>
  </NDrawer>
</template>
