<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue';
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
import { createCase } from '@/api/cases';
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
  if (jobType === 'batch_endpoints') return '批量并发';
  if (jobType === 'diagnose_run') return '批量根因诊断';
  if (jobType === 'repair_proposal') return '受控自愈';
  if (jobType === 'flow') return '串联流';
  return '单接口';
}

function getStatusLabel(status: AiJobStatus): string {
  const map: Record<AiJobStatus, string> = {
    pending: '排队中',
    running: '执行中',
    completed: '已完成',
    partial_completed: '部分完成',
    failed: '失败',
    cancelled: '已取消',
    interrupted: '已中断',
  };
  return map[status] ?? status;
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
    message.info(`已发送取消指令：任务 #${job.id}`);
  });
  cancellingIds.value[job.id] = false;
}

async function handleSavePreviewSpecs(job: AiGenerationJobRead): Promise<void> {
  const specs = job.result_summary?.preview_specs ?? [];
  if (specs.length === 0) return;
  const rawEpId = job.request_payload?.endpoint_id;
  const endpointId = typeof rawEpId === 'number' ? rawEpId : null;
  savingPreviewIds.value[job.id] = true;
  await runAction(async () => {
    for (const spec of specs) {
      await createCase(job.project_id, {
        ...spec,
        endpoint_id: endpointId,
        is_ai_generated: true,
        review_status: 'draft',
      });
    }
    savedPreviewJobIds.value[job.id] = true;
    message.success(`已将 ${specs.length} 条预览用例保存为草稿`);
  });
  savingPreviewIds.value[job.id] = false;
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
            <span>AI 生成任务中心</span>
            <NTag v-if="aiJobsStore.activeCount > 0" type="info" size="small" round>
              {{ aiJobsStore.activeCount }} 个运行中
            </NTag>
          </NSpace>
          <NButton
            size="tiny"
            secondary
            :loading="aiJobsStore.loading"
            @click="aiJobsStore.refreshJobs()"
          >
            <template #icon><RefreshCw :size="12" /></template>
            刷新
          </NButton>
        </NSpace>
      </template>

      <NEmpty
        v-if="aiJobsStore.jobs.length === 0"
        description="当前项目暂无 AI 后台生成任务"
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
                取消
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
              <NStep title="排队" />
              <NStep title="生成补丁与校验" />
              <NStep title="提案落库" />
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
              <NStep title="排队" />
              <NStep title="探测" />
              <NStep title="生成" />
              <NStep title="校验" />
              <NStep title="落库" />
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
              {{ job.job_type === 'diagnose_run' ? '条失败用例' : '接口' }}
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
                    已诊断 {{ job.result_summary?.diagnosed_count ?? 0 }} 条
                  </NTag>
                  <NTag
                    v-if="(job.result_summary?.failed_count ?? 0) > 0"
                    size="tiny"
                    type="error"
                    :bordered="false"
                  >
                    失败 {{ job.result_summary?.failed_count }} 条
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
                    提案 #{{ job.result_summary.proposal_id }}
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
                    共生成 {{ job.result_summary?.total_cases ?? 0 }} 条
                  </NTag>
                  <NTag
                    v-if="(job.result_summary?.saved_case_ids?.length ?? 0) > 0"
                    size="tiny"
                    type="info"
                    :bordered="false"
                  >
                    已入库草稿 {{ job.result_summary?.saved_case_ids?.length }} 条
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
                    !savedPreviewJobIds[job.id]
                  "
                  size="tiny"
                  type="success"
                  :loading="Boolean(savingPreviewIds[job.id])"
                  @click="handleSavePreviewSpecs(job)"
                >
                  <template #icon><CheckCircle2 :size="12" /></template>
                  保存预览用例为草稿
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
                  查看执行报告
                </NButton>
                <NButton
                  v-if="
                    job.job_type !== 'diagnose_run' &&
                    job.job_type !== 'repair_proposal' &&
                    ((job.result_summary?.saved_case_ids?.length ?? 0) > 0 || savedPreviewJobIds[job.id])
                  "
                  size="tiny"
                  type="primary"
                  secondary
                  @click="goToCases(job)"
                >
                  <template #icon><ExternalLink :size="12" /></template>
                  前往用例库审核草稿
                </NButton>
                <NButton
                  v-if="job.result_summary?.suite_id"
                  size="tiny"
                  type="info"
                  secondary
                  @click="goToSuites(job)"
                >
                  查看测试集 #{{ job.result_summary.suite_id }}
                </NButton>
              </NSpace>
            </NSpace>

            <NCollapse v-if="
              (job.result_summary?.items?.length ?? 0) > 0 ||
              (job.result_summary?.dropped_cases?.length ?? 0) > 0 ||
              (job.result_summary?.quality_warnings?.length ?? 0) > 0 ||
              (job.result_summary?.probe_observations?.length ?? 0) > 0
            ">
              <NCollapseItem title="查看明细、探测与质量告警" :name="`detail-${job.id}`">
                <NSpace vertical :size="8">
                  <div style="font-size: 11px; opacity: 0.7">
                    创建于 {{ formatDateTime(job.created_at) }}
                    <span v-if="job.worker_id"> · 执行节点 {{ job.worker_id }}</span>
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
                        {{ item.status === 'completed' ? `${item.cases_count} 条` : item.status }}
                      </NTag>
                      <span v-if="item.error_msg" style="color: #ef4444">{{ item.error_msg }}</span>
                    </NSpace>
                  </div>

                  <NAlert
                    v-if="(job.result_summary?.probe_observations?.length ?? 0) > 0"
                    type="info"
                    title="实测响应探测观测"
                  >
                    <div
                      v-for="obs in job.result_summary?.probe_observations ?? []"
                      :key="`${obs.endpoint_id}-${obs.path}`"
                      style="font-size: 12px"
                    >
                      <strong>{{ obs.method }} {{ obs.path }}</strong>：
                      <template v-if="obs.status === 'ok'">
                        HTTP {{ obs.status_code }} · 采集 {{ obs.skeleton_keys_count ?? 0 }} 条路径
                      </template>
                      <template v-else>
                        {{ obs.status === 'skipped' ? '已跳过' : '探测失败' }}（{{ obs.reason || '无详情' }}）
                      </template>
                    </div>
                  </NAlert>

                  <NAlert
                    v-if="(job.result_summary?.dropped_cases?.length ?? 0) > 0"
                    type="warning"
                    :title="`校验丢弃 ${job.result_summary?.dropped_cases?.length} 条`"
                  >
                    <div
                      v-for="d in job.result_summary?.dropped_cases ?? []"
                      :key="`drop-${d.index}`"
                      style="font-size: 12px"
                    >
                      [{{ d.case_code || `#${d.index + 1}` }}] {{ d.errors.join('；') }}
                    </div>
                  </NAlert>

                  <NAlert
                    v-if="(job.result_summary?.quality_warnings?.length ?? 0) > 0"
                    type="warning"
                    :title="`用例质量与卫生提示（共 ${job.result_summary?.quality_warnings?.length} 条）`"
                  >
                    <div
                      v-for="grp in groupWarnings(job.result_summary?.quality_warnings)"
                      :key="grp.rule"
                      style="font-size: 12px"
                    >
                      <strong>{{ grp.rule }} ({{ grp.items.length }})</strong>：
                      {{ grp.items.map((w) => `[${w.case_code || w.case_name}] ${w.message}`).join('；') }}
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
