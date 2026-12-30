<script lang="ts">
/** 批量生成时：仅深度覆盖档位默认启用参数化 DDT 矩阵。 */
export function resolveBatchDdtDefault(level: string): boolean {
  return level === 'exhaustive';
}
</script>

<script setup lang="ts">
import { computed, reactive, ref, watch } from 'vue';
import {
  NAlert,
  NButton,
  NCheckbox,
  NCheckboxGroup,
  NCollapse,
  NCollapseItem,
  NDynamicTags,
  NForm,
  NFormItem,
  NInput,
  NInputNumber,
  NModal,
  NSelect,
  NSpace,
  NSwitch,
  useMessage,
  type SelectOption,
} from 'naive-ui';
import { Layers, Sparkles } from 'lucide-vue-next';
import { useAsyncAction } from '@/composables/useAsyncAction';
import type {
  CaseType,
  CoverageLevel,
  EndpointCoverageReport,
  EndpointRead,
  EnvironmentRead,
} from '@/api/types';
import { useAiJobsStore } from '@/stores/aiJobs';

interface Props {
  showSingle: boolean;
  showBatch: boolean;
  projectId: number;
  targetEndpoint: EndpointRead | null;
  selectedEndpointIds: number[];
  envOptions: SelectOption[];
  environments?: EnvironmentRead[];
  llmOptions: SelectOption[];
  defaultEnvId: number | null;
  endpointCoveragePreview: EndpointCoverageReport | null;
}

const props = withDefaults(defineProps<Props>(), {
  environments: () => [],
});

const emit = defineEmits<{
  'update:showSingle': [value: boolean];
  'update:showBatch': [value: boolean];
  'batch-submitted': [];
}>();

const message = useMessage();
const { runAction } = useAsyncAction(message);
const aiJobsStore = useAiJobsStore();

const STANDARD_STRATEGIES: CaseType[] = ['positive', 'boundary', 'negative', 'security'];
const ALL_STRATEGIES: CaseType[] = [
  'positive',
  'boundary',
  'negative',
  'security',
  'performance',
  'idempotency',
];

const generating = ref(false);
const batchGenerating = ref(false);

const genForm = reactive({
  strategies: [...STANDARD_STRATEGIES] as CaseType[],
  available_vars: [] as string[],
  coverage_level: 'standard' as CoverageLevel,
  max_cases: null as number | null,
  use_ddt_matrix: true,
  customLoadEnabled: false,
  loadConcurrency: 5,
  loadTotalRequests: 20,
  business_rules: [] as string[],
  role_matrix: [] as string[],
  env_id: null as number | null,
  default_auth_profile: null as string | null,
  probe: true,
  probe_unsafe_methods: false,
  llm_config_id: null as number | null,
  save: true,
});

const batchForm = reactive({
  strategies: [...STANDARD_STRATEGIES] as CaseType[],
  coverage_level: 'fast' as CoverageLevel,
  max_cases: null as number | null,
  use_ddt_matrix: false,
  env_id: null as number | null,
  default_auth_profile: null as string | null,
  probe: true,
  probe_unsafe_methods: false,
  llm_config_id: null as number | null,
  save: true,
  concurrency: 2,
  create_suite: false,
  suite_name: '',
});

function buildAuthProfileOptions(envId: number | null): SelectOption[] {
  const opts: SelectOption[] = [{ label: 'none（不注入鉴权）', value: 'none' }];
  if (envId === null) return opts;
  const env = props.environments.find((item) => item.id === envId);
  const profiles = env?.auth_profiles ?? {};
  for (const name of Object.keys(profiles).sort()) {
    opts.push({ label: `${name}（环境身份槽位）`, value: name });
  }
  return opts;
}

const singleAuthProfileOptions = computed(() => buildAuthProfileOptions(genForm.env_id));
const batchAuthProfileOptions = computed(() => buildAuthProfileOptions(batchForm.env_id));

watch(
  () => genForm.env_id,
  (nextEnvId) => {
    if (!genForm.default_auth_profile || genForm.default_auth_profile === 'none') return;
    const env = props.environments.find((item) => item.id === nextEnvId);
    if (!env?.auth_profiles || !(genForm.default_auth_profile in env.auth_profiles)) {
      genForm.default_auth_profile = null;
    }
  },
);

watch(
  () => batchForm.env_id,
  (nextEnvId) => {
    if (!batchForm.default_auth_profile || batchForm.default_auth_profile === 'none') return;
    const env = props.environments.find((item) => item.id === nextEnvId);
    if (!env?.auth_profiles || !(batchForm.default_auth_profile in env.auth_profiles)) {
      batchForm.default_auth_profile = null;
    }
  },
);

watch(
  () => genForm.coverage_level,
  (level) => {
    genForm.strategies = level === 'exhaustive' ? [...ALL_STRATEGIES] : [...STANDARD_STRATEGIES];
  },
);

watch(
  () => batchForm.coverage_level,
  (level) => {
    batchForm.strategies = level === 'exhaustive' ? [...ALL_STRATEGIES] : [...STANDARD_STRATEGIES];
    batchForm.use_ddt_matrix = resolveBatchDdtDefault(level);
  },
);

watch(
  () => props.showSingle,
  (visible) => {
    if (!visible) return;
    genForm.coverage_level = 'standard';
    genForm.strategies = [...STANDARD_STRATEGIES];
    genForm.max_cases = null;
    genForm.available_vars = [];
    genForm.use_ddt_matrix = true;
    genForm.customLoadEnabled = false;
    genForm.loadConcurrency = props.targetEndpoint?.method.toUpperCase() === 'GET' ? 5 : 3;
    genForm.loadTotalRequests = props.targetEndpoint?.method.toUpperCase() === 'GET' ? 20 : 6;
    genForm.business_rules = [];
    genForm.role_matrix = [];
    genForm.env_id = props.defaultEnvId;
    genForm.default_auth_profile = null;
    genForm.probe = true;
    genForm.probe_unsafe_methods = false;
    genForm.llm_config_id = null;
    genForm.save = true;
  },
);

watch(
  () => props.showBatch,
  (visible) => {
    if (!visible) return;
    batchForm.coverage_level = 'fast';
    batchForm.strategies = [...STANDARD_STRATEGIES];
    batchForm.max_cases = null;
    batchForm.use_ddt_matrix = false;
    batchForm.env_id = props.defaultEnvId;
    batchForm.default_auth_profile = null;
    batchForm.probe = true;
    batchForm.probe_unsafe_methods = false;
    batchForm.llm_config_id = null;
    batchForm.save = true;
    batchForm.concurrency = 2;
    batchForm.create_suite = false;
    batchForm.suite_name = '';
  },
);

async function handleGenerateCases(): Promise<void> {
  if (!props.targetEndpoint) return;
  if (genForm.strategies.length === 0) {
    message.warning('请至少选择一种生成策略');
    return;
  }
  await runAction(
    async () => {
      const job = await aiJobsStore.submitEndpointJob(props.targetEndpoint!.id, {
        strategies: genForm.strategies,
        available_vars: genForm.available_vars,
        coverage_level: genForm.coverage_level,
        max_cases: genForm.max_cases,
        use_ddt_matrix: genForm.use_ddt_matrix,
        ...(genForm.customLoadEnabled
          ? {
              load_profile: {
                concurrency: genForm.loadConcurrency,
                total_requests: genForm.loadTotalRequests,
                timeout_seconds: 15.0,
              },
            }
          : {}),
        business_rules: genForm.business_rules,
        role_matrix: genForm.role_matrix,
        env_id: genForm.env_id,
        default_auth_profile: genForm.default_auth_profile,
        probe: genForm.env_id !== null ? genForm.probe : false,
        probe_unsafe_methods:
          genForm.env_id !== null && genForm.probe ? genForm.probe_unsafe_methods : false,
        llm_config_id: genForm.llm_config_id,
        save: genForm.save,
      });
      message.success(`已提交异步生成任务 #${job.id}，可在任务中心实时查看进度`);
      emit('update:showSingle', false);
    },
    { loadingRef: generating },
  );
}

async function handleBatchGenerateCases(): Promise<void> {
  if (props.selectedEndpointIds.length === 0) {
    message.warning('请先勾选至少一个接口');
    return;
  }
  if (batchForm.strategies.length === 0) {
    message.warning('请至少选择一种生成策略');
    return;
  }
  await runAction(
    async () => {
      const job = await aiJobsStore.submitBatchJob(props.projectId, {
        endpoint_ids: [...props.selectedEndpointIds],
        strategies: batchForm.strategies,
        coverage_level: batchForm.coverage_level,
        max_cases: batchForm.max_cases,
        use_ddt_matrix: batchForm.use_ddt_matrix,
        env_id: batchForm.env_id,
        default_auth_profile: batchForm.default_auth_profile,
        probe: batchForm.env_id !== null ? batchForm.probe : false,
        probe_unsafe_methods:
          batchForm.env_id !== null && batchForm.probe ? batchForm.probe_unsafe_methods : false,
        llm_config_id: batchForm.llm_config_id,
        save: batchForm.save,
        concurrency: batchForm.concurrency,
        create_suite: batchForm.save ? batchForm.create_suite : false,
        suite_name: batchForm.suite_name.trim() || null,
      });
      message.success(
        `已提交批量生成任务 #${job.id}（共 ${props.selectedEndpointIds.length} 个接口）`,
      );
      emit('update:showBatch', false);
      emit('batch-submitted');
    },
    { loadingRef: batchGenerating },
  );
}
</script>

<template>
  <NModal
    :show="showSingle"
    preset="card"
    :title="`AI 单接口生成 · ${targetEndpoint?.method ?? ''} ${targetEndpoint?.path ?? ''}`"
    style="width: 720px; max-width: 95vw"
    @update:show="(v) => emit('update:showSingle', v)"
  >
    <NForm label-placement="top" size="small">
      <NFormItem label="生成策略">
        <NCheckboxGroup v-model:value="genForm.strategies">
          <NSpace wrap>
            <NCheckbox value="positive" label="正向" />
            <NCheckbox value="boundary" label="边界" />
            <NCheckbox value="negative" label="异常" />
            <NCheckbox value="security" label="安全" />
            <NCheckbox value="performance" label="性能压测" />
            <NCheckbox value="idempotency" label="幂等重放" />
          </NSpace>
        </NCheckboxGroup>
      </NFormItem>
      <NFormItem label="可用上下文变量提示 (available_vars，如 auth_token)">
        <NDynamicTags v-model:value="genForm.available_vars" />
      </NFormItem>
      <div class="gen-grid-2">
        <NFormItem label="覆盖深度 (coverage_level)">
          <NSelect
            v-model:value="genForm.coverage_level"
            :options="[
              { label: '精简快速（核心路径 + 高价值约束，大幅提速）', value: 'fast' },
              { label: '标准覆盖（默认4类策略代表性用例）', value: 'standard' },
              { label: '深度覆盖（6类全维度 + DDT 参数/边界/安全矩阵）', value: 'exhaustive' },
            ]"
          />
        </NFormItem>
        <NFormItem label="最大用例数上限 (max_cases，可选)">
          <NInputNumber
            v-model:value="genForm.max_cases"
            :min="1"
            :max="50"
            clearable
            placeholder="留空按档位自动控量"
            style="width: 100%"
          />
        </NFormItem>
      </div>
      <NFormItem label="自动收拢参数/边界为 DDT 数据文件">
        <NSwitch
          v-model:value="genForm.use_ddt_matrix"
          :disabled="genForm.coverage_level !== 'exhaustive'"
        />
      </NFormItem>
      <NCollapse style="margin-bottom: 12px">
        <NCollapseItem title="高级选项：自定义压测基线、业务规则与角色矩阵" name="advanced">
          <NSpace vertical :size="8">
            <NSpace align="center" :size="12" wrap>
              <NSwitch v-model:value="genForm.customLoadEnabled" />
              <span>自定义性能压测基线 (load_profile)</span>
              <template v-if="genForm.customLoadEnabled">
                <span>并发：</span>
                <NInputNumber v-model:value="genForm.loadConcurrency" :min="1" :max="200" size="tiny" style="width: 90px" />
                <span>总请求：</span>
                <NInputNumber v-model:value="genForm.loadTotalRequests" :min="1" :max="5000" size="tiny" style="width: 100px" />
              </template>
            </NSpace>
            <div style="font-size: 12px; color: var(--ap-text-3)">
              提示：项目级与端点级已持久化的领域业务规则、状态机和错误码会自动合并注入，此处填写仅作为本次临时补充（优先级最高）。
            </div>
            <div class="gen-grid-2">
              <NFormItem label="临时业务状态机规则 (business_rules，可选)">
                <NDynamicTags v-model:value="genForm.business_rules" />
              </NFormItem>
              <NFormItem label="临时多角色权限矩阵 (role_matrix，可选)">
                <NDynamicTags v-model:value="genForm.role_matrix" />
              </NFormItem>
            </div>
          </NSpace>
        </NCollapseItem>
      </NCollapse>
      <div class="gen-grid-2">
        <NFormItem label="目标测试环境（可选）">
          <NSelect v-model:value="genForm.env_id" :options="envOptions" clearable placeholder="不选则仅基于契约生成" />
        </NFormItem>
        <NFormItem label="默认身份槽位（可选，留空自动推断）">
          <NSelect
            v-model:value="genForm.default_auth_profile"
            :options="singleAuthProfileOptions"
            :disabled="genForm.env_id === null"
            clearable
            placeholder="自动按路径/标签推断"
          />
        </NFormItem>
      </div>
      <NFormItem label="生成前实测探测设置">
        <NSpace align="center" :size="12" wrap>
          <NSwitch v-model:value="genForm.probe" :disabled="genForm.env_id === null" />
          <span>探测真实响应</span>
          <NSwitch
            v-model:value="genForm.probe_unsafe_methods"
            :disabled="genForm.env_id === null || !genForm.probe"
          />
          <span>允许写探测</span>
        </NSpace>
      </NFormItem>
      <div class="gen-grid-2">
        <NFormItem label="指定 LLM 配置（可选）">
          <NSelect v-model:value="genForm.llm_config_id" :options="llmOptions" clearable />
        </NFormItem>
        <NFormItem label="立即保存到用例库 (save)">
          <NSwitch v-model:value="genForm.save" />
        </NFormItem>
      </div>
    </NForm>
    <NAlert
      v-if="endpointCoveragePreview"
      :type="endpointCoveragePreview.missing_points.length > 0 ? 'warning' : 'success'"
      style="margin-bottom: 12px"
    >
      当前接口契约覆盖率：{{ endpointCoveragePreview.coverage_rate }}%
      （{{ endpointCoveragePreview.covered_points }}/{{ endpointCoveragePreview.total_points }} 测试点），
      待补充 {{ endpointCoveragePreview.missing_points.length }} 项
    </NAlert>
    <template #footer>
      <NSpace justify="end">
        <NButton @click="emit('update:showSingle', false)">关闭</NButton>
        <NButton type="primary" :loading="generating" @click="handleGenerateCases">
          <template #icon><Sparkles :size="14" /></template>
          提交异步生成
        </NButton>
      </NSpace>
    </template>
  </NModal>

  <NModal
    :show="showBatch"
    preset="card"
    :title="`批量异步生成 · 已选 ${selectedEndpointIds.length} 个接口`"
    style="width: 720px; max-width: 95vw"
    @update:show="(v) => emit('update:showBatch', v)"
  >
    <NForm label-placement="top" size="small">
      <NFormItem label="生成策略">
        <NCheckboxGroup v-model:value="batchForm.strategies">
          <NSpace wrap>
            <NCheckbox value="positive" label="正向" />
            <NCheckbox value="boundary" label="边界" />
            <NCheckbox value="negative" label="异常" />
            <NCheckbox value="security" label="安全" />
            <NCheckbox value="performance" label="性能压测" />
            <NCheckbox value="idempotency" label="幂等重放" />
          </NSpace>
        </NCheckboxGroup>
      </NFormItem>
      <div class="gen-grid-2">
        <NFormItem label="覆盖深度 (coverage_level)">
          <NSelect
            v-model:value="batchForm.coverage_level"
            :options="[
              { label: '精简快速（推荐批量提速）', value: 'fast' },
              { label: '标准覆盖', value: 'standard' },
              { label: '深度覆盖（含 DDT 矩阵）', value: 'exhaustive' },
            ]"
          />
        </NFormItem>
        <NFormItem label="单接口最大用例数">
          <NInputNumber
            v-model:value="batchForm.max_cases"
            :min="1"
            :max="50"
            clearable
            placeholder="留空按档位自动控量"
            style="width: 100%"
          />
        </NFormItem>
      </div>
      <NFormItem label="自动收拢参数/边界为 DDT 数据文件">
        <NSpace align="center" :size="10" wrap>
          <NSwitch
            v-model:value="batchForm.use_ddt_matrix"
            :disabled="batchForm.coverage_level !== 'exhaustive'"
          />
          <span style="font-size: 12px; color: var(--ap-text-3)">
            深度覆盖模式下自动合成参数化 DDT 矩阵
          </span>
        </NSpace>
      </NFormItem>
      <div class="gen-grid-2">
        <NFormItem label="接口并行数">
          <NInputNumber v-model:value="batchForm.concurrency" :min="1" :max="4" style="width: 100%" />
        </NFormItem>
        <NFormItem label="指定 LLM 配置（可选）">
          <NSelect v-model:value="batchForm.llm_config_id" :options="llmOptions" clearable />
        </NFormItem>
      </div>
      <div class="gen-grid-2">
        <NFormItem label="目标测试环境（可选）">
          <NSelect v-model:value="batchForm.env_id" :options="envOptions" clearable placeholder="不选则仅基于契约生成" />
        </NFormItem>
        <NFormItem label="默认身份槽位（可选，留空自动推断）">
          <NSelect
            v-model:value="batchForm.default_auth_profile"
            :options="batchAuthProfileOptions"
            :disabled="batchForm.env_id === null"
            clearable
            placeholder="自动按路径/标签推断"
          />
        </NFormItem>
      </div>
      <NFormItem label="生成前实测探测">
        <NSpace align="center" :size="12" wrap>
          <NSwitch v-model:value="batchForm.probe" :disabled="batchForm.env_id === null" />
          <span>探测只读响应</span>
          <NSwitch
            v-model:value="batchForm.probe_unsafe_methods"
            :disabled="batchForm.env_id === null || !batchForm.probe"
          />
          <span>允许写探测</span>
        </NSpace>
      </NFormItem>
      <div class="gen-grid-2">
        <NFormItem label="立即入库并自动建测试集">
          <NSpace align="center" :size="12" wrap>
            <NSwitch v-model:value="batchForm.save" />
            <span>存为草稿用例</span>
            <NSwitch v-model:value="batchForm.create_suite" :disabled="!batchForm.save" />
            <span>汇总创建测试集</span>
          </NSpace>
        </NFormItem>
        <NFormItem label="测试集名称（可选）">
          <NInput
            v-model:value="batchForm.suite_name"
            :disabled="!batchForm.save || !batchForm.create_suite"
            placeholder="留空自动生成名称"
          />
        </NFormItem>
      </div>
    </NForm>
    <template #footer>
      <NSpace justify="end">
        <NButton @click="emit('update:showBatch', false)">取消</NButton>
        <NButton type="primary" :loading="batchGenerating" @click="handleBatchGenerateCases">
          <template #icon><Layers :size="14" /></template>
          提交批量异步生成
        </NButton>
      </NSpace>
    </template>
  </NModal>
</template>

<style scoped>
.gen-grid-2 {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 12px;
}

@media (max-width: 640px) {
  .gen-grid-2 {
    grid-template-columns: 1fr;
  }
}
</style>
