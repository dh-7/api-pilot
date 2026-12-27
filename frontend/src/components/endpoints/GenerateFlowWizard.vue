<script setup lang="ts">
import { computed, reactive, ref, watch } from 'vue';
import { useRouter } from 'vue-router';
import {
  NAlert,
  NButton,
  NCard,
  NCheckbox,
  NDynamicTags,
  NEmpty,
  NForm,
  NFormItem,
  NInput,
  NInputNumber,
  NList,
  NListItem,
  NModal,
  NSelect,
  NSpace,
  NStep,
  NSteps,
  NSwitch,
  NTag,
  useMessage,
  type SelectOption,
} from 'naive-ui';
import { ArrowDown, ArrowRight, ArrowUp, Plus, Sparkles, Trash2 } from 'lucide-vue-next';
import { createCase } from '@/api/cases';
import { extractApiErrorMessage } from '@/api/client';
import { useAiJobsStore } from '@/stores/aiJobs';
import { useProjectStore } from '@/stores/project';
import type {
  DroppedCaseInfo,
  EndpointRead,
  EnvironmentRead,
  FlowMode,
  LLMConfigRead,
  ProbeObservationInfo,
  QualityWarningInfo,
  TestCaseRead,
  TestCaseSpec,
} from '@/api/types';
import {
  formatCaseTypeLabel,
  formatEndpointSummary,
  getCaseTypeTagType,
  getHttpMethodTagType,
} from '@/utils/format';
import { analyzeSuiteDependencies } from '@/utils/templateVars';

interface Props {
  show: boolean;
  projectId: number;
  endpoints: EndpointRead[];
  llmConfigs: LLMConfigRead[];
  environments?: EnvironmentRead[];
}

const props = defineProps<Props>();
const emit = defineEmits<{
  'update:show': [value: boolean];
  completed: [];
}>();

const router = useRouter();
const message = useMessage();
const aiJobsStore = useAiJobsStore();
const projectStore = useProjectStore();

const currentStep = ref(1);
const searchKeyword = ref('');
const generating = ref(false);
const savingPreview = ref(false);

const form = reactive({
  endpoint_ids: [] as number[],
  scenario: '',
  flow_mode: 'functional' as FlowMode,
  auto_order: true,
  include_defect_probes: false,
  max_cases: null as number | null,
  business_rules: [] as string[],
  role_matrix: [] as string[],
  env_id: null as number | null,
  probe: true,
  probe_unsafe_methods: false,
  llm_config_id: null as number | null,
  save: true,
  create_suite: true,
  suite_name: '',
});

const resultMeta = ref('');
const resultSuiteId = ref<number | null>(null);
const resultSaved = ref(false);
const resultCases = ref<Array<TestCaseRead | TestCaseSpec>>([]);
const resultDropped = ref<DroppedCaseInfo[]>([]);
const resultWarnings = ref<QualityWarningInfo[]>([]);
const resultProbes = ref<ProbeObservationInfo[]>([]);

const endpointMap = computed<Record<number, EndpointRead>>(() => {
  const map: Record<number, EndpointRead> = {};
  for (const ep of props.endpoints) {
    map[ep.id] = ep;
  }
  return map;
});

const availableEndpoints = computed(() => {
  const kw = searchKeyword.value.trim().toLowerCase();
  return props.endpoints.filter((ep) => {
    if (!kw) return true;
    return `${ep.method} ${ep.path} ${ep.summary ?? ''} ${formatEndpointSummary(ep.summary)}`.toLowerCase().includes(kw);
  });
});

const llmOptions = computed<SelectOption[]>(() =>
  props.llmConfigs.map((cfg) => ({
    label: `${cfg.name} (${cfg.model})${cfg.is_default ? ' [默认]' : ''}`,
    value: cfg.id,
  })),
);

const envOptions = computed<SelectOption[]>(() =>
  (props.environments ?? []).map((env) => ({
    label: `${env.name} (${env.base_url})`,
    value: env.id,
  })),
);

const groupedResultWarnings = computed(() => {
  const map = new Map<string, QualityWarningInfo[]>();
  for (const w of resultWarnings.value) {
    const list = map.get(w.rule) ?? [];
    list.push(w);
    map.set(w.rule, list);
  }
  return Array.from(map.entries()).map(([rule, items]) => ({ rule, items }));
});

const flowDepInfos = computed(() => analyzeSuiteDependencies(resultCases.value));

watch(
  () => props.show,
  (visible) => {
    if (!visible) return;
    currentStep.value = 1;
    searchKeyword.value = '';
    form.endpoint_ids = [];
    form.scenario = '';
    form.flow_mode = 'functional';
    form.auto_order = true;
    form.include_defect_probes = false;
    form.max_cases = null;
    form.business_rules = [];
    form.role_matrix = [];
    form.env_id = projectStore.activeEnvId ?? props.environments?.[0]?.id ?? null;
    form.probe = true;
    form.probe_unsafe_methods = false;
    form.llm_config_id = null;
    form.save = true;
    form.create_suite = true;
    form.suite_name = '';
    resultMeta.value = '';
    resultSuiteId.value = null;
    resultSaved.value = false;
    resultCases.value = [];
    resultDropped.value = [];
    resultWarnings.value = [];
    resultProbes.value = [];
  },
);

function addEndpoint(eid: number): void {
  form.endpoint_ids.push(eid);
}

function moveEndpoint(idx: number, delta: -1 | 1): void {
  const next = idx + delta;
  if (next < 0 || next >= form.endpoint_ids.length) return;
  const copy = [...form.endpoint_ids];
  const [item] = copy.splice(idx, 1);
  copy.splice(next, 0, item);
  form.endpoint_ids = copy;
}

function removeEndpoint(idx: number): void {
  form.endpoint_ids.splice(idx, 1);
}

async function handleGenerate(): Promise<void> {
  if (form.endpoint_ids.length === 0) {
    message.warning('请先在第一步选择至少一个接口');
    return;
  }
  generating.value = true;
  try {
    const job = await aiJobsStore.submitFlowJob(props.projectId, {
      endpoint_ids: form.endpoint_ids,
      scenario: form.scenario.trim() || null,
      flow_mode: form.flow_mode,
      auto_order: form.auto_order,
      include_defect_probes: form.include_defect_probes,
      max_cases: form.max_cases,
      business_rules: form.business_rules,
      role_matrix: form.role_matrix,
      env_id: form.env_id,
      probe: form.env_id !== null ? form.probe : false,
      probe_unsafe_methods:
        form.env_id !== null && form.probe ? form.probe_unsafe_methods : false,
      llm_config_id: form.llm_config_id,
      save: form.save,
      create_suite: form.save ? form.create_suite : false,
      suite_name: form.suite_name.trim() || null,
    });
    message.success(`已提交串联流后台任务 #${job.id}，可在任务中心查看进度`);
    emit('update:show', false);
  } catch (error) {
    message.error(extractApiErrorMessage(error));
  } finally {
    generating.value = false;
  }
}

async function handleSavePreview(): Promise<void> {
  if (resultCases.value.length === 0 || resultSaved.value) return;
  savingPreview.value = true;
  try {
    for (const item of resultCases.value) {
      await createCase(props.projectId, {
        ...(item as TestCaseSpec),
        is_ai_generated: true,
        review_status: 'draft',
      });
    }
    resultSaved.value = true;
    emit('completed');
    message.success(`已将 ${resultCases.value.length} 条串联预览用例保存为草稿`);
  } catch (error) {
    message.error(extractApiErrorMessage(error));
  } finally {
    savingPreview.value = false;
  }
}
</script>

<template>
  <NModal
    :show="show"
    preset="card"
    title="AI 多接口场景串联生成向导"
    style="width: 860px; max-width: 96vw"
    @update:show="(val: boolean) => emit('update:show', val)"
  >
    <NSteps :current="currentStep" size="small" style="margin-bottom: 20px">
      <NStep title="选择与排序接口" description="决定调用顺序" />
      <NStep title="配置场景与模型" description="定义链路与选项" />
      <NStep title="变量链路预览" description="校验传递关系" />
    </NSteps>

    <div v-if="currentStep === 1" class="step-grid">
      <NCard size="small" title="项目接口池（点击加入）">
        <NInput
          v-model:value="searchKeyword"
          size="small"
          clearable
          placeholder="搜索请求方法 / 路径 / 摘要"
          style="margin-bottom: 10px"
        />
        <NList bordered size="small" style="max-height: 300px; overflow-y: auto">
          <NListItem v-for="ep in availableEndpoints" :key="ep.id">
            <div class="ep-row">
              <div class="ep-info">
                <NTag :type="getHttpMethodTagType(ep.method)" size="tiny">{{ ep.method }}</NTag>
                <span class="mono-text">{{ ep.path }}</span>
                <span v-if="ep.summary" style="font-size: 12px; opacity: 0.72; overflow: hidden; text-overflow: ellipsis; white-space: nowrap">
                  {{ formatEndpointSummary(ep.summary) }}
                </span>
              </div>
              <NButton size="tiny" secondary type="primary" @click="addEndpoint(ep.id)">
                <template #icon><Plus :size="12" /></template>
                加入
              </NButton>
            </div>
          </NListItem>
        </NList>
      </NCard>

      <NCard size="small" :title="`已选调用链 (${form.endpoint_ids.length} 步)`">
        <NEmpty
          v-if="form.endpoint_ids.length === 0"
          description="从左侧依次加入接口（支持同一接口出现多次）"
          style="padding: 40px 0"
        />
        <NList v-else bordered size="small" style="max-height: 340px; overflow-y: auto">
          <NListItem v-for="(eid, idx) in form.endpoint_ids" :key="`${eid}-${idx}`">
            <div class="ep-row">
              <div class="ep-info">
                <NTag size="tiny" type="info" class="mono-text">#{{ idx + 1 }}</NTag>
                <NTag :type="getHttpMethodTagType(endpointMap[eid]?.method ?? 'GET')" size="tiny">
                  {{ endpointMap[eid]?.method }}
                </NTag>
                <span class="mono-text">{{ endpointMap[eid]?.path }}</span>
              </div>
              <NSpace :size="4">
                <NButton size="tiny" quaternary :disabled="idx === 0" @click="moveEndpoint(idx, -1)">
                  <template #icon><ArrowUp :size="12" /></template>
                </NButton>
                <NButton
                  size="tiny"
                  quaternary
                  :disabled="idx === form.endpoint_ids.length - 1"
                  @click="moveEndpoint(idx, 1)"
                >
                  <template #icon><ArrowDown :size="12" /></template>
                </NButton>
                <NButton size="tiny" type="error" quaternary @click="removeEndpoint(idx)">
                  <template #icon><Trash2 :size="12" /></template>
                </NButton>
              </NSpace>
            </div>
          </NListItem>
        </NList>
      </NCard>
    </div>

    <div v-else-if="currentStep === 2">
      <NForm label-placement="top" size="small">
        <NFormItem label="业务串联场景描述 (scenario)">
          <NInput
            v-model:value="form.scenario"
            type="textarea"
            :rows="3"
            placeholder="例如：用户注册并登录获取 auth_token，查询商品列表并创建订单"
          />
        </NFormItem>
        <div class="grid-2">
          <NFormItem label="串联场景模式 (flow_mode)">
            <NSelect
              v-model:value="form.flow_mode"
              :options="[
                { label: '正向业务全链路 (functional)', value: 'functional' },
                { label: '跨账号/角色越权探测 (security_idor)', value: 'security_idor' },
                { label: '异常容错与清理流 (resilience)', value: 'resilience' },
              ]"
            />
          </NFormItem>
          <NFormItem label="自动推荐接口依赖顺序 (auto_order)">
            <NSwitch v-model:value="form.auto_order" />
          </NFormItem>
        </div>
        <div class="grid-2">
          <NFormItem label="目标测试环境（可选，提供环境变量上下文与探测目标）">
            <NSelect
              v-model:value="form.env_id"
              :options="envOptions"
              clearable
              placeholder="不选则仅基于契约生成"
            />
          </NFormItem>
          <NFormItem label="生成前实测探测设置">
            <NSpace align="center" :size="12" wrap>
              <NSwitch v-model:value="form.probe" :disabled="form.env_id === null" />
              <span>生成前探测真实响应（默认仅只读）</span>
              <NSwitch
                v-model:value="form.probe_unsafe_methods"
                :disabled="form.env_id === null || !form.probe"
              />
              <span>允许探测写操作</span>
            </NSpace>
          </NFormItem>
        </div>
        <NAlert
          v-if="form.env_id !== null && form.probe && form.probe_unsafe_methods"
          type="warning"
          style="margin-bottom: 12px"
        >
          已开启「允许探测写操作」：系统将通过隔离子进程向所选环境发送真实写探测请求，请仅在独立测试环境启用！
        </NAlert>
        <div class="grid-2">
          <NFormItem label="指定 LLM 配置（可选，默认使用全局默认配置）">
            <NSelect v-model:value="form.llm_config_id" :options="llmOptions" clearable />
          </NFormItem>
          <NFormItem label="最大用例数上限 (max_cases，可选)">
            <NInputNumber
              v-model:value="form.max_cases"
              :min="2"
              :max="60"
              clearable
              placeholder="留空不限制（保留全部串联与探测步骤）"
              style="width: 100%"
            />
          </NFormItem>
        </div>
        <NFormItem label="自动创建测试集名称（可选）">
          <NInput
            v-model:value="form.suite_name"
            :disabled="!form.save || !form.create_suite"
            placeholder="留空自动生成名称"
          />
        </NFormItem>
        <NSpace :size="24">
          <NCheckbox v-model:checked="form.include_defect_probes">
            追加异常/边界缺陷探测用例
          </NCheckbox>
          <NSwitch v-model:value="form.save">
            <template #checked>生成后直接入库</template>
            <template #unchecked>仅预览暂不入库</template>
          </NSwitch>
          <NCheckbox v-model:checked="form.create_suite" :disabled="!form.save">
            自动创建有序测试集 (TestSuite)
          </NCheckbox>
        </NSpace>
        <div style="margin-top: 12px; font-size: 12px; color: var(--ap-text-3)">
          提示：项目级与已选接口的持久化领域业务上下文会自动合并注入，下方字段用于本次串联流临时追加规则。
        </div>
        <div class="grid-2" style="margin-top: 6px">
          <NFormItem label="临时业务状态机规则 (business_rules，可选)">
            <NDynamicTags v-model:value="form.business_rules" />
          </NFormItem>
          <NFormItem label="临时角色权限矩阵 (role_matrix，可选)">
            <NDynamicTags v-model:value="form.role_matrix" />
          </NFormItem>
        </div>
      </NForm>
    </div>

    <div v-else>
      <NAlert type="success" style="margin-bottom: 12px">
        {{ resultMeta }}
        <span v-if="resultSuiteId"> | 已创建测试集 #{{ resultSuiteId }}</span>
      </NAlert>

      <NAlert
        v-if="resultProbes.length > 0"
        :type="resultProbes.some((o) => o.status === 'error') ? 'warning' : 'info'"
        title="实测响应探测状态"
        style="margin-bottom: 12px"
      >
        <div v-for="obs in resultProbes" :key="`${obs.endpoint_id}-${obs.path}`">
          <strong>{{ obs.method }} {{ obs.path }}</strong>：
          <template v-if="obs.status === 'ok'">
            HTTP {{ obs.status_code }} · {{ obs.skeleton_keys_count ?? 0 }} 条路径
          </template>
          <template v-else>
            {{ obs.status === 'skipped' ? '已跳过' : '探测失败' }}（{{ obs.reason || '无详情' }}）
          </template>
        </div>
      </NAlert>

      <NAlert
        v-if="resultDropped.length > 0"
        type="warning"
        :title="`丢弃 ${resultDropped.length} 条不合格用例`"
        style="margin-bottom: 12px"
      >
        <div v-for="item in resultDropped" :key="`fdrop-${item.index}`">
          [{{ item.case_code || `#${item.index + 1}` }}] {{ item.errors.join('；') }}
        </div>
      </NAlert>

      <NAlert
        v-if="groupedResultWarnings.length > 0"
        type="warning"
        :title="`用例质量与卫生提示（共 ${resultWarnings.length} 条）`"
        style="margin-bottom: 12px"
      >
        <div v-for="grp in groupedResultWarnings" :key="grp.rule" style="margin-bottom: 4px">
          <strong>{{ grp.rule }} ({{ grp.items.length }})</strong>：
          {{ grp.items.map((w) => `[${w.case_code || w.case_name}] ${w.message}`).join('；') }}
        </div>
      </NAlert>

      <NList bordered size="small" style="max-height: 360px; overflow-y: auto">
        <NListItem v-for="(item, idx) in resultCases" :key="idx">
          <div class="chain-item">
            <div class="chain-header">
              <NSpace align="center" :size="6">
                <NTag size="tiny" type="info" class="mono-text">Step {{ idx + 1 }}</NTag>
                <NTag :type="getHttpMethodTagType(item.request.method)" size="tiny">
                  {{ item.request.method }}
                </NTag>
                <span class="mono-text">{{ item.request.path }}</span>
                <strong>{{ item.name }}</strong>
              </NSpace>
              <NTag :type="getCaseTypeTagType(item.case_type)" size="tiny" :bordered="false">
                {{ formatCaseTypeLabel(item.case_type) }}
              </NTag>
            </div>
            <div class="chain-vars">
              <NSpace :size="6" wrap>
                <NTag
                  v-for="reqVar in flowDepInfos[idx]?.requiredVars ?? []"
                  :key="`in-${reqVar}`"
                  size="tiny"
                  :type="(flowDepInfos[idx]?.missingVars ?? []).includes(reqVar) ? 'warning' : 'default'"
                >
                  引用 {{ '{' }}{{ '{' }}{{ reqVar }}{{ '}' }}{{ '}' }}
                </NTag>
                <NTag
                  v-for="prodVar in flowDepInfos[idx]?.producedVars ?? []"
                  :key="`out-${prodVar}`"
                  size="tiny"
                  type="success"
                >
                  提取 -> {{ prodVar }}
                </NTag>
              </NSpace>
            </div>
          </div>
        </NListItem>
      </NList>
    </div>

    <template #footer>
      <NSpace justify="space-between">
        <NButton v-if="currentStep === 2" @click="currentStep = 1">上一步</NButton>
        <NButton v-else-if="currentStep === 3" @click="currentStep = 2">调整参数重新生成</NButton>
        <div v-else />

        <NSpace>
          <NButton @click="emit('update:show', false)">关闭</NButton>
          <NButton
            v-if="currentStep === 1"
            type="primary"
            :disabled="form.endpoint_ids.length === 0"
            @click="currentStep = 2"
          >
            下一步
            <template #icon><ArrowRight :size="14" /></template>
          </NButton>
          <NButton
            v-else-if="currentStep === 2"
            type="primary"
            :loading="generating"
            @click="handleGenerate"
          >
            <template #icon><Sparkles :size="14" /></template>
            开始串联生成
          </NButton>
          <NButton
            v-else-if="currentStep === 3 && !resultSaved"
            type="success"
            :loading="savingPreview"
            @click="handleSavePreview"
          >
            保存 {{ resultCases.length }} 条预览用例
          </NButton>
          <NButton
            v-if="currentStep === 3 && resultSuiteId"
            type="primary"
            @click="router.push(`/projects/${projectId}/suites`)"
          >
            前往测试集运行
          </NButton>
        </NSpace>
      </NSpace>
    </template>
  </NModal>
</template>

<style scoped>
.step-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 14px;
}

.ep-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.ep-info {
  display: flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
  overflow: hidden;
}

.chain-item {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.chain-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

@media (max-width: 768px) {
  .step-grid {
    grid-template-columns: 1fr;
  }
}
</style>
