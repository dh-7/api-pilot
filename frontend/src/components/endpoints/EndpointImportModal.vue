<script lang="ts">
export interface DeprecatedImportOptions {
  sync_deprecated: boolean;
  remove_deprecated: boolean;
}

export type DeprecatedOptionField = 'sync_deprecated' | 'remove_deprecated';

export const REMOVE_DEPRECATED_WARNING =
  '直接删除已移除接口会导致关联用例的 endpoint_id 被置空且不可恢复';

/** 废弃标记与破坏性删除互斥联动：开启任一开关时自动关闭另一个。 */
export function resolveDeprecatedToggle(
  current: DeprecatedImportOptions,
  field: DeprecatedOptionField,
  nextValue: boolean,
): DeprecatedImportOptions {
  if (field === 'remove_deprecated') {
    return {
      sync_deprecated: nextValue ? false : current.sync_deprecated,
      remove_deprecated: nextValue,
    };
  }
  return {
    sync_deprecated: nextValue,
    remove_deprecated: nextValue ? false : current.remove_deprecated,
  };
}

/** 仅当开启直接删除已废弃接口时才需要二次确认。 */
export function shouldConfirmRemoveDeprecated(options: DeprecatedImportOptions): boolean {
  return options.remove_deprecated;
}

/** 弹窗开闭或导入完成后复位破坏性开关，同时恢复默认的安全同步标记。 */
export function resetDeprecatedOptions(
  options: DeprecatedImportOptions,
): DeprecatedImportOptions {
  return {
    sync_deprecated: options.remove_deprecated ? true : options.sync_deprecated,
    remove_deprecated: false,
  };
}
</script>

<script setup lang="ts">
import { reactive, ref, watch } from 'vue';
import {
  NAlert,
  NButton,
  NForm,
  NFormItem,
  NInput,
  NModal,
  NSpace,
  NSwitch,
  NTabPane,
  NTabs,
  NTag,
  NUpload,
  useDialog,
  useMessage,
  type UploadCustomRequestOptions,
} from 'naive-ui';
import { Upload } from 'lucide-vue-next';
import { useAsyncAction } from '@/composables/useAsyncAction';
import {
  diffGraphQLFile,
  diffGraphQLText,
  diffOpenApiUrl,
  importCurlCommand,
  importGraphQLFile,
  importGraphQLText,
  importGraphQLUrl,
  importHarArchive,
  importOpenApiUrl,
  importPostmanCollection,
} from '@/api/endpoints';
import type { OpenAPIDiffResult } from '@/api/types';

interface Props {
  show: boolean;
  projectId: number;
}

const props = defineProps<Props>();

const emit = defineEmits<{
  'update:show': [value: boolean];
  imported: [];
}>();

const message = useMessage();
const dialog = useDialog();
const { runAction } = useAsyncAction(message);
const removeDeprecatedWarning = REMOVE_DEPRECATED_WARNING;
const activeTab = ref<'url' | 'graphql' | 'curl' | 'postman' | 'har'>('url');

const urlForm = reactive({
  url: '',
  sync_deprecated: true,
  remove_deprecated: false,
});
const urlImporting = ref(false);
const urlDiffLoading = ref(false);
const diffPreview = ref<OpenAPIDiffResult | null>(null);

watch(
  () => props.show,
  (visible) => {
    if (visible) {
      diffPreview.value = null;
    }
    resetUrlDeprecatedOptions();
  },
);

const curlForm = reactive({
  command: '',
  case_name: '',
  module: '',
  create_endpoint: true,
});
const curlImporting = ref(false);

const postmanOptions = reactive({
  create_endpoints: true,
  create_suite: true,
  suite_name: '',
});
const postmanImporting = ref(false);

const harOptions = reactive({
  host_filter: '',
  path_prefix: '',
  create_endpoints: true,
  create_suite: true,
  suite_name: '',
});
const harImporting = ref(false);

const graphqlForm = reactive({
  endpoint_path: '/graphql',
  url: '',
  schema_text: '',
  sync_deprecated: false,
  remove_deprecated: false,
});
const graphqlImporting = ref(false);
const graphqlDiffLoading = ref(false);
const graphqlDiffPreview = ref<OpenAPIDiffResult | null>(null);

watch(
  () => props.show,
  (visible) => {
    if (visible) {
      graphqlDiffPreview.value = null;
    }
    resetGraphqlDeprecatedOptions();
  },
);

function applyUrlDeprecatedToggle(field: DeprecatedOptionField, value: boolean): void {
  const next = resolveDeprecatedToggle(urlForm, field, value);
  urlForm.sync_deprecated = next.sync_deprecated;
  urlForm.remove_deprecated = next.remove_deprecated;
}

function applyGraphqlDeprecatedToggle(field: DeprecatedOptionField, value: boolean): void {
  const next = resolveDeprecatedToggle(graphqlForm, field, value);
  graphqlForm.sync_deprecated = next.sync_deprecated;
  graphqlForm.remove_deprecated = next.remove_deprecated;
}

function resetUrlDeprecatedOptions(): void {
  const next = resetDeprecatedOptions(urlForm);
  urlForm.sync_deprecated = next.sync_deprecated;
  urlForm.remove_deprecated = false;
}

function resetGraphqlDeprecatedOptions(): void {
  const next = resetDeprecatedOptions(graphqlForm);
  graphqlForm.sync_deprecated = next.sync_deprecated;
  graphqlForm.remove_deprecated = false;
}

async function confirmRemoveDeprecated(options: DeprecatedImportOptions): Promise<boolean> {
  if (!shouldConfirmRemoveDeprecated(options)) return true;
  return new Promise<boolean>((resolve) => {
    dialog.warning({
      title: '确认直接删除已废弃接口',
      content: `${removeDeprecatedWarning}。此操作不可恢复，确认继续导入吗？`,
      positiveText: '确认删除并导入',
      negativeText: '取消',
      onPositiveClick: () => {
        resolve(true);
      },
      onNegativeClick: () => {
        resolve(false);
      },
      onClose: () => {
        resolve(false);
      },
      onMaskClick: () => {
        resolve(false);
      },
    });
  });
}

async function handleImportGraphqlUrl(): Promise<void> {
  if (!graphqlForm.url.trim()) {
    message.warning('请输入 GraphQL 端点 URL');
    return;
  }
  if (!(await confirmRemoveDeprecated(graphqlForm))) {
    return;
  }
  await runAction(async () => {
    const res = await importGraphQLUrl(props.projectId, {
      url: graphqlForm.url.trim(),
      endpoint_path: graphqlForm.endpoint_path.trim() || null,
      sync_deprecated: graphqlForm.sync_deprecated,
      remove_deprecated: graphqlForm.remove_deprecated,
    });
    message.success(
      `GraphQL Introspection 导入完成：共 ${res.total} 个操作（新增 ${res.created}，更新 ${res.updated}）`,
    );
    resetGraphqlDeprecatedOptions();
    emit('update:show', false);
    emit('imported');
  }, { loadingRef: graphqlImporting });
}

async function handleDiffGraphqlText(): Promise<void> {
  if (!graphqlForm.schema_text.trim()) {
    message.warning('请粘贴 GraphQL Introspection JSON 或 SDL 文本');
    return;
  }
  graphqlDiffPreview.value = null;
  await runAction(async () => {
    graphqlDiffPreview.value = await diffGraphQLText(props.projectId, {
      schema_text: graphqlForm.schema_text,
      endpoint_path: graphqlForm.endpoint_path.trim() || '/graphql',
    });
  }, { loadingRef: graphqlDiffLoading });
}

async function handleImportGraphqlText(): Promise<void> {
  if (!graphqlForm.schema_text.trim()) {
    message.warning('请粘贴 GraphQL Introspection JSON 或 SDL 文本');
    return;
  }
  if (!(await confirmRemoveDeprecated(graphqlForm))) {
    return;
  }
  await runAction(async () => {
    const res = await importGraphQLText(props.projectId, {
      schema_text: graphqlForm.schema_text,
      endpoint_path: graphqlForm.endpoint_path.trim() || '/graphql',
      sync_deprecated: graphqlForm.sync_deprecated,
      remove_deprecated: graphqlForm.remove_deprecated,
    });
    message.success(
      `GraphQL 契约导入完成：共 ${res.total} 个操作（新增 ${res.created}，更新 ${res.updated}）`,
    );
    graphqlForm.schema_text = '';
    graphqlDiffPreview.value = null;
    resetGraphqlDeprecatedOptions();
    emit('update:show', false);
    emit('imported');
  }, { loadingRef: graphqlImporting });
}

async function handleGraphqlFileUpload(options: UploadCustomRequestOptions): Promise<void> {
  const file = options.file.file;
  if (!file) {
    options.onError();
    return;
  }
  if (!(await confirmRemoveDeprecated(graphqlForm))) {
    options.onError();
    return;
  }
  const ok = await runAction(async () => {
    const res = await importGraphQLFile(props.projectId, file, {
      endpoint_path: graphqlForm.endpoint_path.trim() || '/graphql',
      sync_deprecated: graphqlForm.sync_deprecated,
      remove_deprecated: graphqlForm.remove_deprecated,
    });
    message.success(
      `GraphQL 文件导入完成：共 ${res.total} 个操作（新增 ${res.created}，更新 ${res.updated}）`,
    );
    resetGraphqlDeprecatedOptions();
    emit('update:show', false);
    emit('imported');
    options.onFinish();
    return true;
  }, { loadingRef: graphqlImporting });
  if (!ok) options.onError();
}

async function handleGraphqlDiffUpload(options: UploadCustomRequestOptions): Promise<void> {
  const file = options.file.file;
  if (!file) {
    options.onError();
    return;
  }
  graphqlDiffPreview.value = null;
  const ok = await runAction(async () => {
    graphqlDiffPreview.value = await diffGraphQLFile(props.projectId, file, {
      endpoint_path: graphqlForm.endpoint_path.trim() || '/graphql',
    });
    options.onFinish();
    return true;
  }, { loadingRef: graphqlDiffLoading });
  if (!ok) options.onError();
}

async function handleDiffOpenApiUrl(): Promise<void> {
  if (!urlForm.url.trim()) {
    message.warning('请输入 Swagger / OpenAPI URL');
    return;
  }
  diffPreview.value = null;
  await runAction(async () => {
    diffPreview.value = await diffOpenApiUrl(props.projectId, { url: urlForm.url.trim() });
  }, { loadingRef: urlDiffLoading });
}

async function handleImportOpenApiUrl(): Promise<void> {
  if (!urlForm.url.trim()) {
    message.warning('请输入 Swagger / OpenAPI URL');
    return;
  }
  if (!(await confirmRemoveDeprecated(urlForm))) {
    return;
  }
  await runAction(async () => {
    const res = await importOpenApiUrl(props.projectId, {
      url: urlForm.url.trim(),
      sync_deprecated: urlForm.sync_deprecated,
      remove_deprecated: urlForm.remove_deprecated,
    });
    message.success(
      `URL 同步完成：共 ${res.total} 个（新增 ${res.created}，更新 ${res.updated}，废弃 ${res.deprecated ?? 0}，删除 ${res.removed ?? 0}）`,
    );
    diffPreview.value = null;
    resetUrlDeprecatedOptions();
    emit('update:show', false);
    emit('imported');
  }, { loadingRef: urlImporting });
}

async function handleImportCurl(): Promise<void> {
  if (!curlForm.command.trim()) {
    message.warning('请粘贴 cURL 命令');
    return;
  }
  await runAction(async () => {
    const res = await importCurlCommand(props.projectId, {
      command: curlForm.command,
      case_name: curlForm.case_name.trim() || null,
      module: curlForm.module.trim() || null,
      create_endpoint: curlForm.create_endpoint,
    });
    message.success(`已创建用例「${res.case.name}」`);
    curlForm.command = '';
    curlForm.case_name = '';
    emit('update:show', false);
    emit('imported');
  }, { loadingRef: curlImporting });
}

async function handlePostmanUpload(options: UploadCustomRequestOptions): Promise<void> {
  const file = options.file.file;
  if (!file) {
    options.onError();
    return;
  }
  const ok = await runAction(async () => {
    const res = await importPostmanCollection(props.projectId, file, {
      create_endpoints: postmanOptions.create_endpoints,
      create_suite: postmanOptions.create_suite,
      suite_name: postmanOptions.suite_name.trim() || undefined,
    });
    message.success(
      `Postman「${res.collection_name}」导入完成：新增端点 ${res.endpoints_created}，生成用例 ${res.cases_created}`,
    );
    emit('update:show', false);
    emit('imported');
    options.onFinish();
    return true;
  }, { loadingRef: postmanImporting });
  if (!ok) options.onError();
}

async function handleHarUpload(options: UploadCustomRequestOptions): Promise<void> {
  const file = options.file.file;
  if (!file) {
    options.onError();
    return;
  }
  const ok = await runAction(async () => {
    const res = await importHarArchive(props.projectId, file, {
      host_filter: harOptions.host_filter.trim() || undefined,
      path_prefix: harOptions.path_prefix.trim() || undefined,
      create_endpoints: harOptions.create_endpoints,
      create_suite: harOptions.create_suite,
      suite_name: harOptions.suite_name.trim() || undefined,
    });
    message.success(
      `HAR「${res.archive_title}」导入完成：新增端点 ${res.endpoints_created}，生成用例 ${res.cases_created}`,
    );
    emit('update:show', false);
    emit('imported');
    options.onFinish();
    return true;
  }, { loadingRef: harImporting });
  if (!ok) options.onError();
}
</script>

<template>
  <NModal
    :show="show"
    preset="card"
    title="多源导入与差量同步中心"
    style="width: 760px; max-width: 96vw"
    @update:show="(v) => emit('update:show', v)"
  >
    <NTabs v-model:value="activeTab" type="line">
      <NTabPane name="url" tab="Swagger / OpenAPI URL">
        <NForm label-placement="top" size="small">
          <NFormItem label="文档 URL（支持 OpenAPI 3.x / Swagger 2.0 的 JSON 或 YAML）" required>
            <NInput
              v-model:value="urlForm.url"
              class="mono-text"
              placeholder="http://127.0.0.1:8001/openapi.json"
            />
          </NFormItem>
          <NSpace :size="16" align="center" style="margin-bottom: 12px">
            <NSwitch
              :value="urlForm.sync_deprecated"
              @update:value="(value: boolean) => applyUrlDeprecatedToggle('sync_deprecated', value)"
            />
            <span>标记文档中已移除的接口为「已废弃」</span>
            <NSwitch
              :value="urlForm.remove_deprecated"
              @update:value="(value: boolean) => applyUrlDeprecatedToggle('remove_deprecated', value)"
            />
            <span>直接删除已废弃接口</span>
          </NSpace>
          <NAlert
            v-if="urlForm.remove_deprecated"
            type="error"
            title="高危操作：直接删除已废弃接口"
            style="margin-bottom: 12px"
          >
            {{ removeDeprecatedWarning }}
          </NAlert>
          <NSpace :size="8">
            <NButton :loading="urlDiffLoading" @click="handleDiffOpenApiUrl">差量对比预览</NButton>
            <NButton type="primary" :loading="urlImporting" @click="handleImportOpenApiUrl">
              在线导入并同步
            </NButton>
          </NSpace>
        </NForm>

        <NAlert v-if="diffPreview" type="info" style="margin-top: 14px">
          对比结果：远端共 {{ diffPreview.total_incoming }} 个接口 · 新增
          {{ diffPreview.added.length }} · 变更 {{ diffPreview.changed.length }} · 废弃
          {{ diffPreview.deprecated.length }} · 未变化 {{ diffPreview.unchanged_count }}
        </NAlert>

        <NSpace v-if="diffPreview" vertical :size="8" style="margin-top: 10px">
          <div v-if="diffPreview.added.length > 0">
            <strong>新增接口：</strong>
            <NSpace :size="4" wrap style="margin-top: 4px">
              <NTag
                v-for="item in diffPreview.added"
                :key="`add-${item.method}-${item.path}`"
                type="success"
                size="small"
              >
                {{ item.method }} {{ item.path }}
              </NTag>
            </NSpace>
          </div>
          <div v-if="diffPreview.changed.length > 0">
            <strong>变更接口：</strong>
            <NSpace :size="4" wrap style="margin-top: 4px">
              <NTag
                v-for="item in diffPreview.changed"
                :key="`chg-${item.method}-${item.path}`"
                type="warning"
                size="small"
              >
                {{ item.method }} {{ item.path }} ({{ item.changed_fields.join(', ') }})
              </NTag>
            </NSpace>
          </div>
          <div v-if="diffPreview.deprecated.length > 0">
            <strong>废弃接口：</strong>
            <NSpace :size="4" wrap style="margin-top: 4px">
              <NTag
                v-for="item in diffPreview.deprecated"
                :key="`dep-${item.method}-${item.path}`"
                type="error"
                size="small"
              >
                {{ item.method }} {{ item.path }} (关联用例 {{ item.linked_case_count }})
              </NTag>
            </NSpace>
          </div>
          <NAlert
            v-if="diffPreview.impact_analysis && diffPreview.impact_analysis.total_changes > 0"
            :type="diffPreview.impact_analysis.breaking_changes > 0 ? 'warning' : 'info'"
            title="字段级契约影响分析"
          >
            共检测 {{ diffPreview.impact_analysis.total_changes }} 项字段/状态码变更（其中破坏性变更
            {{ diffPreview.impact_analysis.breaking_changes }} 项），影响
            {{ diffPreview.impact_analysis.impacted_case_count }} 条关联用例：
            <div
              v-for="ep in diffPreview.impact_analysis.endpoints"
              :key="`imp-${ep.method}-${ep.path}`"
              style="margin-top: 6px; font-size: 12px"
            >
              <strong>{{ ep.method }} {{ ep.path }}</strong>：
              {{ ep.changes.map((c) => c.summary || c.field_path).join('；') }}
              <div v-if="ep.impacted_cases.length > 0" style="opacity: 0.85">
                受影响用例：{{
                  ep.impacted_cases.map((ic) => `${ic.case_name} (${ic.impact_reasons[0] ?? ''})`).join('、')
                }}
              </div>
            </div>
          </NAlert>
        </NSpace>
      </NTabPane>

      <NTabPane name="graphql" tab="GraphQL 契约">
        <NForm label-placement="top" size="small">
          <div class="ep-grid-2">
            <NFormItem label="GraphQL HTTP 路径（用于操作映射与发包）">
              <NInput
                v-model:value="graphqlForm.endpoint_path"
                class="mono-text"
                placeholder="/graphql"
              />
            </NFormItem>
            <NFormItem label="在线端点 URL（发送标准 Introspection 查询）">
              <NSpace :size="6" :wrap="false" style="width: 100%">
                <NInput
                  v-model:value="graphqlForm.url"
                  class="mono-text"
                  placeholder="http://127.0.0.1:8001/graphql"
                />
                <NButton
                  type="primary"
                  secondary
                  :loading="graphqlImporting"
                  @click="handleImportGraphqlUrl"
                >
                  拉取导入
                </NButton>
              </NSpace>
            </NFormItem>
          </div>

          <NFormItem label="粘贴 Introspection JSON 或 SDL 文本（type Query / Mutation）">
            <NInput
              v-model:value="graphqlForm.schema_text"
              type="textarea"
              :rows="5"
              class="mono-text"
              placeholder='type Query { product(id: Int!): Product } 或 {"data":{"__schema":{...}}}'
            />
          </NFormItem>

          <NSpace :size="16" align="center" style="margin-bottom: 12px">
            <NSwitch
              :value="graphqlForm.sync_deprecated"
              @update:value="(value: boolean) => applyGraphqlDeprecatedToggle('sync_deprecated', value)"
            />
            <span>标记已移除操作为「已废弃」</span>
            <NSwitch
              :value="graphqlForm.remove_deprecated"
              @update:value="(value: boolean) => applyGraphqlDeprecatedToggle('remove_deprecated', value)"
            />
            <span>直接删除已废弃操作</span>
          </NSpace>
          <NAlert
            v-if="graphqlForm.remove_deprecated"
            type="error"
            title="高危操作：直接删除已废弃操作"
            style="margin-bottom: 12px"
          >
            {{ removeDeprecatedWarning }}
          </NAlert>

          <NSpace :size="8" wrap>
            <NButton :loading="graphqlDiffLoading" @click="handleDiffGraphqlText">
              文本差量对比
            </NButton>
            <NButton type="primary" :loading="graphqlImporting" @click="handleImportGraphqlText">
              导入文本契约
            </NButton>
            <NUpload
              accept=".json,.graphql,.gql"
              :show-file-list="false"
              :custom-request="handleGraphqlFileUpload"
              :disabled="graphqlImporting"
            >
              <NButton secondary :loading="graphqlImporting">
                <template #icon><Upload :size="14" /></template>
                上传 Introspection / SDL 文件
              </NButton>
            </NUpload>
            <NUpload
              accept=".json,.graphql,.gql"
              :show-file-list="false"
              :custom-request="handleGraphqlDiffUpload"
              :disabled="graphqlDiffLoading"
            >
              <NButton quaternary :loading="graphqlDiffLoading">文件 Diff 预览</NButton>
            </NUpload>
          </NSpace>
        </NForm>

        <NAlert v-if="graphqlDiffPreview" type="info" style="margin-top: 12px">
          GraphQL 对比结果：共 {{ graphqlDiffPreview.total_incoming }} 个操作 · 新增
          {{ graphqlDiffPreview.added.length }} · 变更 {{ graphqlDiffPreview.changed.length }} ·
          废弃 {{ graphqlDiffPreview.deprecated.length }} · 未变化
          {{ graphqlDiffPreview.unchanged_count }}
        </NAlert>
        <NAlert
          v-if="
            graphqlDiffPreview?.impact_analysis &&
            graphqlDiffPreview.impact_analysis.total_changes > 0
          "
          :type="graphqlDiffPreview.impact_analysis.breaking_changes > 0 ? 'warning' : 'info'"
          title="GraphQL 字段级契约影响分析"
          style="margin-top: 8px"
        >
          检测 {{ graphqlDiffPreview.impact_analysis.total_changes }} 项变更（破坏性
          {{ graphqlDiffPreview.impact_analysis.breaking_changes }} 项），影响
          {{ graphqlDiffPreview.impact_analysis.impacted_case_count }} 条关联用例。
        </NAlert>
      </NTabPane>

      <NTabPane name="curl" tab="cURL 快速导入">
        <NForm label-placement="top" size="small">
          <NFormItem label="cURL 命令" required>
            <NInput
              v-model:value="curlForm.command"
              type="textarea"
              :rows="5"
              class="mono-text"
              placeholder="curl -X POST https://api.example.com/orders -H 'Content-Type: application/json' -d '{&quot;product_id&quot;: 1}'"
            />
          </NFormItem>
          <div class="ep-grid-2">
            <NFormItem label="自定义用例标题（可选）">
              <NInput v-model:value="curlForm.case_name" placeholder="留空自动按方法与路径命名" />
            </NFormItem>
            <NFormItem label="所属模块（可选）">
              <NInput v-model:value="curlForm.module" placeholder="留空自动推导" />
            </NFormItem>
          </div>
          <NSpace align="center" justify="space-between">
            <NSpace align="center" :size="8">
              <NSwitch v-model:value="curlForm.create_endpoint" />
              <span>同时将接口录入接口资产</span>
            </NSpace>
            <NButton type="primary" :loading="curlImporting" @click="handleImportCurl">
              解析并导入用例
            </NButton>
          </NSpace>
        </NForm>
      </NTabPane>

      <NTabPane name="postman" tab="Postman Collection">
        <NForm label-placement="top" size="small">
          <NSpace :size="16" align="center" style="margin-bottom: 12px">
            <NSwitch v-model:value="postmanOptions.create_endpoints" />
            <span>自动生成去重接口资产</span>
            <NSwitch v-model:value="postmanOptions.create_suite" />
            <span>自动创建测试集</span>
          </NSpace>
          <NFormItem label="测试集名称（可选）">
            <NInput v-model:value="postmanOptions.suite_name" placeholder="默认使用 Collection 名称" />
          </NFormItem>
          <NUpload
            accept=".json"
            :show-file-list="false"
            :custom-request="handlePostmanUpload"
            :disabled="postmanImporting"
          >
            <NButton type="primary" :loading="postmanImporting">
              <template #icon><Upload :size="14" /></template>
              选择 Postman Collection v2.0/v2.1 JSON 文件
            </NButton>
          </NUpload>
        </NForm>
      </NTabPane>

      <NTabPane name="har" tab="HAR 1.2 流量录制">
        <NForm label-placement="top" size="small">
          <div class="ep-grid-2">
            <NFormItem label="按 Host 过滤（可选，如 api.example.com）">
              <NInput v-model:value="harOptions.host_filter" placeholder="留空不过滤域名" />
            </NFormItem>
            <NFormItem label="按路径前缀过滤（可选，如 /api）">
              <NInput v-model:value="harOptions.path_prefix" placeholder="留空不过滤前缀" />
            </NFormItem>
          </div>
          <NSpace :size="16" align="center" style="margin-bottom: 12px">
            <NSwitch v-model:value="harOptions.create_endpoints" />
            <span>提取并写入接口资产</span>
            <NSwitch v-model:value="harOptions.create_suite" />
            <span>生成回放回归套件</span>
          </NSpace>
          <NFormItem label="测试集名称（可选）">
            <NInput v-model:value="harOptions.suite_name" placeholder="默认按 HAR 归档标题命名" />
          </NFormItem>
          <NUpload
            accept=".har,.json"
            :show-file-list="false"
            :custom-request="handleHarUpload"
            :disabled="harImporting"
          >
            <NButton type="primary" :loading="harImporting">
              <template #icon><Upload :size="14" /></template>
              上传浏览器导出 .har 录制文件（自动过滤静态资源）
            </NButton>
          </NUpload>
        </NForm>
      </NTabPane>
    </NTabs>
  </NModal>
</template>

<style scoped>
.ep-grid-2 {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 12px;
}

@media (max-width: 640px) {
  .ep-grid-2 {
    grid-template-columns: 1fr;
  }
}
</style>
