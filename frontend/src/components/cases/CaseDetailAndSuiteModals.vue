<script setup lang="ts">
import {
  NButton,
  NDescriptions,
  NDescriptionsItem,
  NDrawer,
  NDrawerContent,
  NForm,
  NFormItem,
  NInput,
  NModal,
  NRadioButton,
  NRadioGroup,
  NSelect,
  NSpace,
  NSpin,
  NTabPane,
  NTabs,
  type SelectOption,
} from 'naive-ui';
import { Download } from 'lucide-vue-next';
import type { TestCaseRead } from '@/api/types';
import CodeEditor from '@/components/common/CodeEditor.vue';
import PreVarsEditor from '@/components/common/PreVarsEditor.vue';
import { downloadTextFile, formatCaseTypeLabel, formatJsonPretty, formatModuleLabel } from '@/utils/format';

interface Props {
  addToSuiteModalVisible: boolean;
  selectedCount: number;
  addToSuiteMode: 'existing' | 'new';
  suitesEmpty: boolean;
  targetSuiteId: number | null;
  newSuiteName: string;
  suiteOptions: SelectOption[];
  addingToSuite: boolean;
  detailDrawerVisible: boolean;
  detailCase: TestCaseRead | null;
  detailYamlText: string;
  detailYamlLoading: boolean;
}

defineProps<Props>();

const emit = defineEmits<{
  'update:addToSuiteModalVisible': [value: boolean];
  'update:addToSuiteMode': [value: 'existing' | 'new'];
  'update:targetSuiteId': [value: number | null];
  'update:newSuiteName': [value: string];
  'confirm-add-to-suite': [];
  'go-suites': [];
  'update:detailDrawerVisible': [value: boolean];
}>();
</script>

<template>
  <NModal
    :show="addToSuiteModalVisible"
    preset="card"
    :title="`将已选 ${selectedCount} 条用例加入测试集`"
    style="width: 480px; max-width: 95vw"
    @update:show="(v) => emit('update:addToSuiteModalVisible', v)"
  >
    <NSpace vertical :size="12">
      <NRadioGroup
        :value="addToSuiteMode"
        size="small"
        @update:value="(v) => emit('update:addToSuiteMode', v)"
      >
        <NRadioButton value="existing" :disabled="suitesEmpty">追加到已有测试集</NRadioButton>
        <NRadioButton value="new">新建测试集并加入</NRadioButton>
      </NRadioGroup>

      <NForm label-placement="top" size="small">
        <NFormItem v-if="addToSuiteMode === 'existing'" label="选择目标测试集">
          <NSelect
            :value="targetSuiteId"
            :options="suiteOptions"
            filterable
            placeholder="请选择测试集"
            @update:value="(v) => emit('update:targetSuiteId', v)"
          />
        </NFormItem>
        <NFormItem v-else label="新测试集名称" required>
          <NInput
            :value="newSuiteName"
            placeholder="例如：订单模块回归套件"
            @update:value="(v) => emit('update:newSuiteName', v)"
          />
        </NFormItem>
      </NForm>
    </NSpace>
    <template #footer>
      <NSpace justify="space-between" style="width: 100%">
        <NButton size="small" quaternary @click="emit('go-suites')">前往测试集编排</NButton>
        <NSpace>
          <NButton @click="emit('update:addToSuiteModalVisible', false)">取消</NButton>
          <NButton type="primary" :loading="addingToSuite" @click="emit('confirm-add-to-suite')">
            确认加入
          </NButton>
        </NSpace>
      </NSpace>
    </template>
  </NModal>

  <NDrawer
    :show="detailDrawerVisible"
    width="760"
    style="max-width: 95vw"
    @update:show="(v) => emit('update:detailDrawerVisible', v)"
  >
    <NDrawerContent :title="detailCase ? `${detailCase.case_code} · ${detailCase.name}` : '用例详情'">
      <NTabs v-if="detailCase" type="line">
        <NTabPane name="structured" tab="八大要素详情">
          <NDescriptions bordered :column="2" size="small" label-placement="left">
            <NDescriptionsItem label="编号">{{ detailCase.case_code }}</NDescriptionsItem>
            <NDescriptionsItem label="模块">{{ formatModuleLabel(detailCase.module) }}</NDescriptionsItem>
            <NDescriptionsItem label="类型">{{ formatCaseTypeLabel(detailCase.case_type) }}</NDescriptionsItem>
            <NDescriptionsItem label="优先级">{{ detailCase.priority }}</NDescriptionsItem>
            <NDescriptionsItem label="鉴权槽位">{{ detailCase.auth_profile || '默认环境 auth_config' }}</NDescriptionsItem>
            <NDescriptionsItem label="数据校验 / 预处理">
              {{ detailCase.data_checks?.length ?? 0 }} 条校验 · {{ detailCase.pre_vars?.length ?? 0 }} 步前置 · {{ detailCase.post_vars?.length ?? 0 }} 步后置
            </NDescriptionsItem>
            <NDescriptionsItem v-if="(detailCase.pre_vars?.length ?? 0) > 0" label="前置变量 (pre_vars)" :span="2">
              <PreVarsEditor :model-value="detailCase.pre_vars ?? []" readonly />
            </NDescriptionsItem>
            <NDescriptionsItem v-if="(detailCase.post_vars?.length ?? 0) > 0" label="后置变量加工 (post_vars)" :span="2">
              <PreVarsEditor :model-value="detailCase.post_vars ?? []" readonly />
            </NDescriptionsItem>
            <NDescriptionsItem label="前置条件" :span="2">
              <ul class="compact-list">
                <li v-for="(item, idx) in detailCase.preconditions" :key="idx">{{ item }}</li>
              </ul>
            </NDescriptionsItem>
            <NDescriptionsItem label="测试步骤" :span="2">
              <ol class="compact-list">
                <li v-for="(item, idx) in detailCase.steps" :key="idx">{{ item }}</li>
              </ol>
            </NDescriptionsItem>
            <NDescriptionsItem label="预期结果" :span="2">{{ detailCase.expected_result }}</NDescriptionsItem>
            <NDescriptionsItem label="测试数据" :span="2">
              <CodeEditor
                :model-value="formatJsonPretty(detailCase.test_data)"
                language="json"
                readonly
                min-height="90px"
                max-height="220px"
              />
            </NDescriptionsItem>
            <NDescriptionsItem label="YAML 路径" :span="2">
              <span class="mono-text">{{ detailCase.yaml_path || '-' }}</span>
            </NDescriptionsItem>
          </NDescriptions>
        </NTabPane>

        <NTabPane name="yaml" tab="YAML 源文件">
          <NSpace vertical :size="10">
            <NSpace justify="end">
              <NButton
                size="small"
                :disabled="!detailYamlText"
                @click="downloadTextFile(`${detailCase.case_code || detailCase.id}.yaml`, detailYamlText)"
              >
                <template #icon><Download :size="14" /></template>
                下载单条 YAML
              </NButton>
            </NSpace>
            <NSpin :show="detailYamlLoading">
              <CodeEditor
                :model-value="detailYamlText"
                language="yaml"
                readonly
                min-height="320px"
                max-height="560px"
              />
            </NSpin>
          </NSpace>
        </NTabPane>
      </NTabs>
    </NDrawerContent>
  </NDrawer>
</template>
