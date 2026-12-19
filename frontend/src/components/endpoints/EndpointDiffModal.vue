<script setup lang="ts">
import { NAlert, NDataTable, NModal, NSpace, NTag } from 'naive-ui';
import type { EndpointCoverageReport, ProjectCoverageReport } from '@/api/types';
import { formatCoverageCategoryLabel } from '@/utils/format';

interface Props {
  show: boolean;
  loading: boolean;
  projectCoverage: ProjectCoverageReport | null;
}

defineProps<Props>();

const emit = defineEmits<{
  'update:show': [value: boolean];
}>();
</script>

<template>
  <NModal
    :show="show"
    preset="card"
    title="项目多维度测试覆盖率评估"
    style="width: 820px; max-width: 96vw"
    @update:show="(v) => emit('update:show', v)"
  >
    <NSpace v-if="projectCoverage" vertical :size="14">
      <NAlert :type="projectCoverage.coverage_rate >= 80 ? 'success' : 'info'">
        设计覆盖率：<strong>{{ projectCoverage.design_coverage_rate ?? projectCoverage.coverage_rate }}%</strong>
        ｜ 执行验证通过率：<strong>{{ projectCoverage.verified_pass_rate ?? 0 }}%</strong>
        （已覆盖 {{ projectCoverage.covered_points }} / {{ projectCoverage.total_points }} 测试点 ·
        已通过 {{ projectCoverage.passed_points ?? 0 }} · 失败 {{ projectCoverage.failed_points ?? 0 }} ·
        无法判定 {{ projectCoverage.indeterminate_points ?? 0 }} · 共 {{ projectCoverage.endpoint_count }} 个接口 · {{ projectCoverage.total_cases }} 条用例）
      </NAlert>
      <NSpace :size="8" wrap>
        <NTag
          v-for="cat in projectCoverage.categories"
          :key="cat.category"
          :type="cat.rate >= 80 ? 'success' : cat.rate > 0 ? 'warning' : 'error'"
          size="small"
        >
          {{ formatCoverageCategoryLabel(cat.category) }}: {{ cat.covered }}/{{ cat.total }} ({{ cat.rate }}% · 验通 {{ cat.verified_pass_rate ?? 0 }}%)
        </NTag>
      </NSpace>
      <NDataTable
        :columns="[
          { title: '方法', key: 'method', width: 80 },
          { title: '路径', key: 'path' },
          { title: '用例数', key: 'linked_case_count', width: 75 },
          {
            title: '覆盖点',
            key: 'covered_points',
            width: 95,
            render: (r: EndpointCoverageReport) => `${r.covered_points}/${r.total_points}`,
          },
          {
            title: '设计覆盖',
            key: 'coverage_rate',
            width: 90,
            render: (r: EndpointCoverageReport) => `${r.design_coverage_rate ?? r.coverage_rate}%`,
          },
          {
            title: '验证通过',
            key: 'verified_pass_rate',
            width: 90,
            render: (r: EndpointCoverageReport) => `${r.verified_pass_rate ?? 0}%`,
          },
        ]"
        :data="projectCoverage.endpoints"
        :loading="loading"
        :row-key="(r: EndpointCoverageReport) => r.endpoint_id"
        size="small"
        :max-height="340"
      />
    </NSpace>
    <NAlert v-else-if="loading" type="info">正在分析契约与用例覆盖率...</NAlert>
  </NModal>
</template>
