import { describe, expect, it } from 'vitest';
import {
  canApplyStepTemplate,
  parseHelperJsonBodyInput,
} from '@/components/common/PreVarsEditor.vue';
import {
  MAX_REDIS_ARGS,
  MAX_SUB_ASSERTIONS,
  MAX_SUB_EXTRACTS,
} from '@/components/cases/CaseDataChecksEditor.vue';
import { isJsonTextSemanticallyEqual } from '@/components/cases/MultipartBodyEditor.vue';

describe('R2-D4b PreVarsEditor 签名模板容量预检 (FINAL-P2-100)', () => {
  it('剩余容量不足时拒绝插入完整签名模板', () => {
    expect(canApplyStepTemplate(28, 3, 30)).toBe(false);
    expect(canApplyStepTemplate(30, 3, 30)).toBe(false);
  });

  it('剩余容量恰好足够时允许插入', () => {
    expect(canApplyStepTemplate(27, 3, 30)).toBe(true);
    expect(canApplyStepTemplate(17, 3, 20)).toBe(true);
  });

  it('预设步骤上限为 20 时同样受保护', () => {
    expect(canApplyStepTemplate(18, 3, 20)).toBe(false);
  });
});

describe('R2-D4b PreVarsEditor Helper JSON 校验 (FINAL-P2-101)', () => {
  it('合法 JSON 对象解析为结构化值', () => {
    const result = parseHelperJsonBodyInput('{"a": 1}');
    expect(result.status).toBe('ok');
    if (result.status === 'ok') {
      expect(result.value).toEqual({ a: 1 });
    }
  });

  it('非法 JSON 返回错误态且不返回原始字符串', () => {
    const result = parseHelperJsonBodyInput('{bad');
    expect(result.status).toBe('error');
    expect(result).not.toHaveProperty('value');
    if (result.status === 'error') {
      expect(result.error).toContain('JSON');
    }
  });

  it('空白输入返回清空语义', () => {
    const result = parseHelperJsonBodyInput('   ');
    expect(result.status).toBe('empty');
    expect(result).not.toHaveProperty('value');
  });
});

describe('R2-D4b CaseDataChecksEditor 子规则上限 (FINAL-P2-105)', () => {
  it('常量与后端 Pydantic 约束保持一致', () => {
    expect(MAX_REDIS_ARGS).toBe(20);
    expect(MAX_SUB_ASSERTIONS).toBe(20);
    expect(MAX_SUB_EXTRACTS).toBe(10);
  });
});

describe('R2-D4b MultipartBodyEditor JSON 语义比较 (FINAL-P2-106)', () => {
  it('键序不同但语义相同的 JSON 文本视为相等', () => {
    expect(isJsonTextSemanticallyEqual('{"a":1,"b":2}', { a: 1, b: 2 })).toBe(true);
    expect(isJsonTextSemanticallyEqual('{"b":2,"a":1}', { a: 1, b: 2 })).toBe(true);
  });

  it('值不同或文本非法时视为不相等', () => {
    expect(isJsonTextSemanticallyEqual('{"a":1}', { a: 2 })).toBe(false);
    expect(isJsonTextSemanticallyEqual('{bad', { a: 1 })).toBe(false);
  });
});
