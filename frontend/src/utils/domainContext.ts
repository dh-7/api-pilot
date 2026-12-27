import type { DomainContextSpec, DomainErrorCode, DomainStateMachine, LLMTaskRouteRead } from '@/api/types';

export const DOMAIN_CONTEXT_MAX_TOTAL_CHARS = 16_000;
export const DOMAIN_CONTEXT_CODE_SUMMARY_MAX_CHARS = 4_000;

export function createEmptyDomainContext(): DomainContextSpec {
  return {
    business_rules: [],
    state_machines: [],
    error_codes: [],
    role_matrix: [],
    code_summary: null,
  };
}

function dedupeStrings(items: string[] | undefined | null): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  for (const raw of items ?? []) {
    const text = String(raw ?? '').trim();
    if (!text || seen.has(text)) continue;
    seen.add(text);
    out.push(text);
  }
  return out;
}

export function cloneDomainContext(raw?: Partial<DomainContextSpec> | null): DomainContextSpec {
  return {
    business_rules: [...(raw?.business_rules ?? [])],
    state_machines: (raw?.state_machines ?? []).map((sm) => ({
      entity: sm.entity ?? '',
      states: [...(sm.states ?? [])],
      transitions: [...(sm.transitions ?? [])],
      forbidden_transitions: [...(sm.forbidden_transitions ?? [])],
      notes: sm.notes ?? null,
    })),
    error_codes: (raw?.error_codes ?? []).map((ec) => ({
      code: ec.code ?? '',
      http_status: ec.http_status ?? null,
      meaning: ec.meaning ?? '',
      when: ec.when ?? null,
    })),
    role_matrix: [...(raw?.role_matrix ?? [])],
    code_summary: raw?.code_summary ?? null,
  };
}

/**
 * 清洗领域上下文草稿：去除空白条目与重复项，确保提交契约严格对齐后端 Schema。
 */
export function normalizeDomainContext(raw?: Partial<DomainContextSpec> | null): DomainContextSpec {
  const stateMachines: DomainStateMachine[] = [];
  for (const sm of raw?.state_machines ?? []) {
    const entity = String(sm.entity ?? '').trim();
    const states = dedupeStrings(sm.states);
    const transitions = dedupeStrings(sm.transitions);
    const forbidden = dedupeStrings(sm.forbidden_transitions);
    const notes = sm.notes ? String(sm.notes).trim() || null : null;
    if (!entity && states.length === 0 && transitions.length === 0 && forbidden.length === 0 && !notes) {
      continue;
    }
    stateMachines.push({
      entity,
      states,
      transitions,
      forbidden_transitions: forbidden,
      notes,
    });
  }

  const errorCodes: DomainErrorCode[] = [];
  for (const ec of raw?.error_codes ?? []) {
    const code = String(ec.code ?? '').trim();
    const meaning = String(ec.meaning ?? '').trim();
    const when = ec.when ? String(ec.when).trim() || null : null;
    const httpStatus =
      typeof ec.http_status === 'number' && Number.isFinite(ec.http_status)
        ? Math.trunc(ec.http_status)
        : null;
    if (!code && !meaning && !when && httpStatus === null) {
      continue;
    }
    errorCodes.push({
      code,
      http_status: httpStatus,
      meaning,
      when,
    });
  }

  const summary = raw?.code_summary ? String(raw.code_summary).trim() || null : null;
  return {
    business_rules: dedupeStrings(raw?.business_rules),
    state_machines: stateMachines,
    error_codes: errorCodes,
    role_matrix: dedupeStrings(raw?.role_matrix),
    code_summary: summary,
  };
}

export function estimateDomainContextChars(ctx?: Partial<DomainContextSpec> | null): number {
  const normalized = normalizeDomainContext(ctx);
  return JSON.stringify(normalized).length;
}

export function summarizeDomainContextCounts(ctx?: Partial<DomainContextSpec> | null): {
  rules: number;
  stateMachines: number;
  errorCodes: number;
  roles: number;
  hasCodeSummary: boolean;
  totalItems: number;
} {
  const normalized = normalizeDomainContext(ctx);
  const rules = normalized.business_rules.length;
  const stateMachines = normalized.state_machines.length;
  const errorCodes = normalized.error_codes.length;
  const roles = normalized.role_matrix.length;
  const hasCodeSummary = Boolean(normalized.code_summary);
  return {
    rules,
    stateMachines,
    errorCodes,
    roles,
    hasCodeSummary,
    totalItems: rules + stateMachines + errorCodes + roles + (hasCodeSummary ? 1 : 0),
  };
}

export function hasDomainContextContent(ctx?: Partial<DomainContextSpec> | null): boolean {
  return summarizeDomainContextCounts(ctx).totalItems > 0;
}

export function validateDomainContextSpec(ctx: DomainContextSpec): string | null {
  const normalized = normalizeDomainContext(ctx);
  if (normalized.business_rules.length > 40) {
    return '业务规则最多允许 40 条';
  }
  if (normalized.state_machines.length > 10) {
    return '业务状态机最多允许 10 个';
  }
  for (let idx = 0; idx < normalized.state_machines.length; idx += 1) {
    const sm = normalized.state_machines[idx];
    if (!sm.entity) {
      return `第 ${idx + 1} 个状态机的实体名称不能为空`;
    }
  }
  if (normalized.error_codes.length > 40) {
    return '错误码规范最多允许 40 条';
  }
  for (let idx = 0; idx < normalized.error_codes.length; idx += 1) {
    const ec = normalized.error_codes[idx];
    if (!ec.code || !ec.meaning) {
      return `第 ${idx + 1} 条错误码规范的错误码与语义说明均不能为空`;
    }
    if (ec.http_status !== null && ec.http_status !== undefined && (ec.http_status < 100 || ec.http_status > 599)) {
      return `第 ${idx + 1} 条错误码的 HTTP 状态码必须在 100~599 之间`;
    }
  }
  if (normalized.role_matrix.length > 30) {
    return '角色权限矩阵最多允许 30 条';
  }
  if (normalized.code_summary && normalized.code_summary.length > DOMAIN_CONTEXT_CODE_SUMMARY_MAX_CHARS) {
    return `代码/接口说明摘要不能超过 ${DOMAIN_CONTEXT_CODE_SUMMARY_MAX_CHARS} 字符`;
  }
  const totalChars = estimateDomainContextChars(normalized);
  if (totalChars > DOMAIN_CONTEXT_MAX_TOTAL_CHARS) {
    return `领域上下文总长度（${totalChars} 字符）超出上限 ${DOMAIN_CONTEXT_MAX_TOTAL_CHARS} 字符，请精简描述`;
  }
  return null;
}

export function formatTaskRouteSourceLabel(source: LLMTaskRouteRead['effective_source']): string {
  if (source === 'task_route') return '任务专属绑定';
  if (source === 'db_default') return '回退全局默认';
  return '回退环境变量';
}
