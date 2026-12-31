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
  // 先校验整体预算，单条超长导致整体超限时仍返回总长度提示
  const totalChars = estimateDomainContextChars(normalized);
  if (totalChars > DOMAIN_CONTEXT_MAX_TOTAL_CHARS) {
    return `领域上下文总长度（${totalChars} 字符）超出上限 ${DOMAIN_CONTEXT_MAX_TOTAL_CHARS} 字符，请精简描述`;
  }
  if (normalized.business_rules.length > 40) {
    return '业务规则最多允许 40 条';
  }
  for (let idx = 0; idx < normalized.business_rules.length; idx += 1) {
    const rule = normalized.business_rules[idx] ?? '';
    if (rule.length > 400) {
      return `第 ${idx + 1} 条业务规则 (business_rules) 单条长度不能超过 400 字符`;
    }
  }
  if (normalized.state_machines.length > 10) {
    return '业务状态机最多允许 10 个';
  }
  for (let idx = 0; idx < normalized.state_machines.length; idx += 1) {
    const sm = normalized.state_machines[idx];
    if (!sm.entity) {
      return `第 ${idx + 1} 个状态机的实体名称不能为空`;
    }
    if (sm.entity.length > 80) {
      return `第 ${idx + 1} 个状态机的实体名称 (entity) 不能超过 80 字符`;
    }
    if (sm.states.length > 20) {
      return `第 ${idx + 1} 个状态机的状态列表 (states) 最多允许 20 条`;
    }
    for (let sIdx = 0; sIdx < sm.states.length; sIdx += 1) {
      if ((sm.states[sIdx] ?? '').length > 60) {
        return `第 ${idx + 1} 个状态机的第 ${sIdx + 1} 个状态 (states) 不能超过 60 字符`;
      }
    }
    if (sm.transitions.length > 30) {
      return `第 ${idx + 1} 个状态机的流转规则 (transitions) 最多允许 30 条`;
    }
    for (let tIdx = 0; tIdx < sm.transitions.length; tIdx += 1) {
      if ((sm.transitions[tIdx] ?? '').length > 200) {
        return `第 ${idx + 1} 个状态机的第 ${tIdx + 1} 条流转规则 (transitions) 不能超过 200 字符`;
      }
    }
    if (sm.forbidden_transitions.length > 30) {
      return `第 ${idx + 1} 个状态机的禁止流转 (forbidden_transitions) 最多允许 30 条`;
    }
    for (let fIdx = 0; fIdx < sm.forbidden_transitions.length; fIdx += 1) {
      if ((sm.forbidden_transitions[fIdx] ?? '').length > 200) {
        return `第 ${idx + 1} 个状态机的第 ${fIdx + 1} 条禁止流转 (forbidden_transitions) 不能超过 200 字符`;
      }
    }
    if (sm.notes && sm.notes.length > 500) {
      return `第 ${idx + 1} 个状态机的说明 (notes) 不能超过 500 字符`;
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
    if (ec.code.length > 64) {
      return `第 ${idx + 1} 条错误码的错误码 (code) 不能超过 64 字符`;
    }
    if (ec.meaning.length > 200) {
      return `第 ${idx + 1} 条错误码的语义说明 (meaning) 不能超过 200 字符`;
    }
    if (ec.when && ec.when.length > 250) {
      return `第 ${idx + 1} 条错误码的适用场景 (when) 不能超过 250 字符`;
    }
  }
  if (normalized.role_matrix.length > 30) {
    return '角色权限矩阵最多允许 30 条';
  }
  for (let idx = 0; idx < normalized.role_matrix.length; idx += 1) {
    if ((normalized.role_matrix[idx] ?? '').length > 300) {
      return `第 ${idx + 1} 条角色权限矩阵 (role_matrix) 单条长度不能超过 300 字符`;
    }
  }
  if (normalized.code_summary && normalized.code_summary.length > DOMAIN_CONTEXT_CODE_SUMMARY_MAX_CHARS) {
    return `代码/接口说明摘要不能超过 ${DOMAIN_CONTEXT_CODE_SUMMARY_MAX_CHARS} 字符`;
  }
  return null;
}

export function formatTaskRouteSourceLabel(source: LLMTaskRouteRead['effective_source']): string {
  if (source === 'task_route') return '任务专属绑定';
  if (source === 'db_default') return '回退全局默认';
  return '回退环境变量';
}
