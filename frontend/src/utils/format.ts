export function downloadTextFile(
  filename: string,
  content: string,
  mimeType = 'text/yaml;charset=utf-8',
): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  URL.revokeObjectURL(url);
}

export function formatDateTime(value: string | null | undefined): string {
  if (!value) {
    return '-';
  }
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) {
    return value;
  }
  return parsed.toLocaleString('zh-CN', { hour12: false });
}

export function formatJsonPretty(value: unknown): string {
  if (value === undefined) {
    return '';
  }
  try {
    return JSON.stringify(value, null, 2);
  } catch {
    return String(value);
  }
}

export function getHttpMethodTagType(
  method: string,
): 'info' | 'success' | 'warning' | 'error' | 'default' {
  switch (method.toUpperCase()) {
    case 'GET':
      return 'info';
    case 'POST':
      return 'success';
    case 'PUT':
    case 'PATCH':
      return 'warning';
    case 'DELETE':
      return 'error';
    default:
      return 'default';
  }
}

export function getPriorityTagType(
  priority: string,
): 'error' | 'warning' | 'info' | 'default' {
  switch (priority) {
    case 'P0':
      return 'error';
    case 'P1':
      return 'warning';
    case 'P2':
      return 'info';
    default:
      return 'default';
  }
}

const CASE_TYPE_LABEL_MAP: Record<string, string> = {
  positive: '正向',
  boundary: '边界',
  negative: '异常',
  security: '安全',
  performance: '性能',
  idempotency: '幂等',
};

const CASE_TYPE_TAG_MAP: Record<string, 'success' | 'warning' | 'error' | 'info' | 'default'> = {
  positive: 'success',
  boundary: 'warning',
  negative: 'error',
  security: 'info',
  performance: 'warning',
  idempotency: 'default',
};

const COVERAGE_CATEGORY_LABEL_MAP: Record<string, string> = {
  positive: '功能正向',
  param_validation: '参数校验',
  boundary: '边界极值',
  negative: '异常容错',
  error_code: '错误码',
  security: '安全防护',
  performance: '性能与压测',
  idempotency: '幂等与并发',
  business: '业务规则',
  flow: '串联链路',
};

const MODULE_OR_TAG_LABEL_MAP: Record<string, string> = {
  default: '默认模块',
  system: '系统健康',
  health: '系统健康',
  auth: '认证鉴权',
  users: '用户管理',
  user: '用户管理',
  products: '商品管理',
  product: '商品管理',
  orders: '订单管理',
  order: '订单管理',
  items: '条目管理',
  item: '条目管理',
  checkout: '结算中心',
};

const ENDPOINT_SUMMARY_LABEL_MAP: Record<string, string> = {
  'Target service health check': '目标服务健康检查',
  'Register a new user account': '注册新用户账号',
  'Authenticate user and issue JWT': '用户登录并签发 JWT',
  'List available products': '查询商品列表',
  'Get product details': '查询商品详情',
  'Create a new order': '创建新订单',
  'List orders': '查询订单列表',
  'Get order details by ID': '根据 ID 查询订单详情',
};

const RUN_STATUS_LABEL_MAP: Record<string, string> = {
  pending: '排队中',
  running: '执行中',
  completed: '已完成',
  passed: '通过',
  failed: '失败',
  error: '异常',
  skipped: '已跳过',
  cancelled: '已取消',
  timed_out: '已超时',
  interrupted: '已中断',
};

const REVIEW_STATUS_LABEL_MAP: Record<string, string> = {
  draft: '待审核草稿',
  approved: '已通过',
  rejected: '已驳回',
};

export function formatCaseTypeLabel(caseType: string): string {
  return CASE_TYPE_LABEL_MAP[caseType] ?? caseType;
}

export function getCaseTypeTagType(
  caseType: string,
): 'success' | 'warning' | 'error' | 'info' | 'default' {
  return CASE_TYPE_TAG_MAP[caseType] ?? 'default';
}

export function formatCoverageCategoryLabel(category: string): string {
  return COVERAGE_CATEGORY_LABEL_MAP[category] ?? category;
}

export function formatModuleLabel(moduleName: string | null | undefined): string {
  const cleaned = (moduleName ?? '').trim();
  if (!cleaned) {
    return '默认模块';
  }
  return MODULE_OR_TAG_LABEL_MAP[cleaned.toLowerCase()] ?? cleaned;
}

export function formatTagLabel(tag: string): string {
  const cleaned = tag.trim();
  if (!cleaned) {
    return tag;
  }
  return MODULE_OR_TAG_LABEL_MAP[cleaned.toLowerCase()] ?? cleaned;
}

export function formatEndpointSummary(summary: string | null | undefined): string {
  const cleaned = (summary ?? '').trim();
  if (!cleaned) {
    return '-';
  }
  return ENDPOINT_SUMMARY_LABEL_MAP[cleaned] ?? cleaned;
}

export function formatRunStatusLabel(status: string): string {
  return RUN_STATUS_LABEL_MAP[status] ?? status;
}

export function getRunStatusTagType(
  status: string,
): 'success' | 'error' | 'info' | 'warning' | 'default' {
  switch (status) {
    case 'completed':
    case 'passed':
      return 'success';
    case 'failed':
    case 'error':
    case 'timed_out':
      return 'error';
    case 'running':
      return 'info';
    case 'pending':
    case 'interrupted':
      return 'warning';
    case 'cancelled':
      return 'default';
    default:
      return 'default';
  }
}

export function formatReviewStatusLabel(status: string | null | undefined): string {
  if (!status) {
    return '已通过';
  }
  return REVIEW_STATUS_LABEL_MAP[status] ?? status;
}

export function getReviewStatusTagType(
  status: string | null | undefined,
): 'success' | 'warning' | 'error' | 'default' {
  switch (status) {
    case 'approved':
      return 'success';
    case 'rejected':
      return 'error';
    case 'draft':
      return 'warning';
    default:
      return 'success';
  }
}
