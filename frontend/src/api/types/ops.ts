export interface AuditLogRead {
  id: number;
  project_id: number | null;
  actor_user_id: number | null;
  actor_username: string;
  action: string;
  resource_type: string;
  resource_id: string | null;
  detail: Record<string, unknown>;
  ip_address: string | null;
  request_id: string | null;
  created_at: string;
}

export interface LLMUsageLogRead {
  id: number;
  project_id: number | null;
  user_id: number | null;
  llm_config_id: number | null;
  provider: string;
  model: string;
  operation_type: string;
  prompt_tokens: number;
  completion_tokens: number;
  total_tokens: number;
  latency_ms: number;
  status: string;
  error_msg: string | null;
  created_at: string;
}

export interface LLMUsageOperationBreakdown {
  operation_type: string;
  call_count: number;
  prompt_tokens: number;
  completion_tokens: number;
  total_tokens: number;
  avg_latency_ms: number;
}

export interface ProjectLLMUsageSummary {
  project_id: number | null;
  total_calls: number;
  success_calls: number;
  error_calls: number;
  prompt_tokens: number;
  completion_tokens: number;
  total_tokens: number;
  today_tokens: number;
  daily_token_quota: number;
  quota_remaining: number | null;
  avg_latency_ms: number;
  by_operation: LLMUsageOperationBreakdown[];
  recent_logs: LLMUsageLogRead[];
}

export interface BackupRecordRead {
  filename: string;
  size_bytes: number;
  created_at: string;
}

export interface RetentionCleanupResponse {
  deleted_runs: number;
  deleted_run_dirs: number;
  deleted_audit_logs?: number;
  deleted_llm_usage_logs?: number;
  deleted_ai_jobs?: number;
  max_days: number;
  max_runs_per_suite: number;
}


export interface MigrationStatusResponse {
  head_version: string;
  current_version: string | null;
  up_to_date: boolean;
  total_migrations: number;
  applied_count: number;
  applied: Array<{
    version: string;
    name: string;
    checksum: string;
    applied_at: string;
  }>;
}
