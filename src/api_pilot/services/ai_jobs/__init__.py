"""AI 异步任务子包：重导出异常、锁、生命周期、提交器与执行器核心符号。"""

from __future__ import annotations

from api_pilot.services.ai_jobs.exceptions import (
    AiJobActiveLimitError as AiJobActiveLimitError,
    AiJobAuthProfileError as AiJobAuthProfileError,
    AiJobCancelConflictError as AiJobCancelConflictError,
    AiJobConflictError as AiJobConflictError,
    AiJobNotFoundError as AiJobNotFoundError,
    AiJobResourceNotFoundError as AiJobResourceNotFoundError,
    AiJobValidationError as AiJobValidationError,
)
from api_pilot.services.ai_jobs.executors import (
    _build_batch_summary_dict as _build_batch_summary_dict,
    _build_diagnose_summary_dict as _build_diagnose_summary_dict,
    _build_ep_gen_kwargs as _build_ep_gen_kwargs,
    _build_ep_item_summary as _build_ep_item_summary,
    _flush_batch_progress as _flush_batch_progress,
    _flush_diagnose_progress as _flush_diagnose_progress,
    _load_project_endpoints_ordered as _load_project_endpoints_ordered,
    execute_ai_generation_job as execute_ai_generation_job,
)
from api_pilot.services.ai_jobs.lifecycle import (
    _ACTIVE_AI_JOB_STATUSES as _ACTIVE_AI_JOB_STATUSES,
    _TERMINAL_AI_JOB_STATUSES as _TERMINAL_AI_JOB_STATUSES,
    _finalize_ai_job as _finalize_ai_job,
    _load_job_snapshot as _load_job_snapshot,
    _mark_ai_job_running as _mark_ai_job_running,
    _renew_ai_job_lease as _renew_ai_job_lease,
    _update_ai_job_stage as _update_ai_job_stage,
    cancel_ai_generation_job as cancel_ai_generation_job,
    claim_next_pending_ai_job as claim_next_pending_ai_job,
    get_active_ai_job_count as get_active_ai_job_count,
    reap_expired_ai_job_leases as reap_expired_ai_job_leases,
    recover_interrupted_ai_jobs as recover_interrupted_ai_jobs,
    shutdown_active_ai_jobs as shutdown_active_ai_jobs,
)
from api_pilot.services.ai_jobs.locks import (
    _active_ai_jobs as _active_ai_jobs,
    _ActiveAiJobHandle as _ActiveAiJobHandle,
    _ai_job_semaphores as _ai_job_semaphores,
    _background_ai_tasks as _background_ai_tasks,
    _DistributedProjectPersistLock as _DistributedProjectPersistLock,
    _get_ai_job_semaphore as _get_ai_job_semaphore,
    _get_project_persist_lock as _get_project_persist_lock,
    _loop_persist_locks as _loop_persist_locks,
)
from api_pilot.services.ai_jobs.submitters import (
    _LEVEL_LABELS as _LEVEL_LABELS,
    _assert_project_endpoints as _assert_project_endpoints,
    _persist_and_schedule_job as _persist_and_schedule_job,
    _resolve_job_strategies as _resolve_job_strategies,
    _schedule_embedded_job as _schedule_embedded_job,
    _validate_common_submit_preconditions as _validate_common_submit_preconditions,
    submit_batch_endpoints_generation_job as submit_batch_endpoints_generation_job,
    submit_diagnose_run_job as submit_diagnose_run_job,
    submit_endpoint_generation_job as submit_endpoint_generation_job,
    submit_flow_generation_job as submit_flow_generation_job,
    submit_repair_proposal_job as submit_repair_proposal_job,
)

__all__ = [
    "AiJobActiveLimitError",
    "AiJobAuthProfileError",
    "AiJobCancelConflictError",
    "AiJobConflictError",
    "AiJobNotFoundError",
    "AiJobResourceNotFoundError",
    "AiJobValidationError",
    "cancel_ai_generation_job",
    "claim_next_pending_ai_job",
    "execute_ai_generation_job",
    "get_active_ai_job_count",
    "reap_expired_ai_job_leases",
    "recover_interrupted_ai_jobs",
    "shutdown_active_ai_jobs",
    "submit_batch_endpoints_generation_job",
    "submit_diagnose_run_job",
    "submit_endpoint_generation_job",
    "submit_flow_generation_job",
    "submit_repair_proposal_job",
]
