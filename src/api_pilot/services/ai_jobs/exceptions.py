"""AI 异步任务服务的领域异常层次。"""

from __future__ import annotations


class AiJobNotFoundError(LookupError):
    """目标 AI 生成任务不存在。"""


class AiJobResourceNotFoundError(LookupError):
    """关联的接口、环境或 LLM 配置不存在或跨项目越权。"""


class AiJobValidationError(ValueError):
    """请求参数违反业务约束（如空接口列表或超出单次批量上限）。"""


class AiJobAuthProfileError(ValueError):
    """显式传入的 default_auth_profile 非法或缺少关联环境。"""


class AiJobActiveLimitError(RuntimeError):
    """单项目活跃异步任务数已达上限。"""


class AiJobConflictError(RuntimeError):
    """同一目标已存在活跃异步 AI 任务，拒绝重复提交。"""


class AiJobCancelConflictError(ValueError):
    """任务已处于终态，不允许取消。"""
