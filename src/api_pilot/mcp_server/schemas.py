"""MCP Tools 的 Pydantic v2 输入校验模型与精简响应裁剪辅助。"""

from __future__ import annotations

import json
from typing import Annotated, Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)

from api_pilot.core.sec.redact import JsonDepthLimitError, bounded_json_loads
from api_pilot.schemas.domain_context import (
    DOMAIN_CONTEXT_MAX_TOTAL_CHARS,
    DomainContextSpec,
)

PositiveInt32 = Annotated[int, Field(ge=1, le=2_147_483_647)]
HttpMethodFilter = Literal["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]
_MAX_SPEC_CONTENT_BYTES = 5 * 1024 * 1024
_MAX_HAR_JSON_BYTES = 524_288
_MAX_SNIPPET_CHARS = 16_000


class _BaseToolInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")


class ListProjectResourcesInput(_BaseToolInput):
    """查询项目的测试环境与测试集清单（用于获取 env_id 与 suite_id）。"""

    project_id: PositiveInt32 | None = Field(
        default=None,
        description="目标项目 ID；若服务端启动时配置了默认 APIPILOT_PROJECT_ID 可省略。",
    )
    resource_type: Literal["all", "environments", "suites"] = Field(
        default="all",
        description="查询类型：all（默认）/ environments / suites。",
    )
    limit: int = Field(default=50, ge=1, le=100, description="测试集分页条数上限（1~100）。")
    offset: int = Field(default=0, ge=0, description="测试集分页偏移量。")


class ListProjectEndpointsInput(_BaseToolInput):
    """分页检索项目内已导入的 OpenAPI 接口资产。"""

    project_id: PositiveInt32 | None = Field(
        default=None,
        description="目标项目 ID；配置了默认 APIPILOT_PROJECT_ID 时可省略。",
    )
    method: str | None = Field(
        default=None,
        max_length=10,
        description="按 HTTP 方法过滤（如 GET/POST/PUT/DELETE）。",
    )
    tag: str | None = Field(default=None, max_length=120, description="按 OpenAPI Tag 精确过滤。")
    keyword: str | None = Field(
        default=None,
        max_length=200,
        description="按路径、摘要或描述关键字模糊检索。",
    )
    limit: int = Field(default=20, ge=1, le=100, description="单页返回条数（默认 20，最大 100）。")
    offset: int = Field(default=0, ge=0, description="分页偏移量。")
    include_schemas: bool = Field(
        default=False,
        description="是否附带裁剪后的请求/响应 Schema 摘要（默认 false 以节省上下文 Token）。",
    )


class ImportOrDiffOpenApiInput(_BaseToolInput):
    """预览 OpenAPI 变更影响（diff）或安全导入接口契约（import，不暴露破坏性删除）。"""

    project_id: PositiveInt32 | None = Field(
        default=None,
        description="目标项目 ID；配置了默认 APIPILOT_PROJECT_ID 时可省略。",
    )
    mode: Literal["diff", "import"] = Field(
        default="diff",
        description="操作模式：diff（默认，只读预览字段级变更与受影响用例）或 import（增量导入）。",
    )
    spec_content: str | None = Field(
        default=None,
        description="内联 OpenAPI 3.x / Swagger 2.0 JSON 或 YAML 文本（上限 5 MiB）。",
    )
    spec_url: str | None = Field(
        default=None,
        max_length=2000,
        description="远程 OpenAPI/Swagger HTTP(S) URL（由服务端执行 SSRF 校验拉取）。",
    )
    filename: str = Field(
        default="openapi.yaml",
        min_length=1,
        max_length=120,
        description="当使用 spec_content 时标识格式的文件名（如 openapi.json / openapi.yaml）。",
    )
    headers: dict[str, str] = Field(
        default_factory=dict,
        description="仅 spec_url 模式下透传给文档地址的附加请求头。",
    )
    sync_deprecated: bool = Field(
        default=False,
        description="仅 mode=import 时有效：是否将缺失接口软标记为 deprecated（绝不硬删除）。",
    )
    timeout_seconds: float = Field(
        default=15.0,
        ge=1.0,
        le=60.0,
        description="仅 spec_url 模式下的文档拉取超时（秒）。",
    )

    @model_validator(mode="after")
    def _validate_single_source(self) -> ImportOrDiffOpenApiInput:
        # 纯空白归一为 None，避免下游按 is not None 误判走内联内容分支
        if self.spec_content is not None and not self.spec_content.strip():
            self.spec_content = None
        if self.spec_url is not None and not self.spec_url.strip():
            self.spec_url = None
        has_content = self.spec_content is not None
        has_url = self.spec_url is not None
        if has_content == has_url:
            raise ValueError("必须且仅能提供 spec_content 或 spec_url 之一")
        if self.spec_content is not None:
            if len(self.spec_content.encode("utf-8")) > _MAX_SPEC_CONTENT_BYTES:
                raise ValueError(f"spec_content 体积超过上限（{_MAX_SPEC_CONTENT_BYTES} bytes）")
        return self


class ImportRecordedHarInput(_BaseToolInput):
    """将内联 HAR 1.2 录制文本导入项目为测试用例或契约 Mock 桩。"""

    project_id: PositiveInt32 | None = Field(
        default=None,
        description="目标项目 ID；配置了默认 APIPILOT_PROJECT_ID 时可省略。",
    )
    har_json: str = Field(
        min_length=2,
        description=(
            "内联 HAR 1.2 JSON 文本（上限 512 KiB）；严禁传入宿主机文件路径。"
        ),
    )
    target: Literal["cases", "mocks"] = Field(
        default="cases",
        description="导入目标：cases（生成接口/用例，默认）或 mocks（生成契约 Mock 桩）。",
    )
    preserve_existing_metadata: bool = Field(
        default=True,
        description="case 导入时强制 true，绝不覆盖已有权威 OpenAPI 元数据。",
    )

    @field_validator("har_json")
    @classmethod
    def _validate_inline_har_json(cls, value: str) -> str:
        if len(value.encode("utf-8")) > _MAX_HAR_JSON_BYTES:
            raise ValueError(
                f"har_json 体积超过上限（{_MAX_HAR_JSON_BYTES} bytes）"
            )
        stripped = value.strip()
        if not stripped:
            raise ValueError("har_json 不能为空")
        # 仅接受内联 JSON 文本，天然杜绝宿主机文件路径读取（LFI）
        try:
            parsed = bounded_json_loads(
                stripped,
                max_depth=64,
                max_bytes=_MAX_HAR_JSON_BYTES,
            )
        except (JsonDepthLimitError, ValueError, RecursionError) as exc:
            raise ValueError(
                "har_json 嵌套深度超限或非合法内联 HAR 1.2 JSON 文本"
            ) from exc
        if not isinstance(parsed, dict) or not isinstance(parsed.get("log"), dict):
            raise ValueError("har_json 必须为包含 log 对象的 HAR 1.2 JSON")
        return stripped


class SyncDomainContextInput(_BaseToolInput):
    """将只读扫描出的领域业务上下文幂等同步至项目级或端点级持久化配置。"""

    project_id: PositiveInt32 | None = Field(
        default=None,
        description="目标项目 ID；未传 endpoint_id 时必须提供或使用默认 APIPILOT_PROJECT_ID。",
    )
    endpoint_id: PositiveInt32 | None = Field(
        default=None,
        description="可选端点 ID；传入时仅更新该端点的 domain_context，否则更新项目级。",
    )
    domain_context: dict[str, Any] = Field(
        description=(
            "符合 DomainContextSpec 的结构化领域上下文 JSON 对象"
            "（business_rules/state_machines/error_codes/role_matrix/code_summary，"
            "序列化总字符数上限 16,000）。"
        ),
    )

    @field_validator("domain_context")
    @classmethod
    def _validate_domain_context_payload(cls, value: dict[str, Any]) -> dict[str, Any]:
        try:
            serialized = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
        except (TypeError, ValueError) as exc:
            raise ValueError("domain_context 必须为可 JSON 序列化的对象") from exc
        if len(serialized) > DOMAIN_CONTEXT_MAX_TOTAL_CHARS:
            raise ValueError(
                f"domain_context 总长度（{len(serialized)} 字符）超出上限 "
                f"{DOMAIN_CONTEXT_MAX_TOTAL_CHARS} 字符"
            )
        try:
            spec = DomainContextSpec.model_validate(value)
        except ValidationError as exc:
            raise ValueError(f"domain_context 不符合 DomainContextSpec 规范: {exc}") from exc
        if spec.serialized_chars() > DOMAIN_CONTEXT_MAX_TOTAL_CHARS:
            raise ValueError(
                f"domain_context 总长度超出上限 {DOMAIN_CONTEXT_MAX_TOTAL_CHARS} 字符"
            )
        return value


class DebugDraftRequestInput(_BaseToolInput):
    """单接口即时草稿调试请求定义。"""

    method: str = Field(min_length=1, max_length=10, description="HTTP 方法，如 GET/POST。")
    path: str = Field(min_length=1, max_length=1000, description="请求路径，如 /api/orders。")
    headers: dict[str, str] = Field(default_factory=dict, description="可选请求头。")
    cookies: dict[str, str] = Field(default_factory=dict, description="可选请求 Cookie。")
    query: dict[str, Any] = Field(default_factory=dict, description="可选查询参数。")
    json_body: Any = Field(default=None, description="可选 JSON 请求体。")
    form_body: dict[str, Any] | None = Field(default=None, description="可选表单请求体。")
    raw_body: str | None = Field(default=None, description="可选原始文本请求体。")
    timeout_ms: int = Field(default=15000, ge=100, le=30000, description="单次超时毫秒数。")


class DebugDraftCaseInput(_BaseToolInput):
    """未落库草稿测试用例结构，直接复用服务端 /cases/debug 校验语义。"""

    name: str = Field(default="MCP 调试草稿", max_length=255)
    endpoint_id: PositiveInt32 | None = None
    request: DebugDraftRequestInput
    extract: list[dict[str, Any]] = Field(default_factory=list, description="可选变量提取规则。")
    assertions: list[dict[str, Any]] = Field(default_factory=list, description="可选断言规则。")
    auth_profile: str | None = Field(default=None, max_length=64, description="可选角色槽位名。")


class DebugCaseInput(_BaseToolInput):
    """单用例或未保存草稿即时隔离试跑（复用 /projects/{pid}/cases/debug）。"""

    project_id: PositiveInt32 | None = Field(
        default=None,
        description="目标项目 ID；配置了默认 APIPILOT_PROJECT_ID 时可省略。",
    )
    env_id: PositiveInt32 = Field(description="目标测试环境 ID。")
    case_id: PositiveInt32 | None = Field(
        default=None,
        description="已有测试用例 ID（与 draft_case 二选一）。",
    )
    draft_case: DebugDraftCaseInput | None = Field(
        default=None,
        description="未保存草稿定义（与 case_id 二选一）。",
    )
    override_vars: dict[str, Any] = Field(
        default_factory=dict,
        description="本次调试临时覆盖变量。",
    )
    prerequisite_case_ids: list[PositiveInt32] = Field(
        default_factory=list,
        max_length=5,
        description="可选前置依赖用例 ID 列表（最多 5 条）。",
    )
    persist_cookies: bool = Field(default=False, description="是否在前置与目标用例间共享 Cookie。")
    dataset_row_index: int = Field(default=0, ge=0, description="DDT 用例调试的数据行索引。")

    @model_validator(mode="after")
    def _validate_target(self) -> DebugCaseInput:
        if self.case_id is None and self.draft_case is None:
            raise ValueError("必须提供 case_id 或 draft_case 之一")
        return self


class RunSuiteInput(_BaseToolInput):
    """触发测试集异步执行，可选轮询等待至终态并附带失败摘要。"""

    suite_id: PositiveInt32 = Field(description="要执行的测试集 ID。")
    env_id: PositiveInt32 = Field(description="目标测试环境 ID。")
    include_draft: bool = Field(
        default=False,
        description="是否包含未审批的 AI draft 草稿用例（默认 false，仅运行已批准用例）。",
    )
    wait: bool = Field(
        default=True,
        description="是否轮询等待运行进入终态（默认 true）；为 false 时立即返回 run_id。",
    )
    timeout_seconds: float = Field(
        default=120.0,
        ge=1.0,
        le=600.0,
        description="wait=true 时的最长等待秒数（1~600s）。",
    )
    poll_interval_seconds: float = Field(
        default=1.0,
        ge=0.05,
        le=10.0,
        description="wait=true 时的轮询间隔（秒）。",
    )
    failed_limit: int = Field(
        default=20,
        ge=1,
        le=100,
        description="终态汇总中最多返回的失败用例条数。",
    )


class GetRunSummaryInput(_BaseToolInput):
    """查询指定批次的执行概览与失败/异常用例精简摘要。"""

    run_id: PositiveInt32 = Field(description="测试运行批次 ID。")
    failed_limit: int = Field(default=20, ge=1, le=100, description="失败用例分页条数（1~100）。")
    failed_offset: int = Field(default=0, ge=0, description="失败用例分页偏移量。")
    keyword: str | None = Field(
        default=None,
        max_length=200,
        description="按用例名称或错误信息关键字过滤失败列表。",
    )


class DiagnoseCaseResultInput(_BaseToolInput):
    """读取或触发单条失败/异常用例结果的 7 类 AI 根因归因诊断。"""

    case_result_id: PositiveInt32 = Field(description="失败用例结果 ID（case_result_id）。")
    trigger_if_missing: bool = Field(
        default=True,
        description="当尚无诊断记录时是否触发新的 AI 诊断（默认 true）。",
    )
    force: bool = Field(
        default=False,
        description="是否忽略已有诊断强制重新触发诊断（默认 false）。",
    )
    llm_config_id: PositiveInt32 | None = Field(
        default=None,
        description="可选指定服务端 LLM 配置 ID。",
    )


class ProposeAndVerifyRepairInput(_BaseToolInput):
    """为可自修归因的失败用例生成补丁提案并可选在隔离沙箱验证（绝不自动 apply）。"""

    case_result_id: PositiveInt32 = Field(description="已诊断的失败用例结果 ID。")
    verify_env_id: PositiveInt32 | None = Field(
        default=None,
        description="用于隔离沙箱回归验证的环境 ID；run_verify=true 时建议提供。",
    )
    run_verify: bool = Field(
        default=True,
        description="生成提案后是否立即调用隔离沙箱验证（需提供 verify_env_id）。",
    )
    replay_prerequisites: bool = Field(
        default=True,
        description="沙箱验证时是否回放前置依赖链路（默认 true）。",
    )
    override_vars: dict[str, Any] = Field(
        default_factory=dict,
        description="沙箱验证时临时覆盖变量。",
    )
    llm_config_id: PositiveInt32 | None = Field(
        default=None,
        description="可选指定服务端 LLM 配置 ID。",
    )


def truncate_for_context(value: Any, *, max_chars: int = _MAX_SNIPPET_CHARS) -> Any:
    """对过长的请求/响应快照做有界截断，防止撑爆 Coding Agent 上下文窗口。"""
    serialized = json.dumps(value, ensure_ascii=False)
    if len(serialized) <= max_chars:
        return value
    return {
        "_truncated": True,
        "original_chars": len(serialized),
        "preview": serialized[:max_chars],
    }


def summarize_environment(env: dict[str, Any]) -> dict[str, Any]:
    """裁剪环境信息为只读安全摘要（绝不暴露密钥值与敏感凭据变量）。"""
    auth_profiles = env.get("auth_profiles")
    profile_names = sorted(auth_profiles.keys()) if isinstance(auth_profiles, dict) else []
    service_urls = env.get("service_urls")
    service_aliases = sorted(service_urls.keys()) if isinstance(service_urls, dict) else []
    return {
        "id": env.get("id"),
        "name": env.get("name"),
        "base_url": env.get("base_url"),
        "verify_tls": env.get("verify_tls", True),
        "has_auth_config": bool(env.get("auth_config")),
        "auth_profile_names": profile_names,
        "service_aliases": service_aliases,
        "secret_keys": list(env.get("secret_keys") or []),
    }


def summarize_suite(suite: dict[str, Any]) -> dict[str, Any]:
    case_ids = suite.get("case_ids")
    return {
        "id": suite.get("id"),
        "name": suite.get("name"),
        "case_count": len(case_ids) if isinstance(case_ids, list) else 0,
        "parallelism": suite.get("parallelism", 1),
        "setup_suite_id": suite.get("setup_suite_id"),
        "persist_cookies": bool(suite.get("persist_cookies", False)),
        "setup_failure_policy": suite.get("setup_failure_policy", "fail_fast"),
    }


def summarize_endpoint(ep: dict[str, Any], *, include_schemas: bool = False) -> dict[str, Any]:
    item: dict[str, Any] = {
        "id": ep.get("id"),
        "method": ep.get("method"),
        "path": ep.get("path"),
        "summary": ep.get("summary"),
        "tags": list(ep.get("tags") or []),
        "is_deprecated": bool(ep.get("is_deprecated", False)),
        "is_spec_deprecated": bool(ep.get("is_spec_deprecated", False)),
        "contract_hash": ep.get("contract_hash"),
    }
    if include_schemas:
        item["request_schema"] = truncate_for_context(
            ep.get("request_schema") or {}, max_chars=4000
        )
        item["response_schema"] = truncate_for_context(
            ep.get("response_schema") or {}, max_chars=4000
        )
    return item


def summarize_failed_case_result(cr: dict[str, Any]) -> dict[str, Any]:
    """提取失败用例最核心的诊断线索（仅保留失败断言，剥离冗长报文）。"""
    raw_assertions = cr.get("assertion_results") or []
    failed_assertions = [
        {
            "type": a.get("type"),
            "target": a.get("target"),
            "expected": a.get("expected"),
            "actual": a.get("actual"),
            "message": a.get("message"),
        }
        for a in raw_assertions
        if isinstance(a, dict) and not a.get("passed", True)
    ]
    return {
        "case_result_id": cr.get("id"),
        "case_id": cr.get("case_id"),
        "case_name": cr.get("case_name"),
        "status": cr.get("status"),
        "duration_ms": cr.get("duration_ms", 0),
        "attempts": cr.get("attempts", 1),
        "dataset_row_index": cr.get("dataset_row_index"),
        "error_msg": cr.get("error_msg"),
        "diagnosis_category": cr.get("diagnosis_category"),
        "has_diagnosis": bool(cr.get("ai_diagnosis")),
        "failed_assertions": failed_assertions[:10],
    }
