"""零 DB 变更的 IM 机器人卡片通知适配服务（飞书 / 钉钉 / 企业微信 / 通用 Webhook）。"""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Literal
from urllib.parse import parse_qsl, urlsplit, urlunsplit

from api_pilot.core.security import mask_webhook_url, validate_outbound_url

logger = logging.getLogger(__name__)

NotificationChannel = Literal["feishu", "dingtalk", "wecom", "generic"]
NotificationTrigger = Literal["all", "fail"]

_VALID_CHANNELS: frozenset[str] = frozenset({"feishu", "dingtalk", "wecom", "generic"})
_VALID_TRIGGERS: frozenset[str] = frozenset({"all", "fail"})
_ALLOWED_FRAGMENT_KEYS: frozenset[str] = frozenset({"format", "on"})


@dataclass(slots=True, frozen=True)
class ParsedWebhookTarget:
    """解析与校验后的 Webhook 目标描述。"""

    send_url: str
    channel: NotificationChannel
    trigger: NotificationTrigger
    masked_url: str


def _detect_channel_from_host(hostname: str) -> NotificationChannel:
    host = hostname.strip().lower().rstrip(".")
    if host in {"open.feishu.cn", "open.larksuite.com"} or host.endswith(
        (".feishu.cn", ".larksuite.com")
    ):
        return "feishu"
    if host == "oapi.dingtalk.com" or host.endswith(".dingtalk.com"):
        return "dingtalk"
    if host == "qyapi.weixin.qq.com" or host.endswith(".weixin.qq.com"):
        return "wecom"
    return "generic"


def parse_and_validate_webhook_url(
    raw_url: str,
    *,
    allow_private_networks: bool = False,
    allowed_hosts: Sequence[str] = (),
) -> ParsedWebhookTarget:
    """解析可选白名单 fragment (#format=...&on=...)，剥离后执行 SSRF 校验。"""
    cleaned = (raw_url or "").strip()
    if not cleaned:
        raise ValueError("Webhook URL 不能为空")
    parts = urlsplit(cleaned)
    if parts.scheme.lower() not in {"http", "https"} or not parts.netloc:
        raise ValueError("Webhook URL 必须为合法的 http/https 地址")

    explicit_format: str | None = None
    explicit_trigger: NotificationTrigger = "all"
    if parts.fragment:
        pairs = parse_qsl(parts.fragment, keep_blank_values=True, strict_parsing=False)
        if not pairs:
            raise ValueError(f"不支持的 Webhook fragment 参数: #{parts.fragment}")
        seen_keys: set[str] = set()
        for k, v in pairs:
            lk = k.strip().lower()
            lv = v.strip().lower()
            if lk not in _ALLOWED_FRAGMENT_KEYS:
                raise ValueError(
                    f"不支持的 Webhook fragment 参数 '{k}'（仅允许 format 与 on）"
                )
            if lk in seen_keys:
                raise ValueError(f"Webhook fragment 参数 '{k}' 重复")
            seen_keys.add(lk)
            if lk == "format":
                if lv not in _VALID_CHANNELS:
                    raise ValueError(
                        f"不支持的通知渠道格式 '{v}'（仅允许 feishu|dingtalk|wecom|generic）"
                    )
                explicit_format = lv
            elif lk == "on":
                if lv not in _VALID_TRIGGERS:
                    raise ValueError(
                        f"不支持的触发条件 '{v}'（仅允许 all|fail）"
                    )
                explicit_trigger = lv  # type: ignore[assignment]

    send_url = urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, ""))
    validate_outbound_url(
        send_url,
        allow_private_networks=allow_private_networks,
        allowed_hosts=allowed_hosts,
    )
    channel: NotificationChannel = (
        explicit_format  # type: ignore[assignment]
        if explicit_format is not None
        else _detect_channel_from_host(parts.hostname or "")
    )
    masked = mask_webhook_url(cleaned) or "***"
    return ParsedWebhookTarget(
        send_url=send_url,
        channel=channel,
        trigger=explicit_trigger,
        masked_url=masked,
    )


async def parse_and_validate_webhook_url_async(
    raw_url: str,
    *,
    allow_private_networks: bool = False,
    allowed_hosts: Sequence[str] = (),
) -> ParsedWebhookTarget:
    """异步线程池执行 Webhook URL 解析与 SSRF DNS 校验，防止阻塞事件循环。"""
    return await asyncio.to_thread(
        parse_and_validate_webhook_url,
        raw_url,
        allow_private_networks=allow_private_networks,
        allowed_hosts=allowed_hosts,
    )


def validate_public_base_url(raw: str | None) -> str | None:
    """严格校验外链前端基址，防止 Markdown/链接注入与 Open Redirect。"""
    if not raw or not isinstance(raw, str):
        return None
    cleaned = raw.strip().rstrip("/")
    if not cleaned:
        return None
    forbidden_chars = (" ", "\t", "\r", "\n", "(", ")", "[", "]", "<", ">", '"', "'")
    if any(ch in cleaned for ch in forbidden_chars):
        logger.warning("Ignoring invalid PUBLIC_BASE_URL containing forbidden characters")
        return None
    parts = urlsplit(cleaned)
    if (
        parts.scheme.lower() not in {"http", "https"}
        or not parts.hostname
        or parts.username is not None
        or parts.password is not None
        or parts.query
        or parts.fragment
    ):
        logger.warning("Ignoring invalid PUBLIC_BASE_URL format")
        return None
    return cleaned


def should_skip_notification(trigger: NotificationTrigger, summary: dict[str, Any]) -> bool:
    """当配置为 on=fail 且批次全通过时跳过发送。"""
    if trigger != "fail":
        return False
    status_val = str(summary.get("status") or "").lower()
    failed = int(summary.get("failed") or 0)
    return status_val == "completed" and failed == 0


def _build_spa_report_url(summary: dict[str, Any], public_base_url: str | None) -> str | None:
    safe_base = validate_public_base_url(public_base_url)
    project_id = summary.get("project_id")
    run_id = summary.get("run_id")
    if safe_base and project_id is not None and run_id is not None:
        return f"{safe_base}/projects/{int(project_id)}/runs/{int(run_id)}"
    return None


def _status_meta(summary: dict[str, Any]) -> tuple[str, str, str]:
    status_val = str(summary.get("status") or "").lower()
    failed = int(summary.get("failed") or 0)
    if status_val == "completed" and failed == 0:
        return "通过", "green", "info"
    if status_val in {"failed", "timed_out", "interrupted"} or failed > 0:
        return "存在失败", "red", "warning"
    return status_val or "未知", "orange", "comment"


def build_notification_payload(
    channel: NotificationChannel,
    summary: dict[str, Any],
    *,
    public_base_url: str | None = None,
) -> dict[str, Any]:
    """按通道构造脱敏通知载荷（generic 100% 保持原字典不变）。"""
    if channel == "generic":
        return dict(summary)

    status_label, feishu_color, wecom_color = _status_meta(summary)
    run_id = summary.get("run_id", "-")
    suite_name = str(summary.get("suite_name") or f"Suite #{summary.get('suite_id', '-')}")
    env_name = str(summary.get("env_name") or f"Env #{summary.get('env_id', '-')}")
    total = int(summary.get("total") or 0)
    passed = int(summary.get("passed") or 0)
    failed = int(summary.get("failed") or 0)
    skipped = int(summary.get("skipped") or 0)
    pass_rate = summary.get("pass_rate", 0.0)
    duration_ms = int(summary.get("duration_ms") or 0)
    top_failed: list[str] = [
        str(name)[:80] for name in (summary.get("top_failed_cases") or [])[:3] if str(name).strip()
    ]
    report_url = _build_spa_report_url(summary, public_base_url)

    title = f"ApiPilot 回归报告：{status_label}（Run #{run_id}）"
    lines = [
        f"测试集：{suite_name}",
        f"环境：{env_name}",
        f"结果：通过 {passed} / 失败 {failed} / 跳过 {skipped} / "
        f"总计 {total}（通过率 {pass_rate}%）",
        f"耗时：{duration_ms} ms",
    ]
    if top_failed:
        lines.append("Top 失败用例：" + "；".join(top_failed))

    if channel == "feishu":
        elements: list[dict[str, Any]] = [
            {
                "tag": "div",
                "text": {
                    "tag": "lark_md",
                    "content": "\n".join(lines),
                },
            }
        ]
        if report_url:
            elements.append(
                {
                    "tag": "action",
                    "actions": [
                        {
                            "tag": "button",
                            "text": {"tag": "plain_text", "content": "查看执行报告"},
                            "type": "primary",
                            "url": report_url,
                        }
                    ],
                }
            )
        return {
            "msg_type": "interactive",
            "card": {
                "header": {
                    "template": feishu_color,
                    "title": {"tag": "plain_text", "content": title},
                },
                "elements": elements,
            },
        }

    if channel == "dingtalk":
        md_lines = [f"### {title}", *[f"- {item}" for item in lines]]
        if report_url:
            md_lines.append(f"- [点击查看 ApiPilot 执行报告]({report_url})")
        return {
            "msgtype": "markdown",
            "markdown": {
                "title": title,
                "text": "\n".join(md_lines),
            },
        }

    # wecom
    wecom_lines = [
        f'### ApiPilot 回归报告：<font color="{wecom_color}">'
        f"{status_label}</font>（Run #{run_id}）",
        *[f"> {item}" for item in lines],
    ]
    if report_url:
        wecom_lines.append(f"> [点击查看执行报告]({report_url})")
    return {
        "msgtype": "markdown",
        "markdown": {
            "content": "\n".join(wecom_lines),
        },
    }


def evaluate_provider_response(
    channel: NotificationChannel,
    status_code: int,
    body_bytes: bytes,
) -> tuple[bool, str | None, str | None]:
    """解析上游 Webhook 响应（识别飞书/钉钉/企微 HTTP 200 业务错误码），不泄露原始正文。"""
    if status_code >= 400:
        return False, str(status_code), f"目标服务返回 HTTP {status_code}"
    if channel == "generic":
        return True, None, None
    if not body_bytes:
        return True, None, None
    try:
        data = json.loads(body_bytes.decode("utf-8", errors="ignore"))
    except ValueError:
        return True, None, None
    if not isinstance(data, dict):
        return True, None, None

    if channel == "feishu":
        raw_code = data.get("code", data.get("StatusCode", 0))
        if str(raw_code) != "0":
            return False, str(raw_code), f"飞书机器人返回业务错误码 {raw_code}"
        return True, "0", None

    # dingtalk / wecom
    raw_errcode = data.get("errcode", 0)
    if str(raw_errcode) != "0":
        label = "钉钉" if channel == "dingtalk" else "企业微信"
        return False, str(raw_errcode), f"{label}机器人返回业务错误码 {raw_errcode}"
    return True, "0", None


__all__ = [
    "NotificationChannel",
    "NotificationTrigger",
    "ParsedWebhookTarget",
    "build_notification_payload",
    "evaluate_provider_response",
    "parse_and_validate_webhook_url",
    "should_skip_notification",
    "validate_public_base_url",
]
