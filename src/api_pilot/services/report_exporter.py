"""JUnit XML and standalone offline HTML test report exporters."""

from __future__ import annotations

import html
import json
import xml.etree.ElementTree as ET
from collections.abc import Sequence
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from api_pilot.models import CaseResult, TestRun

_HTML_CSS = """\
  :root {
    --bg: #f8fafc; --card: #ffffff; --border: #e2e8f0;
    --text: #0f172a; --muted: #64748b;
    --pass-bg: #dcfce7; --pass-fg: #166534;
    --fail-bg: #fee2e2; --fail-fg: #991b1b;
    --err-bg: #fef3c7; --err-fg: #92400e;
    --accent: #2563eb;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; background: var(--bg); color: var(--text); line-height: 1.5;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  }
  .container { max-width: 1180px; margin: 0 auto; padding: 24px 16px 48px; }
  .header {
    background: var(--card); border: 1px solid var(--border);
    border-radius: 12px; padding: 20px; margin-bottom: 16px;
  }
  .header h1 { margin: 0 0 8px; font-size: 20px; }
  .meta { display: flex; flex-wrap: wrap; gap: 16px; color: var(--muted); font-size: 13px; }
  .kpis {
    display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
    gap: 12px; margin-top: 16px;
  }
  .kpi { background: #f1f5f9; border-radius: 8px; padding: 12px 14px; }
  .kpi-label { font-size: 12px; color: var(--muted); }
  .kpi-val { font-size: 22px; font-weight: 700; margin-top: 2px; }
  .progress-wrap {
    height: 8px; background: #e2e8f0; border-radius: 999px;
    overflow: hidden; margin-top: 14px;
  }
  .toolbar {
    display: flex; flex-wrap: wrap; gap: 10px;
    align-items: center; justify-content: space-between; margin: 16px 0;
  }
  .filter-group { display: flex; gap: 8px; flex-wrap: wrap; }
  .btn {
    border: 1px solid var(--border); background: var(--card); color: var(--text);
    padding: 6px 12px; border-radius: 6px; cursor: pointer; font-size: 13px;
  }
  .btn.active { background: var(--accent); color: #fff; border-color: var(--accent); }
  .search {
    border: 1px solid var(--border); border-radius: 6px;
    padding: 6px 10px; font-size: 13px; min-width: 240px;
  }
  .case-card {
    background: var(--card); border: 1px solid var(--border);
    border-radius: 10px; margin-bottom: 10px; overflow: hidden;
  }
  .case-summary {
    display: flex; align-items: center; gap: 10px;
    padding: 12px 16px; cursor: pointer; list-style: none;
  }
  .case-summary::-webkit-details-marker { display: none; }
  .case-title { font-weight: 600; flex: 1; min-width: 180px; }
  .case-endpoint {
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 12px; color: var(--muted);
  }
  .case-dur { font-size: 12px; color: var(--muted); white-space: nowrap; }
  .case-body { padding: 0 16px 16px; border-top: 1px solid var(--border); }
  .badge {
    display: inline-block; padding: 2px 8px; border-radius: 999px;
    font-size: 11px; font-weight: 700;
  }
  .badge-pass { background: var(--pass-bg); color: var(--pass-fg); }
  .badge-fail { background: var(--fail-bg); color: var(--fail-fg); }
  .badge-err { background: var(--err-bg); color: var(--err-fg); }
  .badge-skip { background: #e2e8f0; color: #475569; }
  .err-banner {
    margin-top: 12px; padding: 10px 12px; border-radius: 8px;
    background: var(--fail-bg); color: var(--fail-fg); font-size: 13px;
  }
  .diag-box {
    margin-top: 12px; padding: 12px; border-radius: 8px;
    background: #eff6ff; border: 1px solid #bfdbfe; font-size: 13px;
  }
  .diag-box pre {
    margin: 6px 0 0; white-space: pre-wrap; word-break: break-word;
    font-family: ui-monospace, monospace; font-size: 12px;
  }
  .sub-table { width: 100%; border-collapse: collapse; font-size: 12px; margin-top: 6px; }
  .sub-table th, .sub-table td {
    border: 1px solid var(--border); padding: 6px 8px; text-align: left;
    vertical-align: top; word-break: break-word;
  }
  .sub-table th { background: #f8fafc; }
  .io-grid {
    display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
    gap: 12px; margin-top: 12px;
  }
  .code-box {
    background: #0f172a; color: #e2e8f0; padding: 12px; border-radius: 8px;
    overflow-x: auto; font-size: 12px; max-height: 320px;
  }
  .muted { color: var(--muted); font-size: 13px; }
  .insight-grid {
    display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
    gap: 12px; margin-top: 14px;
  }
  .insight-card {
    background: #f8fafc; border: 1px solid var(--border);
    border-radius: 10px; padding: 12px 14px;
  }
  .insight-title { font-size: 13px; font-weight: 700; margin-bottom: 8px; color: #1e293b; }
  .pill-row { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 6px; }
  .pill {
    display: inline-block; padding: 2px 8px; border-radius: 6px;
    font-size: 11px; background: #e2e8f0; color: #334155;
  }
  .pill-reg { background: var(--fail-bg); color: var(--fail-fg); }
  .pill-fix { background: var(--pass-bg); color: var(--pass-fg); }
  .pill-keep { background: var(--err-bg); color: var(--err-fg); }
  h4 { margin: 12px 0 6px; font-size: 13px; color: #334155; }"""

_HTML_SCRIPT = """\
  let activeStatus = 'all';
  let activeKeyword = '';
  function applyFilters() {
    const cards = document.querySelectorAll('.case-card');
    cards.forEach((el) => {
      const st = el.getAttribute('data-status') || '';
      const text = el.getAttribute('data-search') || '';
      const statusOk =
        activeStatus === 'all' ||
        (activeStatus === 'failed'
          ? (st === 'failed' || st === 'error')
          : st === activeStatus);
      const kwOk = !activeKeyword || text.includes(activeKeyword);
      el.style.display = (statusOk && kwOk) ? '' : 'none';
    });
  }
  function filterCases(status, btn) {
    activeStatus = status;
    document.querySelectorAll('.filter-group .btn').forEach((b) => b.classList.remove('active'));
    btn.classList.add('active');
    applyFilters();
  }
  function searchCases(val) {
    activeKeyword = (val || '').trim().toLowerCase();
    applyFilters();
  }"""


def build_report_payload_from_run(
    test_run: TestRun,
    *,
    suite_name: str | None = None,
    env_name: str | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Convert an ORM TestRun (with loaded case_results) into report summary and case list."""
    ordered_results = sorted(test_run.case_results, key=lambda item: item.id)
    summary: dict[str, Any] = {
        "run_id": test_run.id,
        "suite_id": test_run.suite_id,
        "suite_name": suite_name or f"Suite #{test_run.suite_id}",
        "env_id": test_run.env_id,
        "env_name": env_name or (f"Env #{test_run.env_id}" if test_run.env_id else "-"),
        "status": test_run.status,
        "total": test_run.total,
        "passed": test_run.passed,
        "failed": test_run.failed,
        "skipped": test_run.skipped,
        "duration_ms": test_run.duration_ms,
        "started_at": test_run.started_at.isoformat() if test_run.started_at else None,
        "finished_at": test_run.finished_at.isoformat() if test_run.finished_at else None,
    }
    cases: list[dict[str, Any]] = [
        _serialize_case_result_for_report(item) for item in ordered_results
    ]
    return summary, cases


def _serialize_case_result_for_report(item: CaseResult) -> dict[str, Any]:
    return {
        "id": item.id,
        "case_id": item.case_id,
        "case_name": item.case_name,
        "status": item.status,
        "duration_ms": item.duration_ms,
        "actual_request": dict(item.actual_request or {}),
        "actual_response": dict(item.actual_response or {}),
        "assertion_results": list(item.assertion_results or []),
        "coverage_points": list(getattr(item, "coverage_points", []) or []),
        "attempts": int(getattr(item, "attempts", 1) or 1),
        "dataset_row_index": getattr(item, "dataset_row_index", None),
        "error_msg": item.error_msg,
        "ai_diagnosis": item.ai_diagnosis,
    }


def _case_diff_key(item: dict[str, Any]) -> tuple[Any, ...]:
    """生成用于两次运行对比的稳定用例键（优先 case_id + 数据驱动行号）。"""
    case_id = item.get("case_id")
    row_idx = item.get("dataset_row_index")
    if case_id is not None:
        return ("id", int(case_id), row_idx)
    return ("name", str(item.get("case_name") or ""), row_idx)


def compute_run_regression_diff(
    current_cases: Sequence[dict[str, Any]],
    previous_cases: Sequence[dict[str, Any]],
    *,
    current_run_id: int = 0,
    base_run_id: int | None = None,
    current_duration_ms: int = 0,
    previous_duration_ms: int = 0,
) -> dict[str, Any]:
    """对比当前运行与基准运行间用例的回归、修复、持续失败与新增状态变化。"""
    if base_run_id is None:
        return {
            "current_run_id": current_run_id,
            "base_run_id": None,
            "duration_delta_ms": 0,
            "regressed_count": 0,
            "fixed_count": 0,
            "persistent_failure_count": 0,
            "new_case_count": 0,
            "regressed": [],
            "fixed": [],
            "persistent_failures": [],
            "new_cases": [],
        }

    prev_map = {_case_diff_key(item): item for item in previous_cases}
    regressed: list[dict[str, Any]] = []
    fixed: list[dict[str, Any]] = []
    persistent_failures: list[dict[str, Any]] = []
    new_cases: list[dict[str, Any]] = []

    fail_statuses = {"failed", "error"}
    for curr in current_cases:
        key = _case_diff_key(curr)
        curr_status = str(curr.get("status") or "error")
        prev = prev_map.get(key)
        entry = {
            "case_id": curr.get("case_id"),
            "case_name": str(curr.get("case_name") or ""),
            "dataset_row_index": curr.get("dataset_row_index"),
            "previous_status": str(prev.get("status")) if prev is not None else None,
            "current_status": curr_status,
        }
        if prev is None:
            new_cases.append(entry)
            continue
        prev_status = str(prev.get("status") or "error")
        if prev_status == "passed" and curr_status in fail_statuses:
            regressed.append(entry)
        elif prev_status in fail_statuses and curr_status == "passed":
            fixed.append(entry)
        elif prev_status in fail_statuses and curr_status in fail_statuses:
            persistent_failures.append(entry)

    return {
        "current_run_id": current_run_id,
        "base_run_id": base_run_id,
        "duration_delta_ms": int(current_duration_ms) - int(previous_duration_ms),
        "regressed_count": len(regressed),
        "fixed_count": len(fixed),
        "persistent_failure_count": len(persistent_failures),
        "new_case_count": len(new_cases),
        "regressed": regressed,
        "fixed": fixed,
        "persistent_failures": persistent_failures,
        "new_cases": new_cases,
    }


def build_run_comparison(
    db: Session,
    test_run: TestRun,
    *,
    base_run_id: int | None = None,
) -> dict[str, Any]:
    """查询同测试集的历史基准运行并计算回归差异。"""
    if base_run_id is not None:
        base_run = db.scalar(
            select(TestRun)
            .options(selectinload(TestRun.case_results))
            .where(TestRun.id == base_run_id, TestRun.suite_id == test_run.suite_id)
        )
        if base_run is None:
            raise ValueError(
                f"Base test run {base_run_id} not found for suite {test_run.suite_id}"
            )
    else:
        base_run = db.scalar(
            select(TestRun)
            .options(selectinload(TestRun.case_results))
            .where(
                TestRun.suite_id == test_run.suite_id,
                TestRun.id < test_run.id,
                TestRun.status.in_(("completed", "failed", "timed_out", "interrupted")),
            )
            .order_by(TestRun.id.desc())
        )

    curr_cases = [
        _serialize_case_result_for_report(item)
        for item in sorted(test_run.case_results, key=lambda r: r.id)
    ]
    if base_run is None:
        return compute_run_regression_diff(
            curr_cases,
            [],
            current_run_id=test_run.id,
            base_run_id=None,
        )

    prev_cases = [
        _serialize_case_result_for_report(item)
        for item in sorted(base_run.case_results, key=lambda r: r.id)
    ]
    return compute_run_regression_diff(
        curr_cases,
        prev_cases,
        current_run_id=test_run.id,
        base_run_id=base_run.id,
        current_duration_ms=int(test_run.duration_ms or 0),
        previous_duration_ms=int(base_run.duration_ms or 0),
    )


def _format_failure_details(case_item: dict[str, Any]) -> str:
    lines: list[str] = []
    if case_item.get("error_msg"):
        lines.append(f"Error: {case_item['error_msg']}")

    actual_req = case_item.get("actual_request") or {}
    if isinstance(actual_req, dict) and actual_req.get("method") and actual_req.get("url"):
        lines.append(f"Request: {actual_req['method']} {actual_req['url']}")

    actual_resp = case_item.get("actual_response") or {}
    if isinstance(actual_resp, dict) and "status_code" in actual_resp:
        lines.append(f"Response Status: {actual_resp['status_code']}")

    failed_assertions = [
        a
        for a in (case_item.get("assertion_results") or [])
        if isinstance(a, dict) and not a.get("passed")
    ]
    if failed_assertions:
        lines.append("Failed Assertions:")
        for assertion in failed_assertions:
            lines.append(
                f"  - [{assertion.get('type')}] target={assertion.get('target', '')!r} "
                f"expected={assertion.get('expected')!r} actual={assertion.get('actual')!r}: "
                f"{assertion.get('error') or ''}"
            )

    if case_item.get("ai_diagnosis"):
        lines.append(f"AI Diagnosis:\n{case_item['ai_diagnosis']}")

    return "\n".join(lines)


def _sanitize_xml_text(value: str) -> str:
    """Strip XML 1.0 illegal chars while keeping tab/LF/CR and supplementary planes."""
    return "".join(
        ch
        for ch in value
        if ch in {"\t", "\n", "\r"}
        or (0x20 <= ord(ch) <= 0xD7FF)
        or (0xE000 <= ord(ch) <= 0xFFFD)
        or (0x10000 <= ord(ch) <= 0x10FFFF)
    )


def export_run_junit_xml(
    run_summary: dict[str, Any],
    case_results: Sequence[dict[str, Any]],
) -> str:
    """Render a JUnit-compatible XML test report string (4-state with XML 1.0 sanitization)."""
    total_count = len(case_results)
    error_count = sum(1 for item in case_results if item.get("status") == "error")
    failure_count = sum(1 for item in case_results if item.get("status") == "failed")
    skipped_count = sum(1 for item in case_results if item.get("status") == "skipped")
    duration_s = max(0.0, float(run_summary.get("duration_ms", 0)) / 1000.0)
    default_name = f"ApiPilot Run #{run_summary.get('run_id', '')}"
    suite_name = _sanitize_xml_text(str(run_summary.get("suite_name") or default_name))

    root = ET.Element("testsuites")
    testsuite_attrs: dict[str, str] = {
        "name": suite_name,
        "tests": str(total_count),
        "failures": str(failure_count),
        "errors": str(error_count),
        "skipped": str(skipped_count),
        "time": f"{duration_s:.3f}",
    }
    started_at = run_summary.get("started_at")
    if isinstance(started_at, str) and started_at:
        testsuite_attrs["timestamp"] = _sanitize_xml_text(started_at)

    testsuite = ET.SubElement(root, "testsuite", testsuite_attrs)

    for idx, item in enumerate(case_results, start=1):
        case_name = _sanitize_xml_text(str(item.get("case_name") or f"Case #{idx}"))
        case_time = max(0.0, float(item.get("duration_ms", 0)) / 1000.0)
        actual_req = item.get("actual_request") or {}
        req_method = (
            str(actual_req.get("method", "HTTP")) if isinstance(actual_req, dict) else "HTTP"
        )
        req_path = str(actual_req.get("path", "")) if isinstance(actual_req, dict) else ""
        classname = _sanitize_xml_text(f"ApiPilot.{req_method} {req_path}".strip())

        tc_attrs: dict[str, str] = {
            "classname": classname,
            "name": case_name,
            "time": f"{case_time:.3f}",
        }
        attempts = int(item.get("attempts") or 1)
        if attempts > 1:
            tc_attrs["attempts"] = str(attempts)

        testcase = ET.SubElement(testsuite, "testcase", tc_attrs)
        status_val = str(item.get("status", "error"))
        if status_val == "failed":
            fail_el = ET.SubElement(
                testcase,
                "failure",
                {
                    "type": "AssertionFailure",
                    "message": _sanitize_xml_text(
                        str(item.get("error_msg") or "Test assertion failed")[:500]
                    ),
                },
            )
            fail_el.text = _sanitize_xml_text(_format_failure_details(item))
        elif status_val == "error":
            err_el = ET.SubElement(
                testcase,
                "error",
                {
                    "type": "ExecutionError",
                    "message": _sanitize_xml_text(
                        str(item.get("error_msg") or "HTTP execution error")[:500]
                    ),
                },
            )
            err_el.text = _sanitize_xml_text(_format_failure_details(item))
        elif status_val == "skipped":
            ET.SubElement(
                testcase,
                "skipped",
                {
                    "message": _sanitize_xml_text(
                        str(item.get("error_msg") or "Skipped")[:500]
                    ),
                },
            )

    xml_str = ET.tostring(root, encoding="unicode", xml_declaration=True)
    return xml_str + "\n"


def _render_assertion_rows(assertions: Sequence[Any]) -> str:
    rows: list[str] = []
    for a in assertions:
        if not isinstance(a, dict):
            continue
        a_ok = bool(a.get("passed"))
        a_cls = "badge-pass" if a_ok else "badge-fail"
        a_label = "PASS" if a_ok else "FAIL"
        exp_json = html.escape(json.dumps(a.get("expected"), ensure_ascii=False))
        act_json = html.escape(json.dumps(a.get("actual"), ensure_ascii=False))
        rows.append(
            "<tr>"
            f"<td><code>{html.escape(str(a.get('type', '')))}</code></td>"
            f"<td><code>{html.escape(str(a.get('target', '') or '-'))}</code></td>"
            f"<td><code>{exp_json}</code></td>"
            f"<td><code>{act_json}</code></td>"
            f"<td><span class='badge {a_cls}'>{a_label}</span></td>"
            f"<td>{html.escape(str(a.get('error') or '-'))}</td>"
            "</tr>"
        )
    if not rows:
        return "<p class='muted'>暂无断言明细记录。</p>"
    return (
        "<table class='sub-table'><thead><tr>"
        "<th>断言类型</th><th>目标路径</th><th>预期值</th>"
        "<th>实际值</th><th>结果</th><th>错误信息</th>"
        "</tr></thead><tbody>" + "".join(rows) + "</tbody></table>"
    )


def _render_coverage_card(coverage_summary: dict[str, Any] | None) -> str:
    """渲染项目七态契约覆盖率汇总卡片。"""
    if not coverage_summary:
        return ""
    total_points = int(coverage_summary.get("total_points", 0) or 0)
    covered_points = int(coverage_summary.get("covered_points", 0) or 0)
    design_rate = round(float(coverage_summary.get("design_coverage_rate", 0.0) or 0.0) * 100, 1)
    verified_rate = round(
        float(coverage_summary.get("verified_pass_rate", 0.0) or 0.0) * 100, 1
    )
    run_hit = int(coverage_summary.get("run_hit_points", 0) or 0)
    return (
        "<div class='insight-card'>"
        "<div class='insight-title'>接口覆盖率与七态契约达成度</div>"
        "<div class='meta'>"
        f"<span>契约总覆盖点: <strong>{total_points}</strong></span>"
        f"<span>已设计覆盖: <strong>{covered_points}</strong> ({design_rate}%)</span>"
        f"<span>实测通过率: <strong>{verified_rate}%</strong></span>"
        f"<span>本轮命中点数: <strong>{run_hit}</strong></span>"
        "</div>"
        "</div>"
    )


def _render_regression_card(regression_diff: dict[str, Any] | None) -> str:
    """渲染相对上一终态批次的历史回归差异对比卡片。"""
    if not regression_diff:
        return ""
    base_id = regression_diff.get("base_run_id")
    if base_id is None:
        return (
            "<div class='insight-card'>"
            "<div class='insight-title'>历史回归对比</div>"
            "<div class='muted'>当前为首次记录或暂无可对比的历史终态运行批次。</div>"
            "</div>"
        )
    delta_ms = int(regression_diff.get("duration_delta_ms", 0) or 0)
    delta_sign = "+" if delta_ms > 0 else ""
    reg_cnt = int(regression_diff.get("regressed_count", 0) or 0)
    fix_cnt = int(regression_diff.get("fixed_count", 0) or 0)
    keep_cnt = int(regression_diff.get("persistent_failure_count", 0) or 0)
    new_cnt = int(regression_diff.get("new_case_count", 0) or 0)

    pills: list[str] = []
    for item in list(regression_diff.get("regressed") or [])[:5]:
        name = html.escape(str(item.get("case_name") or ""))
        pills.append(f"<span class='pill pill-reg'>回归失败: {name}</span>")
    for item in list(regression_diff.get("fixed") or [])[:5]:
        name = html.escape(str(item.get("case_name") or ""))
        pills.append(f"<span class='pill pill-fix'>已修复: {name}</span>")
    for item in list(regression_diff.get("persistent_failures") or [])[:3]:
        name = html.escape(str(item.get("case_name") or ""))
        pills.append(f"<span class='pill pill-keep'>持续失败: {name}</span>")

    pills_html = f"<div class='pill-row'>{''.join(pills)}</div>" if pills else ""
    return (
        "<div class='insight-card'>"
        f"<div class='insight-title'>历史回归对比（基准 Run #{html.escape(str(base_id))}）</div>"
        "<div class='meta'>"
        f"<span>新增回归失败: <strong>{reg_cnt}</strong></span>"
        f"<span>已修复: <strong>{fix_cnt}</strong></span>"
        f"<span>持续失败: <strong>{keep_cnt}</strong></span>"
        f"<span>新增用例: <strong>{new_cnt}</strong></span>"
        f"<span>耗时变化: <strong>{delta_sign}{delta_ms} ms</strong></span>"
        "</div>"
        f"{pills_html}"
        "</div>"
    )


def export_run_html_report(
    run_summary: dict[str, Any],
    case_results: Sequence[dict[str, Any]],
    *,
    coverage_summary: dict[str, Any] | None = None,
    regression_diff: dict[str, Any] | None = None,
) -> str:
    """Render a zero-dependency standalone HTML5 test report with XSS escaping."""
    total = int(run_summary.get("total", len(case_results)))
    passed = int(
        run_summary.get(
            "passed",
            sum(1 for item in case_results if item.get("status") == "passed"),
        )
    )
    skipped = int(
        run_summary.get(
            "skipped",
            sum(1 for item in case_results if item.get("status") == "skipped"),
        )
    )
    failed = int(
        run_summary.get(
            "failed",
            sum(1 for item in case_results if item.get("status") in {"failed", "error"}),
        )
    )
    pass_rate = round((passed / total) * 100, 1) if total > 0 else 0.0
    duration_ms = int(run_summary.get("duration_ms", 0))
    suite_name = html.escape(str(run_summary.get("suite_name") or "ApiPilot Suite"))
    env_name = html.escape(str(run_summary.get("env_name") or "-"))
    run_id_str = html.escape(str(run_summary.get("run_id") or "-"))
    status_str = html.escape(str(run_summary.get("status") or "completed"))
    started_str = html.escape(str(run_summary.get("started_at") or "-"))
    finished_str = html.escape(str(run_summary.get("finished_at") or "-"))
    generated_at = html.escape(datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    bar_color = "#16a34a" if failed == 0 else "#dc2626"

    case_cards_html: list[str] = []
    for idx, item in enumerate(case_results, start=1):
        status_val = str(item.get("status") or "error")
        badge_cls = (
            "badge-pass"
            if status_val == "passed"
            else (
                "badge-fail"
                if status_val == "failed"
                else ("badge-skip" if status_val == "skipped" else "badge-err")
            )
        )
        raw_name = str(item.get("case_name") or f"Case #{idx}")
        case_name = html.escape(raw_name)
        case_dur = int(item.get("duration_ms", 0))
        error_msg = html.escape(str(item.get("error_msg") or ""))
        actual_req = item.get("actual_request") or {}
        raw_method = str(actual_req.get("method", "")) if isinstance(actual_req, dict) else ""
        raw_path = str(actual_req.get("path", "")) if isinstance(actual_req, dict) else ""
        method_str = html.escape(raw_method)
        path_str = html.escape(raw_path)
        search_key = html.escape(f"{raw_name} {raw_path}".lower())

        assertions_table = _render_assertion_rows(item.get("assertion_results") or [])
        req_pretty = html.escape(
            json.dumps(item.get("actual_request") or {}, ensure_ascii=False, indent=2)
        )
        resp_pretty = html.escape(
            json.dumps(item.get("actual_response") or {}, ensure_ascii=False, indent=2)
        )

        diag_raw = item.get("ai_diagnosis")
        diag_block = (
            "<div class='diag-box'><strong>AI 根因诊断 (AI Root-Cause Diagnosis)</strong>"
            f"<pre>{html.escape(str(diag_raw))}</pre></div>"
            if diag_raw
            else ""
        )
        err_block = f"<div class='err-banner'>{error_msg}</div>" if error_msg else ""

        case_cards_html.append(
            f"<details class='case-card' data-status='{html.escape(status_val)}' "
            f"data-search='{search_key}'>"
            "<summary class='case-summary'>"
            f"<span class='badge {badge_cls}'>{html.escape(status_val.upper())}</span>"
            f"<span class='case-title'>{case_name}</span>"
            f"<span class='case-endpoint'>{method_str} {path_str}</span>"
            f"<span class='case-dur'>{case_dur} ms</span>"
            "</summary>"
            "<div class='case-body'>"
            f"{err_block}{diag_block}"
            "<h4>断言结果明细</h4>"
            f"{assertions_table}"
            "<div class='io-grid'>"
            f"<div><h4>实际请求报文</h4><pre class='code-box'>{req_pretty}</pre></div>"
            f"<div><h4>实际响应报文</h4><pre class='code-box'>{resp_pretty}</pre></div>"
            "</div>"
            "</div>"
            "</details>"
        )

    cards_markup = (
        "\n".join(case_cards_html)
        if case_cards_html
        else "<p class='muted'>暂无用例执行结果。</p>"
    )
    cov_card = _render_coverage_card(coverage_summary)
    reg_card = _render_regression_card(regression_diff)
    insights_block = (
        f'<div class="insight-grid">{cov_card}{reg_card}</div>'
        if (cov_card or reg_card)
        else ""
    )

    return (
        "<!DOCTYPE html>\n"
        '<html lang="zh-CN">\n'
        "<head>\n"
        '<meta charset="utf-8" />\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1.0" />\n'
        f"<title>ApiPilot 测试报告 · Run #{run_id_str}</title>\n"
        f"<style>\n{_HTML_CSS}\n"
        f"  .progress-bar {{ height: 100%; background: {bar_color}; width: {pass_rate}%; }}\n"
        "</style>\n"
        "</head>\n"
        "<body>\n"
        '  <div class="container">\n'
        '    <div class="header">\n'
        f"      <h1>ApiPilot 自动化测试报告 · {suite_name} (Run #{run_id_str})</h1>\n"
        '      <div class="meta">\n'
        f"        <span>执行状态: <strong>{status_str}</strong></span>\n"
        f"        <span>目标环境: <strong>{env_name}</strong></span>\n"
        f"        <span>开始时间: {started_str}</span>\n"
        f"        <span>结束时间: {finished_str}</span>\n"
        f"        <span>报告生成: {generated_at}</span>\n"
        "      </div>\n"
        '      <div class="kpis">\n'
        '        <div class="kpi"><div class="kpi-label">总用例数</div>'
        f'<div class="kpi-val">{total}</div></div>\n'
        '        <div class="kpi"><div class="kpi-label">通过</div>'
        f'<div class="kpi-val" style="color: var(--pass-fg)">{passed}</div></div>\n'
        '        <div class="kpi"><div class="kpi-label">失败 / 异常</div>'
        f'<div class="kpi-val" style="color: var(--fail-fg)">{failed}</div></div>\n'
        '        <div class="kpi"><div class="kpi-label">跳过</div>'
        f'<div class="kpi-val" style="color: var(--muted)">{skipped}</div></div>\n'
        '        <div class="kpi"><div class="kpi-label">通过率</div>'
        f'<div class="kpi-val">{pass_rate}%</div></div>\n'
        '        <div class="kpi"><div class="kpi-label">总耗时</div>'
        f'<div class="kpi-val">{duration_ms} ms</div></div>\n'
        "      </div>\n"
        '      <div class="progress-wrap"><div class="progress-bar"></div></div>\n'
        f"      {insights_block}\n"
        "    </div>\n"
        '    <div class="toolbar">\n'
        '      <div class="filter-group">\n'
        f'        <button class="btn active" onclick="filterCases(\'all\', this)">'
        f"全部 ({total})</button>\n"
        f'        <button class="btn" onclick="filterCases(\'failed\', this)">'
        f"失败 / 异常 ({failed})</button>\n"
        f'        <button class="btn" onclick="filterCases(\'skipped\', this)">'
        f"跳过 Skipped ({skipped})</button>\n"
        f'        <button class="btn" onclick="filterCases(\'passed\', this)">'
        f"通过 ({passed})</button>\n"
        "      </div>\n"
        '      <input class="search" type="search" '
        'placeholder="按用例名称或接口路径搜索..." '
        'oninput="searchCases(this.value)" />\n'
        "    </div>\n"
        f'    <div id="cases-list">\n{cards_markup}\n    </div>\n'
        "  </div>\n"
        f"<script>\n{_HTML_SCRIPT}\n</script>\n"
        "</body>\n"
        "</html>\n"
    )
