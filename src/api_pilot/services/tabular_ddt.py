"""CSV / Excel (.xlsx) / YAML 表格化 DDT 导入导出工具（含防 Zip Bomb 与公式注入转义）。"""

from __future__ import annotations

import csv
import io
import re
from pathlib import Path
from typing import Any, Literal

import yaml
from openpyxl import Workbook, load_workbook

MAX_DDT_ROWS = 2000
MAX_DDT_COLS = 100
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_SAFE_FILENAME_RE = re.compile(r"[^a-zA-Z0-9._-]+")


class TabularDdtError(ValueError):
    """表格化 DDT 文件解析、格式校验或尺寸超限错误。"""


def normalize_ddt_target_filename(raw_name: str) -> str:
    """将上传的 .csv/.xlsx/.yaml 文件名归一化为合法的 data/*.yaml 目标文件名。"""
    base = Path(raw_name or "dataset.yaml").name
    stem = Path(base).stem
    clean_stem = _SAFE_FILENAME_RE.sub("_", stem).strip("._-") or "dataset"
    clean_stem = clean_stem[:64]
    return f"{clean_stem}.yaml"


def escape_spreadsheet_formula(value: Any) -> Any:
    """防 CSV/Excel 公式注入：对以 = + - @ \\t \\r 开头的字符串前置单引号。"""
    if isinstance(value, str) and value and value[0] in _FORMULA_PREFIXES:
        return f"'{value}"
    return value


def _decode_text_bytes(raw_bytes: bytes) -> str:
    """依次尝试 UTF-8-SIG / UTF-8 / GB18030(GBK) 解码 CSV/YAML 文本。"""
    for encoding in ("utf-8-sig", "utf-8", "gb18030"):
        try:
            return raw_bytes.decode(encoding)
        except UnicodeDecodeError:
            continue
    raise TabularDdtError("无法识别文件编码，请使用 UTF-8 或 GBK/GB18030 保存")


def _coerce_cell_scalar(raw: Any) -> Any:
    """规范化表格单元格值为可 JSON/YAML 序列化的标量。"""
    if raw is None:
        return ""
    if isinstance(raw, (bool, int, float, str)):
        return raw
    return str(raw)


def _rows_from_headers_and_body(
    headers: list[Any],
    body_rows: list[list[Any]],
) -> list[dict[str, Any]]:
    clean_headers: list[str] = []
    seen: set[str] = set()
    for idx, h in enumerate(headers):
        col = str(h).strip() if h is not None else ""
        if not col:
            col = f"col_{idx + 1}"
        if col in seen:
            col = f"{col}_{idx + 1}"
        seen.add(col)
        clean_headers.append(col)

    if not clean_headers:
        raise TabularDdtError("表格首行表头为空")
    if len(clean_headers) > MAX_DDT_COLS:
        raise TabularDdtError(f"表格列数超出上限 ({MAX_DDT_COLS})")

    parsed: list[dict[str, Any]] = []
    for raw_row in body_rows:
        if not raw_row or all(c is None or str(c).strip() == "" for c in raw_row):
            continue
        if len(parsed) >= MAX_DDT_ROWS:
            raise TabularDdtError(f"表格数据行数超出上限 ({MAX_DDT_ROWS})")
        item: dict[str, Any] = {}
        for col_idx, col_name in enumerate(clean_headers):
            val = raw_row[col_idx] if col_idx < len(raw_row) else ""
            item[col_name] = _coerce_cell_scalar(val)
        parsed.append(item)

    if not parsed:
        raise TabularDdtError("未检测到有效数据行")
    return parsed


def parse_tabular_ddt_bytes(
    raw_bytes: bytes,
    filename: str,
    *,
    sheet_name: str | None = None,
) -> list[dict[str, Any]]:
    """解析上传的 .csv / .xlsx / .yaml(.yml) DDT 数据文件为标准字典列表。"""
    if not raw_bytes:
        raise TabularDdtError("上传文件为空")
    ext = Path(filename or "").suffix.lower()

    if ext == ".csv":
        text = _decode_text_bytes(raw_bytes)
        reader = csv.reader(io.StringIO(text))
        all_rows = list(reader)
        if not all_rows:
            raise TabularDdtError("CSV 文件为空")
        return _rows_from_headers_and_body(all_rows[0], all_rows[1:])

    if ext == ".xlsx":
        try:
            wb = load_workbook(io.BytesIO(raw_bytes), read_only=True, data_only=True)
        except Exception as exc:
            raise TabularDdtError("无效的 Excel (.xlsx) 文件") from exc
        try:
            if sheet_name:
                if sheet_name not in wb.sheetnames:
                    raise TabularDdtError(f"未找到指定工作表: {sheet_name}")
                ws = wb[sheet_name]
            else:
                ws = wb.active
            if ws is None:
                raise TabularDdtError("Excel 工作簿为空")

            headers: list[Any] | None = None
            body_rows: list[list[Any]] = []
            for row_idx, row in enumerate(ws.iter_rows(values_only=True)):
                if row_idx == 0:
                    headers = list(row[: MAX_DDT_COLS + 1])
                    if len(headers) > MAX_DDT_COLS:
                        raise TabularDdtError(f"表格列数超出上限 ({MAX_DDT_COLS})")
                    continue
                if len(body_rows) >= MAX_DDT_ROWS + 50:
                    raise TabularDdtError(f"表格数据行数超出上限 ({MAX_DDT_ROWS})")
                body_rows.append(list(row[: len(headers or [])]))
            if headers is None:
                raise TabularDdtError("Excel 工作表为空")
            return _rows_from_headers_and_body(headers, body_rows)
        finally:
            wb.close()

    if ext in {".yaml", ".yml"}:
        text = _decode_text_bytes(raw_bytes)
        try:
            loaded = yaml.safe_load(text)
        except yaml.YAMLError as exc:
            raise TabularDdtError("YAML 解析失败") from exc
        if not isinstance(loaded, list):
            raise TabularDdtError("YAML DDT 文件根节点必须是数组")
        if len(loaded) > MAX_DDT_ROWS:
            raise TabularDdtError(f"数据行数超出上限 ({MAX_DDT_ROWS})")
        rows: list[dict[str, Any]] = []
        for idx, item in enumerate(loaded):
            if not isinstance(item, dict):
                raise TabularDdtError(f"YAML 第 {idx + 1} 行必须是对象")
            if len(item) > MAX_DDT_COLS:
                raise TabularDdtError(f"YAML 第 {idx + 1} 行列数超出上限 ({MAX_DDT_COLS})")
            rows.append(dict(item))
        if not rows:
            raise TabularDdtError("YAML DDT 文件未包含数据行")
        return rows

    raise TabularDdtError("仅支持 .csv、.xlsx、.yaml 或 .yml 格式")


def _collect_columns(rows: list[dict[str, Any]]) -> list[str]:
    cols: list[str] = []
    seen: set[str] = set()
    for row in rows:
        for key in row.keys():
            k = str(key)
            if k not in seen:
                seen.add(k)
                cols.append(k)
    return cols


def export_ddt_rows(
    rows: list[dict[str, Any]],
    *,
    fmt: Literal["yaml", "csv", "xlsx"] = "yaml",
    base_name: str = "dataset",
) -> tuple[bytes, str, str]:
    """将 DDT 行列表导出为指定格式字节流，返回 (content_bytes, media_type, download_name)。"""
    stem = Path(base_name).stem or "dataset"
    if fmt == "yaml":
        text = yaml.safe_dump(rows, allow_unicode=True, sort_keys=False)
        return text.encode("utf-8"), "text/yaml; charset=utf-8", f"{stem}.yaml"

    columns = _collect_columns(rows)
    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow([escape_spreadsheet_formula(c) for c in columns])
        for row in rows:
            writer.writerow([escape_spreadsheet_formula(row.get(c, "")) for c in columns])
        return (
            buf.getvalue().encode("utf-8-sig"),
            "text/csv; charset=utf-8",
            f"{stem}.csv",
        )

    if fmt == "xlsx":
        wb = Workbook()
        ws = wb.active
        assert ws is not None
        ws.title = "ddt_data"
        ws.append([escape_spreadsheet_formula(c) for c in columns])
        for row in rows:
            out_row: list[Any] = []
            for c in columns:
                val = row.get(c, "")
                if isinstance(val, (dict, list)):
                    import json

                    val = json.dumps(val, ensure_ascii=False)
                out_row.append(escape_spreadsheet_formula(val))
            ws.append(out_row)
        stream = io.BytesIO()
        wb.save(stream)
        return (
            stream.getvalue(),
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            f"{stem}.xlsx",
        )

    raise TabularDdtError(f"Unsupported export format: {fmt}")
