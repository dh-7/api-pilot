"""CSV / Excel (.xlsx) / YAML 表格化 DDT 导入导出工具（含防 Zip Bomb 与公式注入转义）。"""

from __future__ import annotations

import csv
import io
import re
import stat
import zipfile
from pathlib import Path
from typing import Any, Literal

import yaml
from openpyxl import Workbook, load_workbook

from api_pilot.core.security import safe_load_yaml_bounded

MAX_DDT_ROWS = 2000
MAX_DDT_COLS = 100
_MAX_CSV_ROW_COLS = 200
_MAX_CSV_CELL_CHARS = 32_768
_MAX_YAML_TEXT_CHARS = 4 * 1024 * 1024
_MAX_YAML_LINES = 50_000
_MAX_XLSX_ENTRIES = 100
_MAX_XLSX_SHARED_STRINGS_BYTES = 10 * 1024 * 1024
_MAX_XLSX_SINGLE_ENTRY_BYTES = 15 * 1024 * 1024
_MAX_XLSX_TOTAL_UNCOMPRESSED_BYTES = 30 * 1024 * 1024
_XLSX_READ_CHUNK_BYTES = 64 * 1024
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


def _validate_xlsx_zip_safety(raw_bytes: bytes) -> None:
    """在交给 openpyxl 之前流式核验 .xlsx ZIP 归档，阻断 Zip Bomb、路径穿越与符号链接。"""
    try:
        zf = zipfile.ZipFile(io.BytesIO(raw_bytes))
    except zipfile.BadZipFile as exc:
        raise TabularDdtError("无效的 Excel (.xlsx) 文件") from exc

    with zf:
        infos = zf.infolist()
        if not infos:
            raise TabularDdtError("无效的 Excel (.xlsx) 文件")
        if len(infos) > _MAX_XLSX_ENTRIES:
            raise TabularDdtError(f"Excel 归档条目数超出安全上限 ({_MAX_XLSX_ENTRIES})")

        total_bytes = 0
        for info in infos:
            name = info.filename.replace("\\", "/")
            if name.startswith("/") or ".." in name.split("/"):
                raise TabularDdtError("Excel 归档包含非法路径")
            mode = info.external_attr >> 16
            if stat.S_ISLNK(mode):
                raise TabularDdtError("Excel 归档不允许包含符号链接")
            if info.is_dir():
                continue

            entry_limit = (
                _MAX_XLSX_SHARED_STRINGS_BYTES
                if name.lower().endswith("sharedstrings.xml")
                else _MAX_XLSX_SINGLE_ENTRY_BYTES
            )
            entry_bytes = 0
            with zf.open(info, "r") as member_fp:
                while True:
                    chunk = member_fp.read(_XLSX_READ_CHUNK_BYTES)
                    if not chunk:
                        break
                    entry_bytes += len(chunk)
                    total_bytes += len(chunk)
                    if entry_bytes > entry_limit:
                        raise TabularDdtError("Excel 内部文件解压体积超出安全上限")
                    if total_bytes > _MAX_XLSX_TOTAL_UNCOMPRESSED_BYTES:
                        raise TabularDdtError("Excel 解压总体积超出安全上限（疑似 Zip Bomb）")


def _read_csv_rows_bounded(text: str) -> list[list[str]]:
    """流式逐行解析 CSV，限制总行数、单行列数与单元格字符长度，防止内存放大。"""
    rows: list[list[str]] = []
    try:
        reader = csv.reader(io.StringIO(text))
        for row_idx, row in enumerate(reader, start=1):
            if row_idx > MAX_DDT_ROWS + 1:
                raise TabularDdtError(f"CSV 数据行数超出上限 ({MAX_DDT_ROWS})")
            if len(row) > _MAX_CSV_ROW_COLS:
                raise TabularDdtError(f"CSV 第 {row_idx} 行列数超出上限 ({_MAX_CSV_ROW_COLS})")
            for cell in row:
                if len(cell) > _MAX_CSV_CELL_CHARS:
                    raise TabularDdtError(f"CSV 单元格字符长度超出上限 ({_MAX_CSV_CELL_CHARS})")
            rows.append(row)
    except csv.Error as exc:
        raise TabularDdtError(f"CSV 解析失败: {exc}") from exc
    except MemoryError as exc:
        raise TabularDdtError("CSV 文件过大或格式异常") from exc
    return rows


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
        all_rows = _read_csv_rows_bounded(text)
        if not all_rows:
            raise TabularDdtError("CSV 文件为空")
        return _rows_from_headers_and_body(all_rows[0], all_rows[1:])

    if ext == ".xlsx":
        _validate_xlsx_zip_safety(raw_bytes)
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
        if len(text) > _MAX_YAML_TEXT_CHARS:
            raise TabularDdtError(f"YAML 文本长度超出上限 ({_MAX_YAML_TEXT_CHARS} 字符)")
        if text.count("\n") + 1 > _MAX_YAML_LINES:
            raise TabularDdtError(f"YAML 行数超出上限 ({_MAX_YAML_LINES})")
        try:
            loaded = safe_load_yaml_bounded(text)
        except (yaml.YAMLError, ValueError) as exc:
            raise TabularDdtError(f"YAML 解析失败: {exc}") from exc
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
