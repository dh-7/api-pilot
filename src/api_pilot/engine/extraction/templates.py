"""模板占位符定位、ReDoS 检测、渲染与 RequestSpec 展开。"""

from __future__ import annotations

import re
from typing import Any, NamedTuple

from api_pilot.engine.functions import (
    TemplateFunctionError,
    evaluate_dynamic_function,
    is_dynamic_function_token,
)

_EXACT_PLACEHOLDER_RE = re.compile(r"^\{\{\s*(.+?)\s*\}\}$", re.DOTALL)
_INLINE_PLACEHOLDER_RE = re.compile(r"\{\{\s*([^{}]+?)\s*\}\}")
_PATH_PARAM_RE = re.compile(r"(?<!\{)\{([^{}]+?)\}(?!\})")
OMIT_SENTINEL = "__APIPILOT_OMIT__"
_MAX_RENDERED_STRING_CHARS = 1_048_576
_MAX_REGEX_EXPRESSION_LEN = 500
_MAX_REGEX_INPUT_CHARS = 65_536
_MAX_PLACEHOLDER_NESTING_DEPTH = 6
_MAX_TEMPLATE_PASSES = 8
_MAX_VALUE_RECURSION_DEPTH = 16


def _measure_placeholder_nesting_depth(text: str) -> int:
    """线性扫描统计模板字符串中 {{...}} 占位符的最大嵌套层数，拦截恶意深层嵌套 DoS。"""
    depth = 0
    max_depth = 0
    quote_char: str | None = None
    escaped = False
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if escaped:
            escaped = False
            i += 1
            continue
        if quote_char is not None:
            if ch == "\\":
                escaped = True
            elif ch == quote_char:
                quote_char = None
            i += 1
            continue
        if ch in {"'", '"'}:
            # 仅在已进入占位符内部且未直接以 {{ 开头时追踪引号，避免英文撇号干扰外层
            if depth > 0:
                quote_char = ch
            i += 1
            continue
        if ch == "{" and i + 1 < n and text[i + 1] == "{":
            depth += 1
            if depth > max_depth:
                max_depth = depth
            i += 2
            continue
        if ch == "}" and i + 1 < n and text[i + 1] == "}":
            if depth > 0:
                depth -= 1
            i += 2
            continue
        i += 1
    return max_depth

def _quantifier_bounds(pattern: str, idx: int) -> tuple[int, bool, int, int | None] | None:
    """若 idx 处是正则量词，返回 (消费字符数, 无界标志, 最小重复, 最大重复 None 表示无界)。"""
    if idx >= len(pattern):
        return None
    ch = pattern[idx]
    if ch == "+":
        extra = 1 if idx + 1 < len(pattern) and pattern[idx + 1] in {"?", "+"} else 0
        return 1 + extra, True, 1, None
    if ch == "*":
        extra = 1 if idx + 1 < len(pattern) and pattern[idx + 1] in {"?", "+"} else 0
        return 1 + extra, True, 0, None
    if ch == "?":
        extra = 1 if idx + 1 < len(pattern) and pattern[idx + 1] in {"?", "+"} else 0
        return 1 + extra, False, 0, 1
    if ch == "{":
        close = pattern.find("}", idx + 1)
        if close != -1:
            body = pattern[idx + 1 : close]
            if body and all(c.isdigit() or c == "," for c in body):
                is_unbounded = False
                min_repeat = 0
                max_repeat: int | None = 1
                if "," in body:
                    min_part, max_part = body.split(",", 1)
                    if min_part.isdigit():
                        min_repeat = int(min_part)
                    if min_part.isdigit() and max_part == "":
                        is_unbounded = True
                        max_repeat = None
                    elif max_part.isdigit():
                        max_repeat = int(max_part)
                elif body.isdigit():
                    min_repeat = int(body)
                    max_repeat = int(body)
                extra = 1 if close + 1 < len(pattern) and pattern[close + 1] in {"?", "+"} else 0
                return (close - idx + 1) + extra, is_unbounded, min_repeat, max_repeat
    return None


_ASCII_ORDINALS = frozenset(range(128))
_DIGIT_ORDS = frozenset(range(ord("0"), ord("9") + 1))
_UPPER_ORDS = frozenset(range(ord("A"), ord("Z") + 1))
_LOWER_ORDS = frozenset(range(ord("a"), ord("z") + 1))
_WORD_ORDS = _DIGIT_ORDS | _UPPER_ORDS | _LOWER_ORDS | frozenset({ord("_")})
_SPACE_ORDS = frozenset({9, 10, 11, 12, 13, 32})


class _CharBucket(NamedTuple):
    """单原子匹配字符集特征：ASCII 精确集合 + 是否含非 ASCII 匹配能力。"""

    wildcard: bool
    ascii_ords: frozenset[int]
    non_ascii: bool
    shorthand: str | None = None


_WILDCARD_BUCKET = _CharBucket(True, frozenset(), False)
_NON_ASCII_BUCKET = _CharBucket(False, frozenset(), True)
_INLINE_FLAGS_RE = re.compile(r"\(\?([aiLmsux]*)(?:-([aiLmsux]*))?([:)])")
_HEX_DIGIT_CHARS = frozenset("0123456789abcdefABCDEF")
_OCTAL_DIGIT_CHARS = frozenset("01234567")
_SIMPLE_CHAR_ESCAPES = {"n": 10, "r": 13, "t": 9, "f": 12, "v": 11, "a": 7}
_DISJOINT_SHORTHAND_PAIRS = frozenset(
    {
        frozenset({r"\d", r"\s"}),
        frozenset({r"\d", r"\W"}),
        frozenset({r"\w", r"\s"}),
        frozenset({r"\w", r"\W"}),
        frozenset({r"\s", r"\S"}),
        frozenset({r"\d", r"\D"}),
    }
)


def _shorthand_bucket(atom: str) -> _CharBucket:
    if atom == r"\d":
        return _CharBucket(False, _DIGIT_ORDS, True, atom)
    if atom == r"\D":
        return _CharBucket(False, _ASCII_ORDINALS - _DIGIT_ORDS, True, atom)
    if atom == r"\w":
        return _CharBucket(False, _WORD_ORDS, True, atom)
    if atom == r"\W":
        return _CharBucket(False, _ASCII_ORDINALS - _WORD_ORDS, True, atom)
    if atom == r"\s":
        return _CharBucket(False, _SPACE_ORDS, True, atom)
    if atom == r"\S":
        return _CharBucket(False, _ASCII_ORDINALS - _SPACE_ORDS, True, atom)
    return _WILDCARD_BUCKET


def _fold_ascii_case_ords(ords: frozenset[int]) -> frozenset[int]:
    """将 ASCII 字母位图对称折叠大小写，供 IGNORECASE 作用域精确比较。"""
    folded = set(ords)
    for code in ords:
        if 65 <= code <= 90:
            folded.add(code + 32)
        elif 97 <= code <= 122:
            folded.add(code - 32)
    return frozenset(folded)


def _apply_ignorecase(bucket: _CharBucket, ignorecase: bool) -> _CharBucket:
    if not ignorecase or bucket.wildcard:
        return bucket
    folded = _fold_ascii_case_ords(bucket.ascii_ords)
    if folded == bucket.ascii_ords:
        return bucket
    return _CharBucket(False, folded, bucket.non_ascii, bucket.shorthand)


def _single_char_bucket(code: int, *, ignorecase: bool = False) -> _CharBucket:
    if code > 127:
        return _NON_ASCII_BUCKET
    return _apply_ignorecase(_CharBucket(False, frozenset({code}), False), ignorecase)


def _classified_codepoint(value: int, next_idx: int) -> tuple[str, Any, int]:
    if value <= 127:
        return ("char", value, next_idx)
    return ("non_ascii", None, next_idx)


def _read_escape_sequence(
    seq: str,
    idx: int,
    *,
    in_class: bool,
) -> tuple[str, Any, int] | None:
    """完整解析反斜杠转义：\\xHH/\\uHHHH/\\UHHHHHHHH/\\0oo、简写类与反向引用。"""
    n = len(seq)
    if idx + 1 >= n:
        return None
    nxt = seq[idx + 1]
    if nxt in {"d", "D", "w", "W", "s", "S"}:
        return ("set", _shorthand_bucket(f"\\{nxt}"), idx + 2)
    if not in_class and nxt in {"b", "B", "A", "Z", "z"}:
        return ("anchor", None, idx + 2)
    if nxt == "x":
        if (
            idx + 4 <= n
            and all(c in _HEX_DIGIT_CHARS for c in seq[idx + 2 : idx + 4])
        ):
            return _classified_codepoint(int(seq[idx + 2 : idx + 4], 16), idx + 4)
        return None
    if nxt == "u":
        if (
            idx + 6 <= n
            and all(c in _HEX_DIGIT_CHARS for c in seq[idx + 2 : idx + 6])
        ):
            return _classified_codepoint(int(seq[idx + 2 : idx + 6], 16), idx + 6)
        return None
    if nxt == "U":
        if (
            idx + 10 <= n
            and all(c in _HEX_DIGIT_CHARS for c in seq[idx + 2 : idx + 10])
        ):
            return _classified_codepoint(int(seq[idx + 2 : idx + 10], 16), idx + 10)
        return None
    if nxt in _SIMPLE_CHAR_ESCAPES:
        return ("char", _SIMPLE_CHAR_ESCAPES[nxt], idx + 2)
    if nxt in _OCTAL_DIGIT_CHARS:
        three_octal = (
            idx + 4 <= n
            and seq[idx + 2] in _OCTAL_DIGIT_CHARS
            and seq[idx + 3] in _OCTAL_DIGIT_CHARS
        )
        if nxt == "0" or three_octal:
            j = idx + 1
            octal_digits: list[str] = []
            while j < n and len(octal_digits) < 3 and seq[j] in _OCTAL_DIGIT_CHARS:
                octal_digits.append(seq[j])
                j += 1
            value = int("".join(octal_digits), 8)
            return _classified_codepoint(value, j)
        if in_class:
            return None
        j = idx + 2
        while j < n and seq[j].isdigit():
            j += 1
        return ("backref", None, j)
    if nxt.isdigit():
        if in_class:
            return None
        j = idx + 2
        while j < n and seq[j].isdigit():
            j += 1
        return ("backref", None, j)
    if in_class and (nxt.isalnum() or nxt == "_"):
        return None
    return _classified_codepoint(ord(nxt), idx + 2)


def _read_class_element(inner: str, idx: int) -> tuple[str, Any, int] | None:
    """解析字符类内单个元素，复杂语法返回 None 保守降级。"""
    ch = inner[idx]
    if ch != "\\":
        if ord(ch) > 127:
            return ("non_ascii", None, idx + 1)
        return ("char", ord(ch), idx + 1)
    return _read_escape_sequence(inner, idx, in_class=True)


def _parse_char_class_bucket(raw: str, *, ignorecase: bool = False) -> _CharBucket:
    inner = raw[1:-1]
    if not inner:
        return _WILDCARD_BUCKET
    idx = 0
    negated = False
    if inner[0] == "^":
        negated = True
        idx = 1
    if idx >= len(inner):
        return _WILDCARD_BUCKET
    included: set[int] = set()
    non_ascii = False
    while idx < len(inner):
        parsed = _read_class_element(inner, idx)
        if parsed is None:
            return _WILDCARD_BUCKET
        kind, value, next_idx = parsed
        if kind == "set":
            bucket: _CharBucket = value
            included.update(bucket.ascii_ords)
            non_ascii = non_ascii or bucket.non_ascii
            idx = next_idx
            continue
        if kind == "non_ascii":
            if next_idx < len(inner) and inner[next_idx] == "-":
                return _WILDCARD_BUCKET
            non_ascii = True
            idx = next_idx
            continue
        if kind == "backref":
            return _WILDCARD_BUCKET
        start_ord = int(value)
        if next_idx < len(inner) and inner[next_idx] == "-":
            if next_idx + 1 < len(inner):
                end_parsed = _read_class_element(inner, next_idx + 1)
                if end_parsed is None:
                    return _WILDCARD_BUCKET
                end_kind, end_value, after_end = end_parsed
                if end_kind != "char":
                    return _WILDCARD_BUCKET
                end_ord = int(end_value)
                if start_ord > end_ord:
                    return _WILDCARD_BUCKET
                included.update(range(start_ord, end_ord + 1))
                idx = after_end
                continue
        included.add(start_ord)
        idx = next_idx
    if ignorecase:
        included = set(_fold_ascii_case_ords(frozenset(included)))
    if negated:
        return _CharBucket(False, _ASCII_ORDINALS - frozenset(included), True)
    return _CharBucket(False, frozenset(included), non_ascii)


def _atom_char_bucket(atom: str, *, ignorecase: bool = False) -> _CharBucket:
    """归类单原子匹配集合，判断紧邻无界量词原子是否可能存在字符交叠。"""
    if atom == ".":
        return _WILDCARD_BUCKET
    if atom in {r"\w", r"\W", r"\s", r"\S", r"\d", r"\D"}:
        return _apply_ignorecase(_shorthand_bucket(atom), ignorecase)
    if atom.startswith("[") and atom.endswith("]"):
        return _parse_char_class_bucket(atom, ignorecase=ignorecase)
    if atom.startswith("\\"):
        parsed = _read_escape_sequence(atom, 0, in_class=False)
        if parsed is not None:
            kind, value, _next_idx = parsed
            if kind == "set":
                return _apply_ignorecase(value, ignorecase)
            if kind == "char":
                return _single_char_bucket(int(value), ignorecase=ignorecase)
            if kind == "non_ascii":
                return _NON_ASCII_BUCKET
            return _WILDCARD_BUCKET
        if len(atom) >= 2:
            return _single_char_bucket(ord(atom[1]), ignorecase=ignorecase)
        return _WILDCARD_BUCKET
    if len(atom) == 1:
        return _single_char_bucket(ord(atom), ignorecase=ignorecase)
    return _WILDCARD_BUCKET


def _buckets_can_overlap(b1: _CharBucket, b2: _CharBucket) -> bool:
    if b1.wildcard or b2.wildcard:
        return True
    if (
        b1.shorthand is not None
        and b2.shorthand is not None
        and frozenset({b1.shorthand, b2.shorthand}) in _DISJOINT_SHORTHAND_PAIRS
    ):
        return False
    if b1.ascii_ords & b2.ascii_ords:
        return True
    return bool(b1.non_ascii and b2.non_ascii)


_MAX_UNBOUNDED_BUCKETS = 16


def _merge_bucket_lists(
    first: list[_CharBucket], second: list[_CharBucket]
) -> list[_CharBucket]:
    """合并并去重无界量词桶集合，超过上限时保守退化为通配桶。"""
    merged = list(first)
    for bucket in second:
        if bucket not in merged:
            merged.append(bucket)
    if len(merged) > _MAX_UNBOUNDED_BUCKETS:
        return [_WILDCARD_BUCKET]
    return merged


def _bucket_lists_overlap(
    first: list[_CharBucket], second: list[_CharBucket]
) -> bool:
    return any(_buckets_can_overlap(a, b) for a in first for b in second)


def _new_regex_frame(
    *,
    ignorecase: bool,
    outer_prev_buckets: list[_CharBucket],
    zero_width: bool = False,
) -> dict[str, Any]:
    return {
        "has_quantifier": False,
        "has_variable_quantifier": False,
        "has_multi_quantifier": False,
        "has_unbounded": False,
        "has_alt": False,
        "has_backref": False,
        "has_nested_group": False,
        "atom_count": 0,
        "first_atom_fixed_non_quant": False,
        "first_atom_bucket": None,
        "inner_unbounded_buckets": [],
        "nested_repeat_product": 1,
        "outer_prev_buckets": list(outer_prev_buckets),
        "entry_buckets": [],
        "tail_buckets": [],
        "branch_entry_open": True,
        "branch_nullable": True,
        "group_nullable": False,
        "ignorecase": ignorecase,
        "zero_width": zero_width,
    }


def _is_unsafe_regex_pattern(pattern: str) -> bool:
    """线性扫描检测嵌套量词、带量词反向引用及跨分组可交叠无界量词（拦截 ReDoS）。"""
    stack: list[dict[str, Any]] = []
    in_char_class = False
    class_start = -1
    prev_unbounded_buckets: list[_CharBucket] = []
    top_ignorecase = False
    i = 0
    n = len(pattern)

    def _consume_atom(
        bucket: _CharBucket,
        q: tuple[int, bool, int, int | None] | None,
    ) -> bool:
        nonlocal prev_unbounded_buckets
        unbounded = q is not None and q[1]
        min_repeat = q[2] if q is not None else 1
        max_repeat = q[3] if q is not None else 1
        if stack:
            frame = stack[-1]
            if frame["atom_count"] == 0 and q is None:
                frame["first_atom_fixed_non_quant"] = True
                frame["first_atom_bucket"] = bucket
            frame["atom_count"] += 1
        if q is not None and stack:
            frame = stack[-1]
            frame["has_quantifier"] = True
            if unbounded or max_repeat is None or min_repeat != max_repeat:
                frame["has_variable_quantifier"] = True
            if max_repeat is None or max_repeat >= 2:
                frame["has_multi_quantifier"] = True
            if unbounded:
                frame["has_unbounded"] = True
                frame["inner_unbounded_buckets"] = _merge_bucket_lists(
                    frame["inner_unbounded_buckets"], [bucket]
                )
        nullable_atom = q is not None and min_repeat == 0
        if unbounded:
            if _bucket_lists_overlap(prev_unbounded_buckets, [bucket]):
                return True
            if stack:
                frame = stack[-1]
                if frame["branch_entry_open"]:
                    frame["entry_buckets"] = _merge_bucket_lists(
                        frame["entry_buckets"], [bucket]
                    )
            if nullable_atom:
                prev_unbounded_buckets = _merge_bucket_lists(
                    prev_unbounded_buckets, [bucket]
                )
            else:
                prev_unbounded_buckets = [bucket]
        elif nullable_atom:
            pass
        else:
            prev_unbounded_buckets = []
        if not nullable_atom and stack:
            frame = stack[-1]
            frame["branch_nullable"] = False
            frame["branch_entry_open"] = False
        return False

    while i < n:
        ch = pattern[i]
        if in_char_class:
            if ch == "\\" and i + 1 < n:
                if pattern[i : i + 3] == "\\N{":
                    return True
                i += 2
                continue
            if ch == "]":
                in_char_class = False
                atom_tok = pattern[class_start : i + 1]
                current_ic = stack[-1]["ignorecase"] if stack else top_ignorecase
                bucket = _atom_char_bucket(atom_tok, ignorecase=current_ic)
                q = _quantifier_bounds(pattern, i + 1)
                if _consume_atom(bucket, q):
                    return True
                i += 1 + (q[0] if q is not None else 0)
                continue
            i += 1
            continue

        if ch == "[":
            in_char_class = True
            class_start = i
            i += 1
            continue

        if ch == "(":
            # 注释组 (?#...) 与启用 VERBOSE 的 (?x) 会破坏静态词法分析，直接拒绝
            if pattern[i : i + 3] == "(?#":
                return True
            # 检查 (?P=name) 命名反向引用
            if pattern[i : i + 4] == "(?P=":
                prev_unbounded_buckets = []
                if stack:
                    stack[-1]["branch_nullable"] = False
                    stack[-1]["branch_entry_open"] = False
                close = pattern.find(")", i + 4)
                if close != -1:
                    q = _quantifier_bounds(pattern, close + 1)
                    if q is not None and (q[1] or (q[3] is not None and q[3] >= 2)):
                        return True
                    if stack:
                        stack[-1]["has_backref"] = True
                    i = close + 1 + (q[0] if q is not None else 0)
                    continue
            flag_match = _INLINE_FLAGS_RE.match(pattern, i)
            if flag_match is not None:
                enable_flags = flag_match.group(1) or ""
                disable_flags = flag_match.group(2) or ""
                if "x" in enable_flags:
                    return True
                if flag_match.group(3) == ")":
                    if "i" in enable_flags:
                        if stack:
                            stack[-1]["ignorecase"] = True
                        else:
                            top_ignorecase = True
                    if "i" in disable_flags:
                        if stack:
                            stack[-1]["ignorecase"] = False
                        else:
                            top_ignorecase = False
                    i = flag_match.end()
                    continue
                parent_ic = stack[-1]["ignorecase"] if stack else top_ignorecase
                scoped_ic = parent_ic
                if "i" in enable_flags:
                    scoped_ic = True
                if "i" in disable_flags:
                    scoped_ic = False
                stack.append(
                    _new_regex_frame(
                        ignorecase=scoped_ic,
                        outer_prev_buckets=prev_unbounded_buckets,
                    )
                )
                i = flag_match.end()
                continue
            parent_ic = stack[-1]["ignorecase"] if stack else top_ignorecase
            zero_width_group = (
                pattern[i : i + 3] in {"(?=", "(?!"}
                or pattern[i : i + 4] in {"(?<=", "(?<!"}
            )
            stack.append(
                _new_regex_frame(
                    ignorecase=parent_ic,
                    outer_prev_buckets=prev_unbounded_buckets,
                    zero_width=zero_width_group,
                )
            )
            # 跳过分组前缀 (?:/(?= 等标志避免 '?' 被误认为量词
            if i + 1 < n and pattern[i + 1] == "?":
                if pattern[i : i + 3] in {"(?:", "(?=", "(?!"}:
                    i += 3
                    continue
                if pattern[i : i + 4] in {"(?<=", "(?<!"}:
                    i += 4
                    continue
                if pattern[i : i + 4] == "(?P<":
                    gt = pattern.find(">", i + 4)
                    if gt != -1:
                        i = gt + 1
                        continue
            i += 1
            continue

        if ch == ")":
            if stack:
                frame = stack.pop()
                q = _quantifier_bounds(pattern, i + 1)
                is_unbounded = q is not None and q[1]
                min_repeat = q[2] if q is not None else 1
                max_repeat = q[3] if q is not None else 1
                is_group_variable = is_unbounded or (min_repeat != max_repeat)
                is_multi_bounded = q is not None and not is_unbounded and (
                    max_repeat is None or max_repeat >= 2
                )
                group_product = (
                    frame["nested_repeat_product"] * max_repeat
                    if (is_multi_bounded and max_repeat is not None)
                    else frame["nested_repeat_product"]
                )
                tail_buckets = _merge_bucket_lists(
                    frame["tail_buckets"], prev_unbounded_buckets
                )
                group_nullable = bool(
                    frame["group_nullable"] or frame["branch_nullable"]
                )
                entry_buckets = frame["entry_buckets"]
                outer_prev = frame["outer_prev_buckets"]
                zero_width = bool(frame["zero_width"])
                group_overall_nullable = zero_width or group_nullable or (
                    q is not None and min_repeat == 0
                )
                # 拦截无界嵌套量词、可选/有界放大（(a?){25}/(a+){1,25}）及多层有界堆叠
                if is_unbounded and (
                    frame["has_alt"]
                    or frame["has_backref"]
                    or group_nullable
                    or (
                        frame["has_variable_quantifier"]
                        and not frame["has_unbounded"]
                    )
                ):
                    return True
                if is_unbounded and frame["has_unbounded"]:
                    first_bucket = frame["first_atom_bucket"]
                    safe_separator_repeat = (
                        not frame["has_nested_group"]
                        and not frame["has_alt"]
                        and not frame["has_backref"]
                        and not group_nullable
                        and frame["first_atom_fixed_non_quant"]
                        and first_bucket is not None
                        and not _bucket_lists_overlap(
                            [first_bucket], frame["inner_unbounded_buckets"]
                        )
                        and not _bucket_lists_overlap(tail_buckets, entry_buckets)
                    )
                    if not safe_separator_repeat:
                        return True
                if is_multi_bounded and (
                    frame["has_unbounded"]
                    or frame["has_backref"]
                    or (
                        max_repeat is not None
                        and max_repeat >= 5
                        and (
                            frame["has_variable_quantifier"]
                            or frame["has_multi_quantifier"]
                            or frame["has_alt"]
                        )
                    )
                    or (frame["nested_repeat_product"] >= 2 and group_product >= 8)
                ):
                    return True
                if not zero_width:
                    if is_unbounded and _bucket_lists_overlap(
                        tail_buckets, entry_buckets
                    ):
                        return True
                    if _bucket_lists_overlap(entry_buckets, outer_prev):
                        return True
                if stack:
                    parent = stack[-1]
                    parent["has_nested_group"] = True
                    parent["atom_count"] += 1
                    parent["has_unbounded"] = (
                        parent["has_unbounded"]
                        or frame["has_unbounded"]
                        or is_unbounded
                    )
                    parent["has_quantifier"] = (
                        parent["has_quantifier"]
                        or frame["has_quantifier"]
                        or (q is not None)
                    )
                    parent["has_variable_quantifier"] = (
                        parent["has_variable_quantifier"]
                        or frame["has_variable_quantifier"]
                        or is_group_variable
                    )
                    parent["has_multi_quantifier"] = (
                        parent["has_multi_quantifier"]
                        or frame["has_multi_quantifier"]
                        or is_unbounded
                        or is_multi_bounded
                    )
                    parent["has_alt"] = parent["has_alt"] or frame["has_alt"]
                    parent["has_backref"] = (
                        parent["has_backref"] or frame["has_backref"]
                    )
                    if is_multi_bounded and (
                        frame["has_variable_quantifier"]
                        or frame["has_multi_quantifier"]
                        or frame["has_alt"]
                        or frame["nested_repeat_product"] >= 2
                        or is_group_variable
                    ):
                        parent["nested_repeat_product"] = max(
                            parent["nested_repeat_product"], group_product
                        )
                    else:
                        parent["nested_repeat_product"] = max(
                            parent["nested_repeat_product"],
                            frame["nested_repeat_product"],
                        )
                    if not zero_width and parent["branch_entry_open"]:
                        parent["entry_buckets"] = _merge_bucket_lists(
                            parent["entry_buckets"], entry_buckets
                        )
                    if not zero_width and not group_overall_nullable:
                        parent["branch_nullable"] = False
                        parent["branch_entry_open"] = False
                if zero_width:
                    prev_unbounded_buckets = list(outer_prev)
                elif group_overall_nullable:
                    prev_unbounded_buckets = _merge_bucket_lists(
                        outer_prev, tail_buckets
                    )
                else:
                    prev_unbounded_buckets = tail_buckets
                i += 1 + (q[0] if q is not None else 0)
                continue
            prev_unbounded_buckets = []
            i += 1
            continue

        if ch == "|":
            if stack:
                frame = stack[-1]
                frame["tail_buckets"] = _merge_bucket_lists(
                    frame["tail_buckets"], prev_unbounded_buckets
                )
                frame["group_nullable"] = bool(
                    frame["group_nullable"] or frame["branch_nullable"]
                )
                frame["has_alt"] = True
                frame["branch_nullable"] = True
                frame["branch_entry_open"] = True
                frame["atom_count"] = 0
                frame["first_atom_fixed_non_quant"] = False
                frame["first_atom_bucket"] = None
                prev_unbounded_buckets = list(frame["outer_prev_buckets"])
            else:
                prev_unbounded_buckets = []
            i += 1
            continue

        if ch in {"^", "$"}:
            i += 1
            continue

        if ch == "\\" and i + 1 < n:
            if pattern[i : i + 3] == "\\N{":
                return True
            current_ic = stack[-1]["ignorecase"] if stack else top_ignorecase
            parsed = _read_escape_sequence(pattern, i, in_class=False)
            is_backref = False
            if parsed is None:
                next_i = i + 2
                bucket = _single_char_bucket(
                    ord(pattern[i + 1]), ignorecase=current_ic
                )
            else:
                kind, value, next_i = parsed
                if kind == "anchor":
                    i = next_i
                    continue
                if kind == "backref":
                    is_backref = True
                    bucket = _WILDCARD_BUCKET
                elif kind == "set":
                    bucket = _apply_ignorecase(value, current_ic)
                elif kind == "non_ascii":
                    bucket = _NON_ASCII_BUCKET
                else:
                    bucket = _single_char_bucket(int(value), ignorecase=current_ic)
            if is_backref and stack:
                stack[-1]["has_backref"] = True
            q = _quantifier_bounds(pattern, next_i)
            if is_backref and q is not None and (
                q[1] or (q[3] is not None and q[3] >= 2)
            ):
                return True
            if _consume_atom(bucket, q):
                return True
            i = next_i + (q[0] if q is not None else 0)
            continue

        atom_tok = ch
        current_ic = stack[-1]["ignorecase"] if stack else top_ignorecase
        bucket = _atom_char_bucket(atom_tok, ignorecase=current_ic)
        q = _quantifier_bounds(pattern, i + 1)
        if _consume_atom(bucket, q):
            return True
        i += 1 + (q[0] if q is not None else 0)

    return False


def _find_innermost_placeholder(text: str) -> tuple[int, int, str] | None:
    """定位最左侧最内层 {{...}}（追踪引号与嵌套 {} 深度，避免参数内 JSON 结尾 '}}' 提前截断）。"""
    length = len(text)
    search_pos = 0
    while search_pos < length:
        open_idx = text.find("{{", search_pos)
        if open_idx == -1:
            return None
        i = open_idx + 2
        brace_depth = 0
        quote_char: str | None = None
        escaped = False
        restarted = False
        while i < length:
            ch = text[i]
            if escaped:
                escaped = False
                i += 1
                continue
            if quote_char is not None:
                if ch == "\\":
                    escaped = True
                elif ch == quote_char:
                    quote_char = None
                i += 1
                continue
            if ch in {"'", '"'}:
                quote_char = ch
                i += 1
                continue
            if ch == "{" and i + 1 < length and text[i + 1] == "{" and brace_depth == 0:
                # 发现更内层占位符 '{{'，从该处重新定位
                search_pos = i
                restarted = True
                break
            if ch == "{":
                brace_depth += 1
                i += 1
                continue
            if ch == "}":
                if brace_depth > 0:
                    brace_depth -= 1
                    i += 1
                    continue
                if i + 1 < length and text[i + 1] == "}":
                    return open_idx, i + 2, text[open_idx + 2 : i].strip()
            i += 1
        if not restarted:
            return None
    return None


def _resolve_token(
    token: str,
    merged_vars: dict[str, Any],
    *,
    render_errors: list[str] | None = None,
) -> tuple[bool, Any]:
    """Resolve a single inner token as a dynamic $function or context/global variable."""
    if is_dynamic_function_token(token):
        try:
            return True, evaluate_dynamic_function(token)
        except TemplateFunctionError as exc:
            if render_errors is not None:
                render_errors.append(str(exc))
            return False, None
        except RecursionError:
            if render_errors is not None:
                render_errors.append(
                    "Template function evaluation exceeded recursion depth"
                )
            return False, None
    if token in merged_vars:
        return True, merged_vars[token]
    if "." in token:
        parts = token.split(".")
        curr: Any = merged_vars
        ok_nested = True
        for part in parts:
            if isinstance(curr, dict) and part in curr:
                curr = curr[part]
            else:
                ok_nested = False
                break
        if ok_nested:
            return True, curr
    return False, None


def _render_string(
    text: str,
    merged_vars: dict[str, Any],
    *,
    replace_path_params: bool = False,
    depth: int = 0,
    render_errors: list[str] | None = None,
) -> Any:
    """渲染 {{...}} 占位符（支持嵌套 $functions）及可选的 {param} 路径参数（含防膨胀上限）。"""
    if len(text) > _MAX_RENDERED_STRING_CHARS:
        if render_errors is not None:
            render_errors.append(
                f"Template string exceeds max length ({_MAX_RENDERED_STRING_CHARS} chars)"
            )
        return text[:_MAX_RENDERED_STRING_CHARS]

    if "{{" in text and _measure_placeholder_nesting_depth(text) > _MAX_PLACEHOLDER_NESTING_DEPTH:
        if render_errors is not None:
            render_errors.append(
                f"Template nesting depth exceeds maximum limit ({_MAX_PLACEHOLDER_NESTING_DEPTH})"
            )
        return "{{<nesting_limit_exceeded>}}"

    # Exact single non-nested placeholder preserves native Python type (int/list/dict/bool)
    if text.startswith("{{") and text.endswith("}}") and text.count("{{") == 1:
        token = text[2:-2].strip()
        ok, resolved = _resolve_token(token, merged_vars, render_errors=render_errors)
        if ok:
            if isinstance(resolved, (str, list, dict)):
                if depth >= _MAX_TEMPLATE_PASSES:
                    if (
                        isinstance(resolved, str)
                        and _find_innermost_placeholder(resolved) is not None
                    ):
                        if render_errors is not None:
                            render_errors.append(
                                "Template expansion exceeded max nesting passes "
                                f"({_MAX_TEMPLATE_PASSES})"
                            )
                        return "{{<nesting_limit_exceeded>}}"
                    return resolved
                out_val = _render_value(
                    resolved,
                    merged_vars,
                    replace_path_params=replace_path_params,
                    depth=depth + 1,
                    render_errors=render_errors,
                )
                if isinstance(out_val, str) and len(out_val) > _MAX_RENDERED_STRING_CHARS:
                    if render_errors is not None:
                        render_errors.append(
                            f"Template expansion exceeded max length "
                            f"({_MAX_RENDERED_STRING_CHARS} chars)"
                        )
                    return out_val[:_MAX_RENDERED_STRING_CHARS]
                return out_val
            return resolved
        return text

    # Iterative inside-out evaluation supporting nested calls like {{$hmac_sha256({{k}}, {{m}})}}
    rendered = text
    completed_within_limit = False
    for _pass in range(_MAX_TEMPLATE_PASSES):
        changed = False
        search_from = 0
        out_parts: list[str] = []
        total_len = 0
        exceeded = False
        while True:
            span = _find_innermost_placeholder(rendered[search_from:])
            if span is None:
                tail = rendered[search_from:]
                if total_len + len(tail) > _MAX_RENDERED_STRING_CHARS:
                    exceeded = True
                    out_parts.append(tail[: max(0, _MAX_RENDERED_STRING_CHARS - total_len)])
                else:
                    out_parts.append(tail)
                break
            rel_start, rel_end, token = span
            abs_start = search_from + rel_start
            abs_end = search_from + rel_end
            prefix = rendered[search_from:abs_start]
            out_parts.append(prefix)
            total_len += len(prefix)
            ok, resolved = _resolve_token(token, merged_vars, render_errors=render_errors)
            if ok:
                rep = str(resolved)
                changed = True
            else:
                stripped_tok = token.strip()
                if stripped_tok.startswith("$"):
                    # 动态函数失败时严禁保留已展开内层变量的原文（可能含 secret_vars 明文）
                    fn_head = stripped_tok.split("(", 1)[0].strip()
                    safe_fn = fn_head if re.fullmatch(r"\$[a-zA-Z0-9_]{1,64}", fn_head) else "$fn"
                    rep = f"{{{{<fn_error:{safe_fn}>}}}}"
                    changed = True
                else:
                    rep = rendered[abs_start:abs_end]
            if total_len + len(rep) > _MAX_RENDERED_STRING_CHARS:
                exceeded = True
                out_parts.append(rep[: max(0, _MAX_RENDERED_STRING_CHARS - total_len)])
                break
            out_parts.append(rep)
            total_len += len(rep)
            search_from = abs_end
        new_rendered = "".join(out_parts)
        rendered = new_rendered
        if exceeded:
            if render_errors is not None:
                render_errors.append(
                    f"Template expansion exceeded max length ({_MAX_RENDERED_STRING_CHARS} chars)"
                )
            completed_within_limit = True
            break
        if not changed:
            completed_within_limit = True
            break
    if not completed_within_limit and _find_innermost_placeholder(rendered) is not None:
        if render_errors is not None:
            render_errors.append(
                f"Template expansion exceeded max nesting passes ({_MAX_TEMPLATE_PASSES})"
            )
        rendered = "{{<nesting_limit_exceeded>}}"

    if replace_path_params:

        def _replace_path_param(match: re.Match[str]) -> str:
            token = match.group(1).strip()
            if token in merged_vars:
                return str(merged_vars[token])
            return match.group(0)

        rendered = _PATH_PARAM_RE.sub(_replace_path_param, rendered)
        if len(rendered) > _MAX_RENDERED_STRING_CHARS:
            if render_errors is not None:
                render_errors.append(
                    f"Template expansion exceeded max length ({_MAX_RENDERED_STRING_CHARS} chars)"
                )
            rendered = rendered[:_MAX_RENDERED_STRING_CHARS]

    return rendered


def render_template(
    value: Any,
    *,
    context_vars: dict[str, Any] | None = None,
    global_vars: dict[str, Any] | None = None,
    replace_path_params: bool = False,
    render_errors: list[str] | None = None,
) -> Any:
    """Recursively render template placeholders with context_vars > global_vars priority."""
    merged_vars: dict[str, Any] = {**(global_vars or {}), **(context_vars or {})}
    return _render_value(
        value,
        merged_vars,
        replace_path_params=replace_path_params,
        depth=0,
        render_errors=render_errors,
    )


def _render_value(
    value: Any,
    merged_vars: dict[str, Any],
    *,
    replace_path_params: bool = False,
    depth: int = 0,
    container_depth: int = 0,
    render_errors: list[str] | None = None,
) -> Any:
    if container_depth > _MAX_VALUE_RECURSION_DEPTH:
        if render_errors is not None:
            render_errors.append(
                f"Template container depth exceeds maximum limit ({_MAX_VALUE_RECURSION_DEPTH})"
            )
        return value
    if isinstance(value, str):
        return _render_string(
            value,
            merged_vars,
            replace_path_params=replace_path_params,
            depth=depth,
            render_errors=render_errors,
        )
    if isinstance(value, list):
        return [
            _render_value(
                item,
                merged_vars,
                replace_path_params=replace_path_params,
                depth=depth,
                container_depth=container_depth + 1,
                render_errors=render_errors,
            )
            for item in value
        ]
    if isinstance(value, dict):
        rendered_dict: dict[Any, Any] = {}
        for key, item in value.items():
            rendered_item = _render_value(
                item,
                merged_vars,
                replace_path_params=replace_path_params,
                depth=depth,
                container_depth=container_depth + 1,
                render_errors=render_errors,
            )
            if rendered_item != OMIT_SENTINEL:
                rendered_dict[key] = rendered_item
        return rendered_dict
    return value


def render_request_spec(
    request: dict[str, Any],
    *,
    context_vars: dict[str, Any] | None = None,
    global_vars: dict[str, Any] | None = None,
    render_errors: list[str] | None = None,
) -> dict[str, Any]:
    """Render method, path (including {param}), headers, cookies, query, and body."""
    raw_path = str(request.get("path", ""))
    rendered_path = str(
        render_template(
            raw_path,
            context_vars=context_vars,
            global_vars=global_vars,
            replace_path_params=True,
            render_errors=render_errors,
        )
    )

    raw_headers = request.get("headers") or {}
    rendered_headers_raw = render_template(
        raw_headers,
        context_vars=context_vars,
        global_vars=global_vars,
        render_errors=render_errors,
    )
    rendered_headers: dict[str, str] = {}
    if isinstance(rendered_headers_raw, dict):
        for key, val in rendered_headers_raw.items():
            if val is not None:
                rendered_headers[str(key)] = str(val)

    raw_cookies = request.get("cookies") or {}
    rendered_cookies_raw = render_template(
        raw_cookies,
        context_vars=context_vars,
        global_vars=global_vars,
        render_errors=render_errors,
    )
    rendered_cookies: dict[str, str] = {}
    if isinstance(rendered_cookies_raw, dict):
        for key, val in rendered_cookies_raw.items():
            if val is not None:
                rendered_cookies[str(key)] = str(val)

    raw_query = request.get("query") or {}
    rendered_query = render_template(
        raw_query,
        context_vars=context_vars,
        global_vars=global_vars,
        render_errors=render_errors,
    )
    if not isinstance(rendered_query, dict):
        rendered_query = {}

    raw_body = request.get("json_body")
    rendered_body = (
        render_template(
            raw_body,
            context_vars=context_vars,
            global_vars=global_vars,
            render_errors=render_errors,
        )
        if raw_body is not None
        else None
    )

    raw_form_body = request.get("form_body")
    rendered_form_body: dict[str, Any] | None = None
    if raw_form_body is not None:
        rendered_form_raw = render_template(
            raw_form_body,
            context_vars=context_vars,
            global_vars=global_vars,
            render_errors=render_errors,
        )
        rendered_form_body = (
            dict(rendered_form_raw) if isinstance(rendered_form_raw, dict) else {}
        )

    raw_multipart_body = request.get("multipart_body")
    rendered_multipart_body: dict[str, Any] | None = None
    if raw_multipart_body is not None:
        rendered_mp_raw = render_template(
            raw_multipart_body,
            context_vars=context_vars,
            global_vars=global_vars,
            render_errors=render_errors,
        )
        rendered_multipart_body = (
            dict(rendered_mp_raw) if isinstance(rendered_mp_raw, dict) else {}
        )

    raw_text_body = request.get("raw_body")
    rendered_raw_body: str | None = None
    if raw_text_body is not None:
        rendered_raw_val = render_template(
            str(raw_text_body),
            context_vars=context_vars,
            global_vars=global_vars,
            render_errors=render_errors,
        )
        rendered_raw_body = str(rendered_raw_val)

    raw_graphql = request.get("graphql")
    rendered_graphql: dict[str, Any] | None = None
    if isinstance(raw_graphql, dict):
        gql_query = str(
            render_template(
                str(raw_graphql.get("query") or ""),
                context_vars=context_vars,
                global_vars=global_vars,
                render_errors=render_errors,
            )
        )
        raw_gql_vars = raw_graphql.get("variables")
        rendered_gql_vars = (
            render_template(
                raw_gql_vars,
                context_vars=context_vars,
                global_vars=global_vars,
                render_errors=render_errors,
            )
            if isinstance(raw_gql_vars, dict)
            else {}
        )
        rendered_graphql = {
            "query": gql_query,
            "variables": dict(rendered_gql_vars) if isinstance(rendered_gql_vars, dict) else {},
        }
        raw_op = raw_graphql.get("operation_name")
        if raw_op is not None:
            rendered_op = str(
                render_template(
                    str(raw_op),
                    context_vars=context_vars,
                    global_vars=global_vars,
                    render_errors=render_errors,
                )
            ).strip()
            if rendered_op:
                rendered_graphql["operation_name"] = rendered_op

    raw_timeout_ms = request.get("timeout_ms")
    timeout_ms = int(raw_timeout_ms) if isinstance(raw_timeout_ms, (int, float)) else None
    raw_repeat = request.get("repeat")
    repeat = (
        max(1, int(raw_repeat))
        if isinstance(raw_repeat, int) and not isinstance(raw_repeat, bool)
        else 1
    )
    raw_delay_ms = request.get("delay_before_ms")
    delay_before_ms = (
        max(0, int(raw_delay_ms))
        if isinstance(raw_delay_ms, (int, float)) and not isinstance(raw_delay_ms, bool)
        else None
    )

    result: dict[str, Any] = {
        "method": str(request.get("method", "GET")).strip().upper(),
        "path": rendered_path,
        "headers": rendered_headers,
        "query": rendered_query,
        "json_body": rendered_body,
    }
    if rendered_cookies:
        result["cookies"] = rendered_cookies
    if rendered_form_body is not None:
        result["form_body"] = rendered_form_body
    if rendered_multipart_body is not None:
        result["multipart_body"] = rendered_multipart_body
    if rendered_raw_body is not None:
        result["raw_body"] = rendered_raw_body
    if rendered_graphql is not None:
        result["graphql"] = rendered_graphql
    if timeout_ms is not None:
        result["timeout_ms"] = timeout_ms
    raw_stream_mode = request.get("stream_mode")
    if isinstance(raw_stream_mode, str) and raw_stream_mode.strip().lower() == "sse":
        result["stream_mode"] = "sse"
    raw_max_events = request.get("max_events")
    if isinstance(raw_max_events, int) and not isinstance(raw_max_events, bool):
        result["max_events"] = max(1, min(500, raw_max_events))
    raw_stream_timeout = request.get("stream_timeout_ms")
    if isinstance(raw_stream_timeout, (int, float)) and not isinstance(raw_stream_timeout, bool):
        result["stream_timeout_ms"] = max(200, min(300_000, int(raw_stream_timeout)))
    raw_stop_on_data = request.get("stop_on_data")
    if raw_stop_on_data is not None:
        rendered_stop = render_template(
            str(raw_stop_on_data),
            context_vars=context_vars,
            global_vars=global_vars,
            render_errors=render_errors,
        )
        cleaned_stop = str(rendered_stop).strip()
        if cleaned_stop:
            result["stop_on_data"] = cleaned_stop
    if repeat != 1:
        result["repeat"] = repeat
    if request.get("repeat_rerender"):
        result["repeat_rerender"] = True
    if delay_before_ms is not None:
        result["delay_before_ms"] = delay_before_ms
    if isinstance(request.get("retry"), dict):
        result["retry"] = dict(request["retry"])
    if isinstance(request.get("poll_until"), dict):
        result["poll_until"] = dict(request["poll_until"])
    return result


def _collect_unresolved(value: Any, seen: list[str]) -> None:
    """使用显式迭代栈收集未解析的 {{var}}/{{$fn}} 占位符，避免深层嵌套触发 RecursionError。"""
    stack: list[Any] = [value]
    visited: set[int] = set()
    seen_set: set[str] = set(seen)
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            pos = 0
            while True:
                span = _find_innermost_placeholder(cur[pos:])
                if span is None:
                    break
                _rel_s, rel_e, token = span
                if token and token not in seen_set:
                    seen_set.add(token)
                    seen.append(token)
                pos += rel_e
        elif isinstance(cur, list):
            obj_id = id(cur)
            if obj_id in visited:
                continue
            visited.add(obj_id)
            stack.extend(reversed(cur))
        elif isinstance(cur, dict):
            obj_id = id(cur)
            if obj_id in visited:
                continue
            visited.add(obj_id)
            stack.extend(reversed(list(cur.values())))


def find_unresolved_placeholders(value: Any) -> list[str]:
    """Return ordered unique variable/function tokens still wrapped in {{...}} after rendering."""
    seen: list[str] = []
    _collect_unresolved(value, seen)
    return seen
