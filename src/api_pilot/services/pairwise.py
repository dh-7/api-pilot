"""Zero-dependency deterministic IPOG pairwise combination generator for API testing."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any


def generate_pairwise_combinations(
    factors: Mapping[str, Sequence[Any]],
    *,
    max_rows: int = 32,
) -> list[dict[str, Any]]:
    """Generate compact deterministic pairwise (t=2) combinations via greedy IPOG."""
    ordered_factors: list[tuple[str, list[Any]]] = []
    for key, values in factors.items():
        deduped: list[Any] = []
        for val in values:
            if val not in deduped:
                deduped.append(val)
        if len(deduped) >= 2:
            ordered_factors.append((str(key), deduped))

    if len(ordered_factors) < 2 or max_rows <= 0:
        return []

    # Sort descending by domain size (standard IPOG heuristic for fewer rows)
    ordered_factors.sort(key=lambda item: (-len(item[1]), item[0]))

    # Start with Cartesian product of first 2 factors
    f0_name, f0_vals = ordered_factors[0]
    f1_name, f1_vals = ordered_factors[1]
    rows: list[dict[str, Any]] = []
    for v0 in f0_vals:
        for v1 in f1_vals:
            rows.append({f0_name: v0, f1_name: v1})
            if len(rows) >= max_rows:
                break
        if len(rows) >= max_rows:
            break

    # Extend horizontally and vertically for each subsequent factor
    for idx in range(2, len(ordered_factors)):
        fname, fvals = ordered_factors[idx]
        prev_factors = ordered_factors[:idx]

        # All pairs (prev_factor_name, prev_val_idx, cur_val_idx) to cover
        uncovered: set[tuple[str, int, int]] = set()
        prev_val_to_idx: dict[str, list[Any]] = {name: vals for name, vals in prev_factors}
        for p_name, p_vals in prev_factors:
            for p_vi in range(len(p_vals)):
                for c_vi in range(len(fvals)):
                    uncovered.add((p_name, p_vi, c_vi))

        # Horizontal growth: pick value covering max uncovered pairs for each existing row
        for row in rows:
            best_vi = 0
            best_gain = -1
            for c_vi in range(len(fvals)):
                gain = 0
                for p_name, _p_vals in prev_factors:
                    p_vi = prev_val_to_idx[p_name].index(row[p_name])
                    if (p_name, p_vi, c_vi) in uncovered:
                        gain += 1
                if gain > best_gain:
                    best_gain = gain
                    best_vi = c_vi
            row[fname] = fvals[best_vi]
            for p_name, _p_vals in prev_factors:
                p_vi = prev_val_to_idx[p_name].index(row[p_name])
                uncovered.discard((p_name, p_vi, best_vi))

        # Vertical growth: add minimal rows to cover remaining pairs up to max_rows
        while uncovered and len(rows) < max_rows:
            seed_p_name, seed_p_vi, seed_c_vi = min(uncovered)
            new_row: dict[str, Any] = {
                seed_p_name: prev_val_to_idx[seed_p_name][seed_p_vi],
                fname: fvals[seed_c_vi],
            }
            for p_name, p_vals in prev_factors:
                if p_name in new_row:
                    continue
                best_p_vi = 0
                best_p_gain = -1
                for p_vi in range(len(p_vals)):
                    gain = 1 if (p_name, p_vi, seed_c_vi) in uncovered else 0
                    if gain > best_p_gain:
                        best_p_gain = gain
                        best_p_vi = p_vi
                new_row[p_name] = p_vals[best_p_vi]

            rows.append(new_row)
            for p_name, _p_vals in prev_factors:
                p_vi = prev_val_to_idx[p_name].index(new_row[p_name])
                uncovered.discard((p_name, p_vi, seed_c_vi))

    return rows[:max_rows]
