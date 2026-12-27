"""受控有界 YAML SafeLoader（防止 Billion Laughs 锚点炸弹与超深递归）。"""

from __future__ import annotations

from typing import Any

import yaml


class _BoundedSafeLoader(yaml.SafeLoader):
    """限制 YAML 别名数、嵌套深度、循环锚点与展开节点总量的安全加载器。"""

    def __init__(
        self,
        stream: Any,
        *,
        max_aliases: int = 200,
        max_nodes: int = 50_000,
        max_depth: int = 64,
    ) -> None:
        super().__init__(stream)
        self._max_aliases = max(1, int(max_aliases))
        self._max_nodes = max(1, int(max_nodes))
        self._max_depth = max(1, int(max_depth))
        self._alias_count = 0
        self._expanded_nodes = 0
        self._depth = 0
        self._active_anchors: set[str] = set()
        self._node_weights: dict[int, int] = {}

    def compose_node(self, parent: yaml.nodes.Node | None, index: Any) -> yaml.nodes.Node:
        self._depth += 1
        if self._depth > self._max_depth:
            raise ValueError("YAML nesting depth limit exceeded")
        anchor_name: str | None = None
        try:
            if self.check_event(yaml.AliasEvent):
                event = self.peek_event()
                anchor = getattr(event, "anchor", None)
                if isinstance(anchor, str) and anchor in self._active_anchors:
                    raise ValueError("Cyclic YAML anchor reference detected")
                self._alias_count += 1
                if self._alias_count > self._max_aliases:
                    raise ValueError("YAML alias/node expansion limit exceeded")
                target = self.anchors.get(anchor)
                weight = self._node_weights.get(id(target), 1) if target is not None else 1
                self._expanded_nodes += weight
                if self._expanded_nodes > self._max_nodes:
                    raise ValueError("YAML alias/node expansion limit exceeded")
                return super().compose_node(parent, index)

            event = self.peek_event()
            raw_anchor = getattr(event, "anchor", None)
            if isinstance(raw_anchor, str) and raw_anchor:
                anchor_name = raw_anchor
                self._active_anchors.add(anchor_name)

            self._expanded_nodes += 1
            if self._expanded_nodes > self._max_nodes:
                raise ValueError("YAML alias/node expansion limit exceeded")
            before = self._expanded_nodes
            node = super().compose_node(parent, index)
            self._node_weights[id(node)] = max(1, self._expanded_nodes - before + 1)
            return node
        finally:
            if anchor_name is not None:
                self._active_anchors.discard(anchor_name)
            self._depth -= 1


def safe_load_yaml_bounded(
    stream_or_text: str | bytes,
    *,
    max_aliases: int = 200,
    max_nodes: int = 50_000,
    max_depth: int = 64,
) -> Any:
    """带别名数量、嵌套深度、循环锚点与节点展开上限的 YAML 安全解析器。"""
    loader = _BoundedSafeLoader(
        stream_or_text,
        max_aliases=max_aliases,
        max_nodes=max_nodes,
        max_depth=max_depth,
    )
    try:
        return loader.get_single_data()
    except RecursionError as exc:
        raise ValueError("YAML nesting depth limit exceeded") from exc
    finally:
        loader.dispose()


def safe_load_all_yaml_bounded(
    stream_or_text: str | bytes,
    *,
    max_aliases: int = 200,
    max_nodes: int = 50_000,
    max_depth: int = 64,
) -> list[Any]:
    """带别名数量、嵌套深度、循环锚点与节点展开上限的多文档 YAML 安全解析器。"""
    loader = _BoundedSafeLoader(
        stream_or_text,
        max_aliases=max_aliases,
        max_nodes=max_nodes,
        max_depth=max_depth,
    )
    try:
        docs: list[Any] = []
        while loader.check_data():
            docs.append(loader.get_data())
        return docs
    except RecursionError as exc:
        raise ValueError("YAML nesting depth limit exceeded") from exc
    finally:
        loader.dispose()
