"""受控有界 YAML SafeLoader（防止 Billion Laughs 锚点炸弹与超深递归）。"""

from __future__ import annotations

from typing import Any

import yaml


class _BoundedSafeLoader(yaml.SafeLoader):
    """限制 YAML 别名数与展开节点估算总量的安全加载器，拦截 Billion Laughs 指数炸弹。"""

    def __init__(
        self,
        stream: Any,
        *,
        max_aliases: int = 200,
        max_nodes: int = 50_000,
    ) -> None:
        super().__init__(stream)
        self._max_aliases = max(1, int(max_aliases))
        self._max_nodes = max(1, int(max_nodes))
        self._alias_count = 0
        self._expanded_nodes = 0
        self._node_weights: dict[int, int] = {}

    def compose_node(self, parent: yaml.nodes.Node | None, index: Any) -> yaml.nodes.Node:
        if self.check_event(yaml.AliasEvent):
            event = self.peek_event()
            anchor = getattr(event, "anchor", None)
            self._alias_count += 1
            if self._alias_count > self._max_aliases:
                raise ValueError("YAML alias/node expansion limit exceeded")
            target = self.anchors.get(anchor)
            weight = self._node_weights.get(id(target), 1) if target is not None else 1
            self._expanded_nodes += weight
            if self._expanded_nodes > self._max_nodes:
                raise ValueError("YAML alias/node expansion limit exceeded")
            return super().compose_node(parent, index)

        self._expanded_nodes += 1
        if self._expanded_nodes > self._max_nodes:
            raise ValueError("YAML alias/node expansion limit exceeded")
        before = self._expanded_nodes
        node = super().compose_node(parent, index)
        self._node_weights[id(node)] = max(1, self._expanded_nodes - before + 1)
        return node


def safe_load_yaml_bounded(
    stream_or_text: str | bytes,
    *,
    max_aliases: int = 200,
    max_nodes: int = 50_000,
) -> Any:
    """带别名数量与节点展开上限的 YAML 安全解析器。"""
    loader = _BoundedSafeLoader(
        stream_or_text,
        max_aliases=max_aliases,
        max_nodes=max_nodes,
    )
    try:
        return loader.get_single_data()
    finally:
        loader.dispose()


def safe_load_all_yaml_bounded(
    stream_or_text: str | bytes,
    *,
    max_aliases: int = 200,
    max_nodes: int = 50_000,
) -> list[Any]:
    """带别名数量与节点展开上限的多文档 YAML 安全解析器。"""
    loader = _BoundedSafeLoader(
        stream_or_text,
        max_aliases=max_aliases,
        max_nodes=max_nodes,
    )
    try:
        docs: list[Any] = []
        while loader.check_data():
            docs.append(loader.get_data())
        return docs
    finally:
        loader.dispose()
