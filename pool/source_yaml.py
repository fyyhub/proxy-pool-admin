"""只改动 sources.yaml 中的目标列表项，保留其余来源的格式和注释。"""

import json
from textwrap import indent

import yaml
from yaml import tokens

from .collector import ConfigError, parse_config


def append_source(text: str, source: dict) -> str:
    root = yaml.compose(text, Loader=yaml.SafeLoader)
    if isinstance(root, yaml.SequenceNode) and root.flow_style:
        # 行内列表也可能是 JSON。插在第一项前面，兼容已有的尾随逗号。
        pos = root.value[0].start_mark.index if root.value else root.end_mark.index - 1
        item = json.dumps(source) + ("," if root.value else "")
        return text[:pos] + item + text[pos:]

    newline = "\r\n" if "\r\n" in text else "\n"
    item = yaml.safe_dump([source], sort_keys=False, default_flow_style=None)
    if isinstance(root, yaml.SequenceNode):
        item = indent(item, " " * root.start_mark.column)
        end = root.end_mark.index
    elif isinstance(root, yaml.ScalarNode) and root.value:
        return text[:root.start_mark.index] + json.dumps([source]) + text[root.end_mark.index:]
    else:
        end = root.start_mark.index if root else len(text)
    prefix = text[:end]
    if prefix and not prefix.endswith("\n"):
        prefix += newline
    return prefix + item.replace("\n", newline) + text[end:]


def enable_sources(text: str, entries: list[dict], names: set[str]) -> tuple[str, list[dict]]:
    """只替换目标来源的 enabled 值，保留注释、换行和其他来源的配置。"""
    disabled = [i for i, item in enumerate(entries) if item["name"] in names and not item["enabled"]]
    if not disabled:
        return text, entries
    root = yaml.compose(text, Loader=yaml.SafeLoader)
    spans = set()
    expected = entries.copy()
    for i in disabled:
        expected[i] = {**entries[i], "enabled": 1}
        for key, value in root.value[i].value:
            if key.value == "enabled" and value.tag == "tag:yaml.org,2002:bool":
                spans.add((value.start_mark.index, value.end_mark.index))
    for start, end in sorted(spans, reverse=True):
        text = text[:start] + "true" + text[end:]
    updated = parse_config(text)
    if updated != expected:
        raise ConfigError("无法单独启用目标来源，请检查 sources.yaml 的 enabled 和锚点")
    return text, updated


def _block_spans(text: str) -> list[tuple[int, int]]:
    # 节点的 end_mark 会越过空行和下一项前的注释，用最后一个实值的行尾作边界。
    spans = []
    column = None
    for token in yaml.scan(text):
        if column is None and isinstance(token, tokens.BlockSequenceStartToken):
            column = token.start_mark.column
        if isinstance(token, tokens.BlockEntryToken) and token.start_mark.column == column:
            spans.append((token.start_mark.index - column, token.end_mark.index))
        elif spans and token.end_mark.index > token.start_mark.index and not isinstance(token, tokens.DocumentEndToken):
            spans[-1] = (spans[-1][0], token.end_mark.index)
    for i, (start, end) in enumerate(spans):
        if text[end - 1] != "\n":
            line_end = text.find("\n", end)
            spans[i] = (start, len(text) if line_end == -1 else line_end + 1)
    return spans


def remove_sources(text: str, entries: list[dict], names: set[str]) -> str:
    root = yaml.compose(text, Loader=yaml.SafeLoader)
    if root.flow_style:
        spans = []
        for node in root.value:
            end = node.end_mark.index
            comma = text[end:].lstrip()
            if comma.startswith(","):
                end = len(text) - len(comma) + 1
            spans.append((node.start_mark.index, end))
    else:
        spans = _block_spans(text)

    if len(spans) != len(entries):
        raise ConfigError("无法定位 sources.yaml 中的来源")
    parts = []
    cursor = 0
    for entry, (start, end) in zip(entries, spans):
        if entry["name"] in names:
            parts.append(text[cursor:start])
            if not root.flow_style and len(names) == len(entries) and cursor == 0:
                parts.append("[]\r\n" if "\r\n" in text else "[]\n")
            cursor = end
    parts.append(text[cursor:])
    return "".join(parts)
