from __future__ import annotations

from typing import Any

from burnbox.errors import ConfigError


def _lookup(mapping: dict[Any, Any], name: str) -> list[Any]:
    if name in mapping:
        return [mapping[name]]
    lowered = name.lower()
    return next(([value] for key, value in mapping.items() if str(key).lower() == lowered), [])


def _walk(value: Any, parts: list[str]) -> list[Any]:
    if not parts:
        return [value]
    head, *rest = parts
    if isinstance(value, dict):
        return [found for item in _lookup(value, head) for found in _walk(item, rest)]
    if isinstance(value, list):
        if head.isdecimal():
            return _walk(value[int(head)], rest) if int(head) < len(value) else []
        return [found for item in value for found in _walk(item, parts)]
    return []


def read_path(document: dict[Any, Any], path: str) -> list[Any]:
    literal = _lookup(document, path)
    return literal or (_walk(document, path.split(".")) if "." in path else [])


def _list_index(items: list[Any], part: str, path: str) -> int:
    if not part.isdecimal() or int(part) > len(items):
        raise ConfigError(
            f"override {path!r} does not fit a list of {len(items)} item(s) at {part!r}",
            "Use the item number, for example targetResources.0.displayName. The next free number adds an item.",
        )
    if int(part) == len(items):
        items.append(None)
    return int(part)


def write_path(document: dict[str, Any], path: str, value: Any) -> None:
    parts = path.split(".")
    if not all(parts):
        raise ConfigError(f"invalid override path {path!r}", "Use dots between names, for example location.city.")
    target: Any = document
    for part in parts[:-1]:
        key: Any = _list_index(target, part, path) if isinstance(target, list) else part
        child = target[key] if isinstance(target, list) else target.get(key)
        if child is None:
            child = target[key] = {}
        if not isinstance(child, dict | list):
            raise ConfigError(f"override {path!r} goes through {part!r}, which holds a plain value")
        target = child
    target[_list_index(target, parts[-1], path) if isinstance(target, list) else parts[-1]] = value
