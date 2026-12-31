from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

import yaml

from burnbox.errors import RuleError
from burnbox.models import DetectionSuite, TelemetryEvent, TelemetryKind

SIGMA_SUFFIXES = {".yml", ".yaml"}
CORRELATION_FIELD = "burnbox_correlation_id"


@dataclass(frozen=True)
class RuleSource:
    title: str
    text: str
    is_sigma: bool
    path: Path | None = None

    @classmethod
    def from_file(cls, path: Path) -> RuleSource:
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as error:
            raise RuleError(f"cannot read rule {path}: {error.strerror}") from error
        is_sigma = path.suffix.lower() in SIGMA_SUFFIXES
        return cls(_title(text, path.stem) if is_sigma else path.stem, text, is_sigma, path)

    @classmethod
    def from_inline(cls, rule: str | dict[str, Any], fallback_title: str) -> RuleSource:
        if isinstance(rule, dict):
            return cls(str(rule.get("title", fallback_title)), yaml.safe_dump(rule, sort_keys=False), True)
        parsed = _parse_mapping(rule)
        if parsed is not None and "detection" in parsed:
            return cls(str(parsed.get("title", fallback_title)), rule, True)
        return cls(fallback_title, rule, False)

    @classmethod
    def from_suite(cls, suite: DetectionSuite, base_dir: Path) -> RuleSource:
        if suite.rule_path:
            return cls.from_file(base_dir / suite.rule_path)
        assert suite.rule_inline is not None
        return cls.from_inline(suite.rule_inline, suite.name)

    def native_query(self, suffix: str) -> str:
        if not self.is_sigma:
            return self.text.strip()
        sidecar = self.path.with_suffix(suffix) if self.path else None
        if sidecar and sidecar.exists():
            return sidecar.read_text(encoding="utf-8").strip()
        raise RuleError(
            f"rule {self.title!r} is Sigma, but this verifier runs native queries",
            f"Convert it with your Sigma converter and save the query next to the rule with a {suffix} suffix.",
        )


@dataclass(frozen=True)
class QueryWindow:
    start: datetime
    end: datetime
    host: str = ""
    correlation_id: str = ""


@dataclass(frozen=True)
class Verdict:
    fired: bool
    matched: list[TelemetryEvent] = field(default_factory=list)
    explanation: str = ""
    warnings: list[str] = field(default_factory=list)


class TelemetryVerifier(ABC):
    kind: TelemetryKind

    @abstractmethod
    def evaluate(self, rule: RuleSource, events: list[TelemetryEvent], window: QueryWindow) -> Verdict: ...

    def check_rule(self, rule: RuleSource) -> None:
        return None


def _parse_mapping(text: str) -> dict[str, Any] | None:
    try:
        parsed = yaml.safe_load(text)
    except yaml.YAMLError:
        return None
    return parsed if isinstance(parsed, dict) else None


def _title(text: str, fallback: str) -> str:
    parsed = _parse_mapping(text)
    return str(parsed.get("title", fallback)) if parsed else fallback
