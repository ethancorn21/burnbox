from __future__ import annotations

from collections.abc import Callable
from typing import Any

from detbench.errors import VerifierError
from detbench.models import TelemetryKind
from detbench.telemetry.base import QueryWindow
from detbench.telemetry.logscale import RemoteSearchVerifier

Searcher = Callable[[str, QueryWindow], list[dict[str, Any]]]


class PluggableSearchVerifier(RemoteSearchVerifier):
    def __init__(self, searcher: Searcher | None = None, **options: Any) -> None:
        super().__init__(**options)
        self.searcher = searcher

    def search(self, query: str, window: QueryWindow) -> list[dict[str, Any]]:
        if self.searcher is None:
            raise VerifierError(
                f"the {self.kind.value} verifier is an adapter without a search client",
                f"Subclass {type(self).__name__} and override search(), or pass searcher=.",
            )
        return self.searcher(query, window)


class SplunkVerifier(PluggableSearchVerifier):
    kind = TelemetryKind.splunk
    query_suffix = ".spl"

    def __init__(self, index: str = "main", searcher: Searcher | None = None, **options: Any) -> None:
        super().__init__(searcher, **options)
        self.index = index

    def scope_query(self, query: str, window: QueryWindow) -> str:
        if query.lstrip().startswith("|"):
            return query
        body = query.strip().removeprefix("search ")
        host = window.host.replace("\\", "\\\\").replace('"', '\\"')
        return f'search index="{self.index}" host="{host}" {body}'


class SentinelVerifier(PluggableSearchVerifier):
    kind = TelemetryKind.sentinel
    query_suffix = ".kql"
