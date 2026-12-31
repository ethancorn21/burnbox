from __future__ import annotations

import time
from abc import abstractmethod
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

from burnbox.errors import VerifierError
from burnbox.httpclient import HttpTransport, urllib_transport
from burnbox.models import OSKind, TelemetryEvent, TelemetryKind
from burnbox.telemetry.base import CORRELATION_FIELD, QueryWindow, RuleSource, TelemetryVerifier, Verdict

QUERY_JOB_TIMEOUT_SECONDS = 120.0
QUERY_JOB_POLL_SECONDS = 1.0


def _first(row: dict[str, Any], *names: str) -> Any:
    return next((row[name] for name in names if row.get(name) not in (None, "")), None)


def _timestamp(value: Any, fallback: datetime) -> datetime:
    try:
        return datetime.fromtimestamp(float(value) / 1000, UTC)
    except (TypeError, ValueError, OverflowError, OSError):
        return fallback


def row_to_event(row: dict[str, Any], window: QueryWindow) -> TelemetryEvent:
    platform = str(_first(row, "event_platform", "os") or "").lower()
    port = _first(row, "RemotePort", "DestinationPort")
    return TelemetryEvent(
        timestamp=_timestamp(_first(row, "@timestamp", "timestamp"), window.start),
        event_type=str(_first(row, "#event_simpleName", "event_simpleName") or "siem_result"),
        host=str(_first(row, "ComputerName", "host") or window.host),
        os=OSKind.windows if platform.startswith("win") else OSKind.linux,
        image=_first(row, "ImageFileName", "Image"),
        command_line=_first(row, "CommandLine"),
        parent_image=_first(row, "ParentBaseFileName", "ParentImage"),
        user=_first(row, "UserName", "User"),
        target_filename=_first(row, "TargetFileName", "TargetFilename"),
        dest_ip=_first(row, "RemoteAddressIP4", "RemoteAddressIP6", "DestinationIp"),
        dest_port=int(port) if str(port or "").isdigit() else None,
        raw=row,
    )


def _scope(window: QueryWindow) -> str:
    if window.correlation_id:
        return f"with {CORRELATION_FIELD} {window.correlation_id!r}"
    return f"on host {window.host!r}"


class RemoteSearchVerifier(TelemetryVerifier):
    query_suffix = ".txt"

    def __init__(
        self,
        ingest_timeout: float = 180.0,
        poll_interval: float = 10.0,
        clock: Callable[[], float] = time.time,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.ingest_timeout = ingest_timeout
        self.poll_interval = poll_interval
        self.clock = clock
        self.sleep = sleep

    @abstractmethod
    def search(self, query: str, window: QueryWindow) -> list[dict[str, Any]]: ...

    def scope_query(self, query: str, window: QueryWindow) -> str:
        return query

    def check_rule(self, rule: RuleSource) -> None:
        rule.native_query(self.query_suffix)

    def evaluate(self, rule: RuleSource, events: list[TelemetryEvent], window: QueryWindow) -> Verdict:
        query = self.scope_query(rule.native_query(self.query_suffix), window)
        deadline = min(window.end.timestamp(), self.clock()) + self.ingest_timeout
        while True:
            rows = self.search(query, window)
            if rows:
                matched = [row_to_event(row, window) for row in rows]
                return Verdict(True, matched, f"{self.kind.value} returned {len(rows)} result(s).")
            remaining = deadline - self.clock()
            if remaining <= 0:
                return Verdict(
                    False,
                    [],
                    f"{self.kind.value} returned nothing for {window.start:%H:%M:%S} to {window.end:%H:%M:%S} UTC "
                    f"{_scope(window)} after waiting {self.ingest_timeout:g}s for ingest.\nQuery: {query}",
                )
            self.sleep(min(self.poll_interval, remaining))


class LogScaleVerifier(RemoteSearchVerifier):
    kind = TelemetryKind.logscale
    query_suffix = ".cql"

    def __init__(
        self,
        base_url: str,
        repository: str,
        token: str,
        transport: HttpTransport = urllib_transport,
        host_field: str = "ComputerName",
        **options: Any,
    ) -> None:
        super().__init__(**options)
        if not base_url.startswith("https://") and not base_url.startswith("http://localhost"):
            raise VerifierError("the LogScale URL must start with https://")
        self.jobs_url = f"{base_url.rstrip('/')}/api/v1/repositories/{quote(repository, safe='')}/queryjobs"
        self.token = token
        self.transport = transport
        self.host_field = host_field

    def scope_query(self, query: str, window: QueryWindow) -> str:
        if window.correlation_id:
            return f'{CORRELATION_FIELD}="{window.correlation_id}" | {query}'
        if not window.host:
            return query
        host = window.host.replace("\\", "\\\\").replace('"', '\\"')
        return f'{self.host_field}="{host}" | {query}'

    def _call(self, method: str, url: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        response = self.transport(method, url, headers={"Authorization": f"Bearer {self.token}"}, json_body=body)
        if response.status in (401, 403):
            raise VerifierError(
                f"LogScale refused the token (HTTP {response.status})",
                "Check that the token is current and may search this repository.",
            )
        if response.status == 404:
            raise VerifierError("LogScale repository or query job not found", "Check the URL and repo_or_index.")
        if not 200 <= response.status < 300:
            raise VerifierError(f"LogScale returned HTTP {response.status}: {response.text[:300]}")
        payload = response.json()
        if not isinstance(payload, dict):
            raise VerifierError("LogScale returned an unexpected response body")
        return payload

    def search(self, query: str, window: QueryWindow) -> list[dict[str, Any]]:
        job = self._call(
            "POST",
            self.jobs_url,
            {
                "queryString": query,
                "start": int(window.start.timestamp() * 1000),
                "end": int(window.end.timestamp() * 1000) + 1,
                "isLive": False,
            },
        )
        job_id = job.get("id")
        if not job_id:
            raise VerifierError("LogScale did not return a query job id")
        deadline = self.clock() + QUERY_JOB_TIMEOUT_SECONDS
        while True:
            result = self._call("GET", f"{self.jobs_url}/{quote(str(job_id), safe='')}")
            if result.get("cancelled"):
                raise VerifierError("LogScale cancelled the query job")
            if result.get("done"):
                return list(result.get("events") or [])
            if self.clock() >= deadline:
                raise VerifierError(f"LogScale query did not finish in {QUERY_JOB_TIMEOUT_SECONDS:g}s")
            self.sleep(QUERY_JOB_POLL_SECONDS)
