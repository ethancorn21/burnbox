from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from burnbox.drivers.base import (
    DEFAULT_BOOT_TIMEOUT,
    DEFAULT_EXEC_TIMEOUT,
    LabDriver,
    lab_profile,
    new_correlation_id,
    require_snapshot_name,
    resource_name,
)
from burnbox.envfile import Redactor
from burnbox.errors import BurnboxError, DriverError
from burnbox.models import (
    DoctorCheck,
    DriverKind,
    ExecResult,
    HttpIngestOptions,
    IngestFormat,
    LabInstance,
    TelemetryEvent,
    is_header_value,
    utcnow,
)
from burnbox.procs import CommandResult
from burnbox.sensors.base import SensorAdapter
from burnbox.telemetry.base import CORRELATION_FIELD
from burnbox.telemetry.sigma import HARNESS_KEY, INGESTED_SOURCE
from burnbox.templates import RenderedEvent, render_event_spec

HTTP_SHELL = "http"
SOURCE_NAME = "burnbox"
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
HEC_FORMATS = {IngestFormat.logscale_hec, IngestFormat.splunk_hec}
RESPONSE_LIMIT = 300
NO_GUEST_HINT = (
    "Send JSON events instead, for example "
    '\'{"template": "entra.signin", "overrides": {"location.countryOrRegion": "RU"}}\'.'
)


@dataclass(frozen=True)
class Target:
    url: str
    headers: dict[str, str]


def parse_events(text: str) -> list[dict[str, Any]]:
    try:
        parsed = json.loads(text)
    except ValueError as error:
        raise DriverError(f"http-ingest needs a JSON event or a list of events: {error}", NO_GUEST_HINT) from error
    return parsed if isinstance(parsed, list) else [parsed]


def _text(value: Any) -> str | None:
    return value if isinstance(value, str) else None


class HttpIngestDriver(LabDriver):
    kind = DriverKind.http_ingest
    supports_sensors = False
    supports_events = True

    def is_simulated(self, lab: LabInstance) -> bool:
        return lab_profile(lab).ingest_options().dry_run

    def up(self, lab: LabInstance) -> LabInstance:
        options = lab_profile(lab).ingest_options()
        lab.metadata |= {
            "hostname": options.host or resource_name(lab),
            "mode": "dry-run" if options.dry_run else "live",
            "ingest_format": options.format.value,
            "snapshots": [],
        }
        if options.dry_run:
            return lab
        target = self._target(options)
        lab.metadata["ingest_host"] = urlsplit(target.url).hostname
        if options.auth_header not in target.headers:
            lab.metadata["warnings"].append(f"{options.token_env} is not set, so events are sent without a token.")
        return lab

    def _target(self, options: HttpIngestOptions) -> Target:
        url = self.env.get(options.endpoint_env, "").strip()
        if not url:
            raise DriverError(
                f"{options.endpoint_env} is not set",
                "Put the URL of a dedicated SIEM test connector in .env, or set driver_options.dry_run: true.",
            )
        self._check_url(url, options.endpoint_env)
        token = self.env.get(options.token_env, "").strip()
        if not token and options.format is not IngestFormat.generic:
            raise DriverError(
                f"{options.token_env} is not set",
                f"Put the ingest token for the {options.format.value} test connector in .env.",
            )
        if not is_header_value(token):
            raise DriverError(f"{options.token_env} has characters that are not allowed in an HTTP header")
        auth = {options.auth_header: f"{options.token_prefix}{token}"} if token else {}
        return Target(url, {**options.extra_headers, **auth})

    def _check_url(self, url: str, name: str) -> None:
        try:
            parts = urlsplit(url)
            host, _ = parts.hostname, parts.port
        except ValueError:
            host = None
        if not host or any(char.isspace() for char in url):
            raise DriverError(f"{name} is not a valid URL")
        if parts.username is not None or parts.password is not None:
            raise DriverError(f"{name} must not contain a login", "Put the token in the token_env variable.")
        if parts.scheme != "https" and not (parts.scheme == "http" and host in LOCAL_HOSTS):
            raise DriverError(f"{name} must start with https://", "Plain http:// is allowed only for localhost.")

    def identify(self, lab: LabInstance) -> LabInstance:
        return lab

    def exec(
        self,
        lab: LabInstance,
        command: str,
        shell: str | None,
        sensor: SensorAdapter,
        correlation_id: str | None = None,
        timeout: float = DEFAULT_EXEC_TIMEOUT,
    ) -> ExecResult:
        if shell is not None:
            raise DriverError("http-ingest has no shell", NO_GUEST_HINT)
        return self.send_events(lab, parse_events(command), correlation_id, timeout)

    def send_events(
        self,
        lab: LabInstance,
        events: list[dict[str, Any]],
        correlation_id: str | None = None,
        timeout: float = DEFAULT_EXEC_TIMEOUT,
    ) -> ExecResult:
        self._require_running(lab)
        if not events:
            raise DriverError("no events to send", NO_GUEST_HINT)
        options = lab_profile(lab).ingest_options()
        correlation = correlation_id or new_correlation_id()
        markers = {"burnbox_test": True, "burnbox_lab_id": lab.lab_id, CORRELATION_FIELD: correlation}
        started = utcnow()
        rendered = self._render(events, started, markers if options.test_marker else {})
        bodies = self._bodies(options, str(lab.metadata["hostname"]), rendered, markers)
        output = self._preview(options, bodies) if options.dry_run else self._post(options, bodies, timeout)
        moments = [item.timestamp for item in rendered]
        return ExecResult(
            lab_id=lab.lab_id,
            command=json.dumps(events, ensure_ascii=False, separators=(",", ":"), default=str),
            shell=HTTP_SHELL,
            correlation_id=correlation,
            started_at=min(started, min(moments).replace(microsecond=0)),
            finished_at=max(utcnow(), *moments),
            exit_code=0,
            stdout=output,
            simulated=options.dry_run,
            events=[self._telemetry(lab, options, item, correlation) for item in rendered],
        )

    def _render(self, events: list[dict[str, Any]], now: datetime, markers: dict[str, Any]) -> list[RenderedEvent]:
        try:
            return [render_event_spec(item, now, markers) for item in events]
        except BurnboxError as error:
            raise DriverError(error.message, error.hint) from error

    def _bodies(
        self, options: HttpIngestOptions, host: str, rendered: list[RenderedEvent], markers: dict[str, Any]
    ) -> list[Any]:
        if options.format in HEC_FORMATS:
            return [self._hec_body(options, host, item, markers) for item in rendered]
        if options.format is IngestFormat.sentinel_dcr:
            return [[{"TimeGenerated": item.timestamp.isoformat(), **item.payload} for item in rendered]]
        return [item.payload for item in rendered]

    def _hec_body(
        self, options: HttpIngestOptions, host: str, item: RenderedEvent, markers: dict[str, Any]
    ) -> dict[str, Any]:
        body = {
            "time": int(item.timestamp.timestamp() * 1000) / 1000,
            "host": host,
            "source": SOURCE_NAME,
            "event": item.payload,
            "fields": {name: "true" if value is True else value for name, value in markers.items()},
        }
        return {**body, "sourcetype": options.sourcetype} if options.sourcetype else body

    def _preview(self, options: HttpIngestOptions, bodies: list[Any]) -> str:
        headers = {
            **options.extra_headers,
            options.auth_header: f"{options.token_prefix}[redacted:{options.token_env}]",
            "Content-Type": "application/json",
        }
        requests = [
            {"method": "POST", "url": f"${options.endpoint_env}", "headers": headers, "body": body} for body in bodies
        ]
        return json.dumps({"dry_run": True, "requests": requests}, indent=2, ensure_ascii=False)

    def _post(self, options: HttpIngestOptions, bodies: list[Any], timeout: float) -> str:
        target = self._target(options)
        redactor = Redactor(self.env, (options.token_env,))
        statuses = []
        for index, body in enumerate(bodies):
            progress = f"request {index + 1} of {len(bodies)}"
            try:
                response = self.transport(
                    "POST",
                    target.url,
                    headers=target.headers,
                    json_body=body,
                    timeout=min(options.timeout_seconds, timeout),
                )
            except BurnboxError as error:
                raise DriverError(f"{progress} failed: {redactor.text(error.message)}", error.hint) from None
            if not 200 <= response.status < 300:
                detail = redactor.text(response.text)[:RESPONSE_LIMIT]
                raise DriverError(
                    f"{progress} failed: the ingest endpoint returned HTTP {response.status}: {detail}",
                    self._status_hint(options, response.status),
                )
            statuses.append(response.status)
        return json.dumps(
            {
                "dry_run": False,
                "format": options.format.value,
                "ingest_host": urlsplit(target.url).hostname,
                "http_statuses": statuses,
            }
        )

    def _status_hint(self, options: HttpIngestOptions, status: int) -> str:
        if status in (401, 403):
            return f"Check that {options.token_env} is current and may write to this test connector."
        if 300 <= status < 400 or status == 404:
            return f"Check the full path in {options.endpoint_env}. Redirects are not followed."
        if status == 413:
            return "Send fewer or smaller events."
        return ""

    def _telemetry(
        self, lab: LabInstance, options: HttpIngestOptions, item: RenderedEvent, correlation_id: str
    ) -> TelemetryEvent:
        origin = {"source": INGESTED_SOURCE, "format": options.format.value, "sent": not options.dry_run}
        return TelemetryEvent(
            timestamp=item.timestamp,
            event_type=item.event_type,
            host=str(lab.metadata["hostname"]),
            os=lab.os,
            image=_text(item.payload.get("Image")),
            command_line=_text(item.payload.get("CommandLine")),
            user=item.user,
            correlation_id=correlation_id,
            raw={**item.payload, HARNESS_KEY: origin},
        )

    def run_case(self, lab: LabInstance, command: str, shell: str, timeout: float) -> CommandResult:
        raise DriverError("http-ingest has no guest to run commands in", NO_GUEST_HINT)

    def run_script(self, lab: LabInstance, script: str, timeout: float = DEFAULT_BOOT_TIMEOUT) -> CommandResult:
        raise DriverError("http-ingest has no guest to run scripts in", NO_GUEST_HINT)

    def copy_in(self, lab: LabInstance, source: Path, destination: str) -> None:
        raise DriverError("http-ingest has no guest to copy files to", NO_GUEST_HINT)

    def snapshot(self, lab: LabInstance, name: str) -> LabInstance:
        lab.metadata["snapshots"] = sorted({*lab.metadata.get("snapshots", []), require_snapshot_name(name)})
        return lab

    def revert(self, lab: LabInstance, name: str) -> LabInstance:
        if name not in lab.metadata.get("snapshots", []):
            raise DriverError(f"lab {lab.lab_id} has no snapshot {name!r}")
        return lab

    def nuke(self, lab: LabInstance) -> None:
        return None

    def doctor(self) -> DoctorCheck:
        defaults = HttpIngestOptions()
        states = [
            f"{name} {'set' if self.env.get(name) else 'not set'}"
            for name in (defaults.endpoint_env, defaults.token_env)
        ]
        return DoctorCheck(name="http-ingest", ok=True, detail=f"always available, {', '.join(states)}")
