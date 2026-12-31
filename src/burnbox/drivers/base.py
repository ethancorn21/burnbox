from __future__ import annotations

import re
import secrets
import time
from abc import ABC, abstractmethod
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from burnbox.derive import Origin, derive_events, resolve_shell
from burnbox.errors import DriverError
from burnbox.httpclient import HttpTransport, urllib_transport
from burnbox.models import (
    DoctorCheck,
    DriverKind,
    ExecResult,
    LabInstance,
    LabProfile,
    LabStatus,
    OSKind,
    TelemetryEvent,
    utcnow,
)
from burnbox.procs import CommandResult, CommandRunner, ToolMissingError, run_command
from burnbox.sensors.base import SensorAdapter

DEFAULT_EXEC_TIMEOUT = 120.0
DEFAULT_BOOT_TIMEOUT = 300.0
READY_POLL_SECONDS = 2.0
OUTPUT_LIMIT = 4000
EVENTS_HINT = "Use a profile with driver: http-ingest, for example identity-local."
SNAPSHOT_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,39}$")


def new_correlation_id() -> str:
    return f"case-{secrets.token_hex(6)}"


def lab_profile(lab: LabInstance) -> LabProfile:
    return LabProfile.model_validate(lab.metadata["profile"])


def resource_name(lab: LabInstance) -> str:
    return f"burnbox-{lab.lab_id}"


def require_snapshot_name(name: str) -> str:
    if not SNAPSHOT_NAME.fullmatch(name):
        raise DriverError(f"invalid snapshot name: {name!r}", "Use letters, digits, '.', '_' and '-', 40 at most.")
    return name


class LabDriver(ABC):
    kind: DriverKind
    tool: str = ""
    missing_tool_hint: str = ""
    supports_sensors = True
    supports_events = False

    def __init__(
        self,
        state_dir: Path,
        env: Mapping[str, str],
        runner: CommandRunner = run_command,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
        transport: HttpTransport = urllib_transport,
    ) -> None:
        self.state_dir = state_dir
        self.env = env
        self.runner = runner
        self.sleep = sleep
        self.clock = clock
        self.transport = transport

    @abstractmethod
    def up(self, lab: LabInstance) -> LabInstance: ...

    @abstractmethod
    def run_case(self, lab: LabInstance, command: str, shell: str, timeout: float) -> CommandResult: ...

    @abstractmethod
    def run_script(self, lab: LabInstance, script: str, timeout: float = DEFAULT_BOOT_TIMEOUT) -> CommandResult: ...

    @abstractmethod
    def copy_in(self, lab: LabInstance, source: Path, destination: str) -> None: ...

    @abstractmethod
    def snapshot(self, lab: LabInstance, name: str) -> LabInstance: ...

    @abstractmethod
    def revert(self, lab: LabInstance, name: str) -> LabInstance: ...

    @abstractmethod
    def nuke(self, lab: LabInstance) -> None: ...

    @abstractmethod
    def doctor(self) -> DoctorCheck: ...

    def is_simulated(self, lab: LabInstance) -> bool:
        return False

    def exclusive_resource(self, profile: LabProfile) -> str | None:
        return None

    def identify(self, lab: LabInstance) -> LabInstance:
        windows = lab.os is OSKind.windows
        command, shell = ("hostname & whoami", "cmd") if windows else ("hostname; id -un", "sh")
        result = self.run_case(lab, command, shell, DEFAULT_EXEC_TIMEOUT)
        lines = [line.strip() for line in result.stdout.splitlines() if line.strip()]
        if len(lines) >= 2:
            lab.metadata["hostname"], lab.metadata["user"] = lines[0], lines[1]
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
        self._require_running(lab)
        chosen_shell = resolve_shell(lab.os, shell)
        correlation = correlation_id or new_correlation_id()
        simulated = self.is_simulated(lab)
        cursor = self._sensor_cursor(lab, sensor) if self.supports_sensors else ""
        started = utcnow()
        result = self.run_case(lab, command, chosen_shell, timeout)
        finished = utcnow()
        origin = Origin(
            os=lab.os,
            host=str(lab.metadata.get("hostname", "")),
            user=str(lab.metadata.get("user", "")),
            at=started,
            correlation_id=correlation,
            source="simulated" if simulated else "derived-from-command",
            side_effects=simulated,
        )
        observed = self.collect_telemetry(lab, sensor, cursor) if self.supports_sensors else []
        derived = (
            []
            if sensor.replaces_derived_events and self.supports_sensors
            else derive_events(origin, command, chosen_shell)
        )
        if derived:
            derived[0].raw["burnbox"] |= {
                "exit_code": result.exit_code,
                "stdout": result.stdout[:OUTPUT_LIMIT],
                "stderr": result.stderr[:OUTPUT_LIMIT],
            }
        return ExecResult(
            lab_id=lab.lab_id,
            command=command,
            shell=chosen_shell,
            correlation_id=correlation,
            started_at=started,
            finished_at=finished,
            exit_code=result.exit_code,
            stdout=result.stdout,
            stderr=result.stderr,
            simulated=simulated,
            timed_out=result.timed_out,
            events=[*derived, *(event.model_copy(update={"correlation_id": correlation}) for event in observed)],
        )

    def send_events(
        self,
        lab: LabInstance,
        events: list[dict[str, Any]],
        correlation_id: str | None = None,
        timeout: float = DEFAULT_EXEC_TIMEOUT,
    ) -> ExecResult:
        raise DriverError(f"the {self.kind.value} driver runs commands and cannot send events", EVENTS_HINT)

    def _require_running(self, lab: LabInstance) -> None:
        if lab.status is not LabStatus.running:
            raise DriverError(f"lab {lab.lab_id} is {lab.status.value}, not running")

    def _sensor_cursor(self, lab: LabInstance, sensor: SensorAdapter) -> str:
        result = self.run_script(lab, sensor.render_cursor(), DEFAULT_EXEC_TIMEOUT)
        if not result.ok:
            raise DriverError(f"cannot read the telemetry position in the lab: {result.output[:300]}")
        return result.stdout.strip()

    def collect_telemetry(self, lab: LabInstance, sensor: SensorAdapter, cursor: str = "") -> list[TelemetryEvent]:
        result = self.run_script(lab, sensor.render_collect(cursor), DEFAULT_EXEC_TIMEOUT)
        if not result.ok:
            raise DriverError(f"cannot collect telemetry from the lab: {result.output[:300]}")
        return sensor.parse_collected(result.stdout, str(lab.metadata.get("hostname", "")))

    def _run_tool(
        self,
        argv: list[str],
        *,
        stdin: str | None = None,
        timeout: float = DEFAULT_EXEC_TIMEOUT,
        env: Mapping[str, str] | None = None,
    ) -> CommandResult:
        merged = {**self.env, **env} if env else None
        try:
            return self.runner(argv, stdin=stdin, timeout=timeout, env=merged)
        except ToolMissingError as error:
            raise DriverError(f"{error.tool} is not installed or not on PATH", self.missing_tool_hint) from error

    def _check_tool(self, argv: list[str], *, stdin: str | None = None, timeout: float = 120.0) -> CommandResult:
        result = self._run_tool(argv, stdin=stdin, timeout=timeout)
        if not result.ok:
            raise self._failure(result, " ".join(argv[:2]))
        return result

    def _failure(self, result: CommandResult, action: str) -> DriverError:
        return DriverError(f"{action} failed (exit {result.exit_code}): {result.output[:500]}")

    def _wait_until(self, is_ready: Callable[[], bool], timeout: float, description: str) -> None:
        deadline = self.clock() + timeout
        while not is_ready():
            if self.clock() >= deadline:
                raise DriverError(
                    f"{description} was not ready after {timeout:g}s",
                    "Raise driver_options.boot_timeout, or open the VM console to see where boot stopped.",
                )
            self.sleep(READY_POLL_SECONDS)
