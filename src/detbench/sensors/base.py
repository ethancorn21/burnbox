from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path

from detbench.httpclient import HttpTransport, urllib_transport
from detbench.models import LabInstance, OSKind, SensorConfig, TelemetryEvent
from detbench.normalize import parse_jsonl
from detbench.procs import CommandResult

LINUX_LOG = "/var/log/detbench/telemetry.jsonl"
WINDOWS_LOG = r"C:\ProgramData\detbench\telemetry.jsonl"

ScriptRunner = Callable[[str], CommandResult]


@dataclass(frozen=True)
class CleanupResult:
    ok: bool
    message: str


class SensorAdapter(ABC):
    needs_install = True
    replaces_derived_events = False
    cleanup_before_destroy = False

    def __init__(
        self,
        config: SensorConfig,
        os_kind: OSKind,
        env: Mapping[str, str],
        transport: HttpTransport = urllib_transport,
        base_dir: Path | None = None,
    ) -> None:
        self.config = config
        self.os = os_kind
        self.env = env
        self.transport = transport
        self.base_dir = base_dir or Path.cwd()

    @property
    def is_windows(self) -> bool:
        return self.os is OSKind.windows

    @abstractmethod
    def render_bootstrap(self) -> str: ...

    @abstractmethod
    def render_healthcheck(self) -> str: ...

    @abstractmethod
    def setup_instructions(self) -> list[str]: ...

    def cleanup_on_nuke(self, lab: LabInstance, run_script: ScriptRunner | None = None) -> CleanupResult | None:
        return None

    def required_env(self) -> list[str]:
        return []

    def installer_source(self) -> Path | None:
        if not self.config.installer_path:
            return None
        path = Path(self.config.installer_path).expanduser()
        return path if path.is_absolute() else self.base_dir / path

    def installer_destination(self) -> str:
        source = self.installer_source()
        suffix = source.suffix if source else ""
        return rf"C:\Windows\Temp\detbench-sensor{suffix}" if self.is_windows else f"/tmp/detbench-sensor{suffix}"

    def parse_host_id(self, output: str) -> str | None:
        return None

    def render_cursor(self) -> str:
        if self.is_windows:
            return (
                f"if (Test-Path '{WINDOWS_LOG}') {{ @(Get-Content -LiteralPath '{WINDOWS_LOG}').Count }} else {{ 0 }}"
            )
        return f"if [ -f {LINUX_LOG} ]; then wc -l < {LINUX_LOG}; else echo 0; fi"

    def render_collect(self, cursor: str) -> str:
        seen = int(cursor) if cursor.strip().isdigit() else 0
        if self.is_windows:
            return (
                f"if (Test-Path '{WINDOWS_LOG}') "
                f"{{ Get-Content -LiteralPath '{WINDOWS_LOG}' | Select-Object -Skip {seen} }}"
            )
        return f"if [ -f {LINUX_LOG} ]; then tail -n +{seen + 1} {LINUX_LOG}; fi"

    def parse_collected(self, output: str, host: str) -> list[TelemetryEvent]:
        return parse_jsonl(output, self.os, host)
