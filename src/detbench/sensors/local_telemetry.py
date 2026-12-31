from __future__ import annotations

import ntpath
import posixpath

from detbench.sensors.base import LINUX_LOG, WINDOWS_LOG, SensorAdapter


class LocalTelemetrySensor(SensorAdapter):
    needs_install = False

    def render_bootstrap(self) -> str:
        if self.is_windows:
            return f"New-Item -ItemType Directory -Force -Path '{ntpath.dirname(WINDOWS_LOG)}' | Out-Null"
        return f"mkdir -p {posixpath.dirname(LINUX_LOG)}"

    def render_healthcheck(self) -> str:
        return "'ok'" if self.is_windows else "echo ok"

    def setup_instructions(self) -> list[str]:
        log = WINDOWS_LOG if self.is_windows else LINUX_LOG
        return [
            "Nothing to install and no license needed.",
            "Process events are derived from each command line that detbench runs.",
            f"Any tool inside the lab can add its own events by appending JSON lines to {log}.",
        ]
