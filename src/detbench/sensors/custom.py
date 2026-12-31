from __future__ import annotations

from pathlib import Path

from detbench.errors import SensorError
from detbench.models import LabInstance
from detbench.sensors.base import CleanupResult, ScriptRunner, SensorAdapter


class CustomSensor(SensorAdapter):
    cleanup_before_destroy = True

    def _load(self, value: str) -> str:
        if "\n" in value:
            return value
        path = Path(value).expanduser()
        path = path if path.is_absolute() else self.base_dir / path
        if not path.is_file():
            raise SensorError(f"custom sensor script not found: {path}")
        return path.read_text(encoding="utf-8")

    def render_bootstrap(self) -> str:
        if not self.config.custom_install_script:
            raise SensorError("sensor.custom_install_script is required for a custom sensor")
        return self._load(self.config.custom_install_script)

    def render_healthcheck(self) -> str:
        return ""

    def cleanup_on_nuke(self, lab: LabInstance, run_script: ScriptRunner | None = None) -> CleanupResult | None:
        if not self.config.cleanup_on_nuke or not self.config.custom_cleanup_script or run_script is None:
            return None
        try:
            result = run_script(self._load(self.config.custom_cleanup_script))
        except SensorError as error:
            return CleanupResult(False, error.message)
        if result.ok:
            return CleanupResult(True, "Custom sensor cleanup finished.")
        return CleanupResult(False, f"Custom sensor cleanup exited {result.exit_code}: {result.output[:300]}")

    def setup_instructions(self) -> list[str]:
        return [
            "Set sensor.custom_install_script to a script file. It runs inside the lab as root or administrator.",
            "Optional: set sensor.custom_cleanup_script. It runs inside the lab before the lab is destroyed.",
            "Scripts are POSIX sh on Linux and PowerShell on Windows.",
        ]
