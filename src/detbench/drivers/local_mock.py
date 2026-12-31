from __future__ import annotations

import os
import platform
import shutil
from pathlib import Path

from detbench.drivers.base import (
    DEFAULT_BOOT_TIMEOUT,
    LabDriver,
    lab_profile,
    require_snapshot_name,
    resource_name,
)
from detbench.errors import DriverError
from detbench.models import DoctorCheck, DriverKind, LabInstance, LabProfile, OSKind
from detbench.procs import CommandResult, ToolMissingError
from detbench.winguest import POWERSHELL_STDIN_ARGS, parse_case, render_case

SIMULATE = "simulate"
EXECUTE = "execute"
PASSED_VARIABLES = ("PATH", "LANG", "LC_ALL", "SystemRoot", "ComSpec", "PATHEXT")


class LocalMockDriver(LabDriver):
    kind = DriverKind.local_mock
    supports_sensors = False

    def _mode(self, profile: LabProfile) -> str:
        mode = str(profile.driver_options.get("mode", SIMULATE))
        if mode not in (SIMULATE, EXECUTE):
            raise DriverError(f"unknown local-mock mode {mode!r}", f"Use {SIMULATE} or {EXECUTE}.")
        return mode

    def is_simulated(self, lab: LabInstance) -> bool:
        return self._mode(lab_profile(lab)) == SIMULATE

    def _lab_dir(self, lab: LabInstance) -> Path:
        return self.state_dir / "sandboxes" / lab.lab_id

    def _work_dir(self, lab: LabInstance) -> Path:
        return self._lab_dir(lab) / "work"

    def up(self, lab: LabInstance) -> LabInstance:
        profile = lab_profile(lab)
        host_is_windows = platform.system() == "Windows"
        if self._mode(profile) == EXECUTE and host_is_windows != (profile.os is OSKind.windows):
            raise DriverError(
                f"local-mock cannot execute {profile.os.value} commands on this host",
                "Use driver_options.mode: simulate for rules that target another OS.",
            )
        self._work_dir(lab).mkdir(parents=True, exist_ok=True)
        user = r"DETBENCH\analyst" if profile.os is OSKind.windows else "analyst"
        lab.metadata |= {
            "sandbox": str(self._work_dir(lab)),
            "hostname": resource_name(lab),
            "user": user,
            "mode": self._mode(profile),
            "snapshots": [],
        }
        return lab

    def identify(self, lab: LabInstance) -> LabInstance:
        return lab if self.is_simulated(lab) else super().identify(lab)

    def _environment(self, lab: LabInstance) -> dict[str, str]:
        work_dir = str(self._work_dir(lab))
        passed = {name: os.environ[name] for name in PASSED_VARIABLES if name in os.environ}
        homes = dict.fromkeys(("HOME", "USERPROFILE", "TMPDIR", "TEMP", "TMP"), work_dir)
        return {**passed, **homes, **lab_profile(lab).env}

    def _execute(self, lab: LabInstance, argv: list[str], timeout: float, stdin: str | None = None) -> CommandResult:
        try:
            return self.runner(argv, stdin=stdin, timeout=timeout, env=self._environment(lab), cwd=self._work_dir(lab))
        except ToolMissingError as error:
            raise DriverError(f"{error.tool} is not available on this host") from error

    def run_case(self, lab: LabInstance, command: str, shell: str, timeout: float) -> CommandResult:
        if self.is_simulated(lab):
            return CommandResult(0)
        if lab.os is OSKind.windows:
            script = render_case(command, shell)
            return parse_case(self._execute(lab, ["powershell.exe", *POWERSHELL_STDIN_ARGS], timeout, script))
        return self._execute(lab, [shell, "-c", command], timeout)

    def run_script(self, lab: LabInstance, script: str, timeout: float = DEFAULT_BOOT_TIMEOUT) -> CommandResult:
        if self.is_simulated(lab):
            return CommandResult(0)
        if lab.os is OSKind.windows:
            return self._execute(lab, ["powershell.exe", *POWERSHELL_STDIN_ARGS], timeout, script)
        return self._execute(lab, ["sh", "-s"], timeout, script)

    def copy_in(self, lab: LabInstance, source: Path, destination: str) -> None:
        raise DriverError("local-mock does not install sensors", "Use a container or VM driver for a real sensor.")

    def _snapshot_dir(self, lab: LabInstance, name: str) -> Path:
        return self._lab_dir(lab) / "snapshots" / require_snapshot_name(name)

    def snapshot(self, lab: LabInstance, name: str) -> LabInstance:
        target = self._snapshot_dir(lab, name)
        if target.exists():
            shutil.rmtree(target)
        shutil.copytree(self._work_dir(lab), target, symlinks=True)
        lab.metadata["snapshots"] = sorted({*lab.metadata.get("snapshots", []), name})
        return lab

    def revert(self, lab: LabInstance, name: str) -> LabInstance:
        source = self._snapshot_dir(lab, name)
        if not source.is_dir():
            raise DriverError(f"lab {lab.lab_id} has no snapshot {name!r}")
        shutil.rmtree(self._work_dir(lab))
        shutil.copytree(source, self._work_dir(lab), symlinks=True)
        return lab

    def nuke(self, lab: LabInstance) -> None:
        if self._lab_dir(lab).exists():
            shutil.rmtree(self._lab_dir(lab))

    def doctor(self) -> DoctorCheck:
        return DoctorCheck(name="local-mock", ok=True, detail="always available, simulates commands by default")
