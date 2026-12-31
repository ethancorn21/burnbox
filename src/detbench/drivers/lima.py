from __future__ import annotations

from pathlib import Path

from detbench.drivers.base import (
    DEFAULT_BOOT_TIMEOUT,
    LabDriver,
    lab_profile,
    require_snapshot_name,
    resource_name,
)
from detbench.errors import DriverError
from detbench.models import DoctorCheck, DriverKind, LabInstance
from detbench.procs import CommandResult

START_TIMEOUT = 1200.0


class LimaDriver(LabDriver):
    kind = DriverKind.lima
    tool = "limactl"
    missing_tool_hint = "Install Lima 2 or newer: `brew install lima`, or see lima-vm.io for Linux."

    def _failure(self, result: CommandResult, action: str) -> DriverError:
        if "unimplemented" in result.output.lower():
            return DriverError(
                "this Lima VM type has no snapshots",
                "Set driver_options.vm_type to qemu, or nuke the lab and start a new one.",
            )
        return super()._failure(result, action)

    def up(self, lab: LabInstance) -> LabInstance:
        profile = lab_profile(lab)
        name = resource_name(lab)
        lab.metadata |= {"instance": name, "snapshots": []}
        argv = ["limactl", "start", f"--name={name}", "--tty=false", "--mount-none"]
        for option, flag in (("cpus", "--cpus"), ("memory", "--memory"), ("vm_type", "--vm-type")):
            if value := profile.driver_options.get(option):
                argv.append(f"{flag}={value}")
        self._check_tool([*argv, profile.image_or_vm], timeout=START_TIMEOUT)
        return lab

    def _shell(self, lab: LabInstance, *command: str) -> list[str]:
        return ["limactl", "shell", "--workdir", "/", resource_name(lab), *command]

    def run_case(self, lab: LabInstance, command: str, shell: str, timeout: float) -> CommandResult:
        return self._run_tool(self._shell(lab, shell, "-c", command), timeout=timeout)

    def run_script(self, lab: LabInstance, script: str, timeout: float = DEFAULT_BOOT_TIMEOUT) -> CommandResult:
        return self._run_tool(self._shell(lab, "sudo", "sh", "-s"), stdin=script, timeout=timeout)

    def copy_in(self, lab: LabInstance, source: Path, destination: str) -> None:
        self._check_tool(["limactl", "copy", str(source), f"{resource_name(lab)}:{destination}"], timeout=600)

    def snapshot(self, lab: LabInstance, name: str) -> LabInstance:
        tag = require_snapshot_name(name)
        self._check_tool(["limactl", "snapshot", "create", resource_name(lab), "--tag", tag], timeout=600)
        lab.metadata["snapshots"] = sorted({*lab.metadata.get("snapshots", []), name})
        return lab

    def revert(self, lab: LabInstance, name: str) -> LabInstance:
        tag = require_snapshot_name(name)
        self._check_tool(["limactl", "snapshot", "apply", resource_name(lab), "--tag", tag], timeout=600)
        return lab

    def nuke(self, lab: LabInstance) -> None:
        self._check_tool(["limactl", "delete", "--force", resource_name(lab)], timeout=300)

    def doctor(self) -> DoctorCheck:
        try:
            result = self._check_tool(["limactl", "--version"], timeout=15)
        except DriverError as error:
            return DoctorCheck(name="lima", ok=False, detail=error.message, fix=error.hint)
        return DoctorCheck(name="lima", ok=True, detail=result.stdout.strip())
