from __future__ import annotations

import platform
from pathlib import Path

from detbench.drivers.base import (
    DEFAULT_BOOT_TIMEOUT,
    LabDriver,
    lab_profile,
    require_snapshot_name,
    resource_name,
)
from detbench.errors import DriverError
from detbench.models import DoctorCheck, DriverKind, LabInstance, LabProfile
from detbench.procs import CommandResult
from detbench.winguest import POWERSHELL_STDIN_ARGS, parse_case, ps_quote, render_case

USER_ENV = "DETBENCH_VM_USER"
PASSWORD_ENV = "DETBENCH_VM_PASSWORD"
ORIGIN = "origin"

STOP_ON_ERROR = "$ErrorActionPreference = 'Stop'\n"
CREDENTIAL = (
    f"$password = ConvertTo-SecureString $env:{PASSWORD_ENV} -AsPlainText -Force\n"
    f"$credential = New-Object System.Management.Automation.PSCredential($env:{USER_ENV}, $password)\n"
)


class HyperVDriver(LabDriver):
    kind = DriverKind.hyperv
    tool = "powershell.exe"
    missing_tool_hint = "The hyperv driver runs on a Windows host. Use qemu, lima or docker on Linux and macOS."

    def _powershell(self, script: str, timeout: float = DEFAULT_BOOT_TIMEOUT) -> CommandResult:
        login = {name: self.env[name] for name in (USER_ENV, PASSWORD_ENV) if name in self.env}
        argv = [self.tool, *POWERSHELL_STDIN_ARGS]
        return self._run_tool(argv, stdin=STOP_ON_ERROR + script, timeout=timeout, env=login)

    def _host(self, script: str, action: str, timeout: float = DEFAULT_BOOT_TIMEOUT) -> CommandResult:
        result = self._powershell(script, timeout)
        if not result.ok:
            raise self._failure(result, action)
        return result

    def _failure(self, result: CommandResult, action: str) -> DriverError:
        text = result.output.lower()
        if "do not have the required permission" in text or "authorization policy" in text:
            return DriverError(
                "your Windows user may not manage Hyper-V",
                "Ask IT to add you to the local 'Hyper-V Administrators' group, then sign in again.",
            )
        if "is not recognized" in text and "-vm" in text:
            return DriverError(
                "the Hyper-V PowerShell module is not installed",
                "Turn on the Windows feature 'Hyper-V' (Windows Pro or Enterprise), then restart.",
            )
        if "credential is invalid" in text:
            return DriverError("the guest refused the login", f"Check {USER_ENV} and {PASSWORD_ENV}.")
        return super()._failure(result, action)

    def _vm(self, lab: LabInstance) -> str:
        return ps_quote(lab_profile(lab).image_or_vm)

    def _checkpoint(self, lab: LabInstance, name: str) -> str:
        return ps_quote(f"{resource_name(lab)}-{require_snapshot_name(name)}")

    def exclusive_resource(self, profile: LabProfile) -> str | None:
        return profile.image_or_vm.lower()

    def up(self, lab: LabInstance) -> LabInstance:
        missing = [name for name in (USER_ENV, PASSWORD_ENV) if not self.env.get(name)]
        if missing:
            raise DriverError(
                f"{' and '.join(missing)} not set",
                "PowerShell Direct needs a guest administrator login. Put it in .env.",
            )
        lab.metadata |= {"vm": lab_profile(lab).image_or_vm, "snapshots": []}
        self._host(
            f"$vm = Get-VM -Name {self._vm(lab)}\n"
            f"Checkpoint-VM -VM $vm -SnapshotName {self._checkpoint(lab, ORIGIN)}\n"
            "if ($vm.State -ne 'Running') { Start-VM -VM $vm }",
            "starting the VM",
        )
        self._wait_for_guest(lab)
        return lab

    def _wait_for_guest(self, lab: LabInstance) -> None:
        timeout = float(lab_profile(lab).driver_options.get("boot_timeout", DEFAULT_BOOT_TIMEOUT))
        self._wait_until(lambda: self._guest_answers(lab), timeout, "the Hyper-V guest")

    def _guest_answers(self, lab: LabInstance) -> bool:
        result = self.run_script(lab, "'ready'", timeout=60)
        if "credential is invalid" in result.output.lower():
            raise self._failure(result, "guest login")
        return result.ok and "ready" in result.stdout

    def run_script(self, lab: LabInstance, script: str, timeout: float = DEFAULT_BOOT_TIMEOUT) -> CommandResult:
        return self._powershell(
            f"{CREDENTIAL}Invoke-Command -VMName {self._vm(lab)} -Credential $credential "
            f"-ScriptBlock ([ScriptBlock]::Create({ps_quote(script)}))",
            timeout,
        )

    def run_case(self, lab: LabInstance, command: str, shell: str, timeout: float) -> CommandResult:
        return parse_case(self.run_script(lab, render_case(command, shell), timeout))

    def copy_in(self, lab: LabInstance, source: Path, destination: str) -> None:
        self._host(
            f"{CREDENTIAL}$session = New-PSSession -VMName {self._vm(lab)} -Credential $credential\n"
            f"try {{ Copy-Item -ToSession $session -LiteralPath {ps_quote(str(source))} "
            f"-Destination {ps_quote(destination)} -Force }} finally {{ Remove-PSSession $session }}",
            "copying a file into the VM",
            timeout=600,
        )

    def snapshot(self, lab: LabInstance, name: str) -> LabInstance:
        if name == ORIGIN:
            raise DriverError(f"snapshot name {ORIGIN!r} is reserved")
        self._host(
            f"Checkpoint-VM -Name {self._vm(lab)} -SnapshotName {self._checkpoint(lab, name)}", "taking a checkpoint"
        )
        lab.metadata["snapshots"] = sorted({*lab.metadata.get("snapshots", []), name})
        return lab

    def revert(self, lab: LabInstance, name: str) -> LabInstance:
        self._host(
            f"Restore-VMSnapshot -VMName {self._vm(lab)} -Name {self._checkpoint(lab, name)} -Confirm:$false\n"
            f"if ((Get-VM -Name {self._vm(lab)}).State -ne 'Running') {{ Start-VM -Name {self._vm(lab)} }}",
            "restoring the checkpoint",
        )
        self._wait_for_guest(lab)
        return lab

    def nuke(self, lab: LabInstance) -> None:
        prefix = ps_quote(f"{resource_name(lab)}-*")
        self._host(
            f"$origin = Get-VMSnapshot -VMName {self._vm(lab)} | "
            f"Where-Object Name -eq {self._checkpoint(lab, ORIGIN)}\n"
            "if ($origin) {\n"
            f"  Stop-VM -Name {self._vm(lab)} -TurnOff -Force\n"
            "  Restore-VMSnapshot -VMSnapshot $origin -Confirm:$false\n"
            f"  Get-VMSnapshot -VMName {self._vm(lab)} | Where-Object Name -like {prefix} | Remove-VMSnapshot\n"
            "}",
            "restoring the VM",
        )

    def doctor(self) -> DoctorCheck:
        if platform.system() != "Windows":
            return DoctorCheck(name="hyperv", ok=False, detail="needs a Windows host", fix=self.missing_tool_hint)
        try:
            result = self._host("(Get-VM | Measure-Object).Count", "listing VMs", timeout=30)
        except DriverError as error:
            return DoctorCheck(name="hyperv", ok=False, detail=error.message, fix=error.hint)
        return DoctorCheck(name="hyperv", ok=True, detail=f"{result.stdout.strip()} VM(s) visible")
