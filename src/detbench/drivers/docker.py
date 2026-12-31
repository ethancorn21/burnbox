from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from detbench.drivers.base import (
    DEFAULT_BOOT_TIMEOUT,
    LabDriver,
    lab_profile,
    require_snapshot_name,
    resource_name,
)
from detbench.drivers.ssh import SshGuest
from detbench.errors import DriverError
from detbench.models import DoctorCheck, DriverKind, LabInstance, LabProfile, OSKind
from detbench.procs import CommandResult

PULL_TIMEOUT = 1800.0
WINDOWS_BOOT_TIMEOUT = 3600.0
SNAPSHOT_REPOSITORY = "detbench-snapshot"

PERMISSION_HINT = (
    "Your user may not use the Docker socket. Ask the machine owner for Docker access, use rootless Docker, "
    "or switch to the local-mock driver, which needs no extra permissions."
)
DAEMON_HINT = "Start Docker Desktop or the docker service, then run `detbench doctor`."

WINDOWS_OEM_SCRIPT = """@echo off
powershell -NoProfile -Command "Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0"
powershell -NoProfile -Command "Set-Service sshd -StartupType Automatic; Start-Service sshd"
netsh advfirewall firewall add rule name="detbench-ssh" dir=in action=allow protocol=TCP localport=22
copy /Y C:\\OEM\\authorized_keys C:\\ProgramData\\ssh\\administrators_authorized_keys
icacls C:\\ProgramData\\ssh\\administrators_authorized_keys /inheritance:r /grant *S-1-5-32-544:F /grant *S-1-5-18:F
"""


class DockerDriver(LabDriver):
    kind = DriverKind.docker
    tool = "docker"
    missing_tool_hint = "Install Docker Desktop or Docker Engine, or use the local-mock driver."

    def _failure(self, result: CommandResult, action: str) -> DriverError:
        text = result.output.lower()
        if "permission denied" in text and "docker" in text:
            return DriverError("no permission to use the Docker daemon", PERMISSION_HINT)
        if "cannot connect to the docker daemon" in text or "error during connect" in text:
            return DriverError("the Docker daemon is not running", DAEMON_HINT)
        if "/dev/kvm" in text:
            return DriverError(
                "Docker could not use /dev/kvm",
                "Windows containers need a Linux host with KVM turned on. Use hyperv on a Windows laptop.",
            )
        return super()._failure(result, action)

    def _workspace(self) -> str:
        return hashlib.sha256(str(self.state_dir).encode()).hexdigest()[:12]

    def _label_args(self, lab: LabInstance, profile: LabProfile) -> list[str]:
        labels = {
            **profile.labels,
            "detbench.managed": "true",
            "detbench.lab_id": lab.lab_id,
            "detbench.workspace": self._workspace(),
        }
        return [part for key, value in labels.items() for part in ("--label", f"{key}={value}")]

    def _run_container(self, lab: LabInstance, profile: LabProfile, image: str) -> None:
        name = resource_name(lab)
        argv = ["docker", "run", "-d", "--name", name, "--hostname", name, *self._label_args(lab, profile)]
        for variable in profile.env:
            argv += ["-e", variable]
        if network := profile.driver_options.get("network"):
            argv += ["--network", str(network)]
        argv += [str(item) for item in profile.driver_options.get("run_args", [])]
        if profile.os is OSKind.windows:
            argv += self._windows_args(lab, profile)
            argv.append(image)
        else:
            argv += ["--init", "--entrypoint", "sleep", image, "infinity"]
        result = self._run_tool(argv, timeout=PULL_TIMEOUT, env=profile.env)
        if not result.ok:
            raise self._failure(result, "docker run")

    def _windows_args(self, lab: LabInstance, profile: LabProfile) -> list[str]:
        public_key = profile.driver_options.get("ssh_public_key")
        if not public_key:
            raise DriverError(
                "Windows in Docker needs driver_options.ssh_public_key",
                "Point ssh_public_key and ssh_key at a key pair. detbench installs OpenSSH in the guest with it.",
            )
        oem_dir = self._oem_dir(lab)
        oem_dir.mkdir(parents=True, exist_ok=True)
        (oem_dir / "install.bat").write_text(WINDOWS_OEM_SCRIPT, encoding="ascii", newline="\r\n")
        (oem_dir / "authorized_keys").write_text(Path(public_key).expanduser().read_text(encoding="utf-8"))
        arguments = [
            "--device", "/dev/kvm",
            "--device", "/dev/net/tun",
            "--cap-add", "NET_ADMIN",
            "--stop-timeout", "120",
            "-p", "127.0.0.1::22",
            "-p", "127.0.0.1::8006",
            "-v", f"{oem_dir}:/oem:ro",
        ]  # fmt: skip
        if storage := profile.driver_options.get("storage"):
            arguments += ["-v", f"{Path(storage).expanduser().resolve()}:/storage"]
        return arguments

    def _oem_dir(self, lab: LabInstance) -> Path:
        return self.state_dir / "docker" / lab.lab_id / "oem"

    def _guest(self, lab: LabInstance) -> SshGuest:
        options: dict[str, Any] = lab_profile(lab).driver_options
        return SshGuest(
            self._run_tool,
            lab.os,
            int(lab.metadata["ssh_port"]),
            str(options.get("ssh_user", "Docker")),
            options.get("ssh_key"),
        )

    def up(self, lab: LabInstance) -> LabInstance:
        profile = lab_profile(lab)
        name = resource_name(lab)
        lab.metadata |= {"container": name, "hostname": name, "user": "root", "snapshots": []}
        self._run_container(lab, profile, profile.image_or_vm)
        if profile.os is OSKind.windows:
            self._wait_for_windows(lab, profile)
        else:
            self._require_running(lab)
        return lab

    def _wait_for_windows(self, lab: LabInstance, profile: LabProfile) -> None:
        for key, port in (("ssh_port", "22/tcp"), ("viewer_port", "8006/tcp")):
            output = self._check_tool(["docker", "port", resource_name(lab), port]).stdout
            lab.metadata[key] = int(output.splitlines()[0].rsplit(":", 1)[1])
        timeout = float(profile.driver_options.get("boot_timeout", WINDOWS_BOOT_TIMEOUT))
        self._wait_until(self._guest(lab).is_ready, timeout, "the Windows guest")

    def _require_running(self, lab: LabInstance) -> None:
        name = resource_name(lab)
        state = self._check_tool(["docker", "inspect", "-f", "{{.State.Running}}", name]).stdout.strip()
        if state != "true":
            logs = self._run_tool(["docker", "logs", "--tail", "20", name]).output
            raise DriverError(f"the container stopped right after start: {logs[:300]}")

    def run_case(self, lab: LabInstance, command: str, shell: str, timeout: float) -> CommandResult:
        if lab.os is OSKind.windows:
            return self._guest(lab).run_case(command, shell, timeout)
        return self._container_exec(["docker", "exec", resource_name(lab), shell, "-c", command], timeout)

    def run_script(self, lab: LabInstance, script: str, timeout: float = DEFAULT_BOOT_TIMEOUT) -> CommandResult:
        if lab.os is OSKind.windows:
            return self._guest(lab).run_script(script, timeout)
        return self._container_exec(["docker", "exec", "-i", resource_name(lab), "sh", "-s"], timeout, script)

    def _container_exec(self, argv: list[str], timeout: float, stdin: str | None = None) -> CommandResult:
        result = self._run_tool(argv, stdin=stdin, timeout=timeout)
        text = result.stderr.lower()
        lab_is_gone = "no such container" in text or ("container" in text and "is not running" in text)
        daemon_failed = "docker daemon" in text or "docker api" in text
        if not result.ok and (lab_is_gone or daemon_failed):
            raise self._failure(result, "docker exec")
        return result

    def copy_in(self, lab: LabInstance, source: Path, destination: str) -> None:
        if lab.os is OSKind.windows:
            self._guest(lab).copy_in(source, destination)
        else:
            self._check_tool(["docker", "cp", str(source), f"{resource_name(lab)}:{destination}"], timeout=600)

    def _snapshot_image(self, lab: LabInstance, name: str) -> str:
        return f"{SNAPSHOT_REPOSITORY}:{lab.lab_id}-{require_snapshot_name(name)}"

    def _reject_windows_snapshots(self, lab: LabInstance) -> None:
        if lab.os is OSKind.windows:
            raise DriverError(
                "Windows in Docker has no snapshots",
                "Nuke the lab and start a new one, or use the hyperv or qemu driver.",
            )

    def snapshot(self, lab: LabInstance, name: str) -> LabInstance:
        self._reject_windows_snapshots(lab)
        self._check_tool(["docker", "commit", resource_name(lab), self._snapshot_image(lab, name)], timeout=600)
        lab.metadata["snapshots"] = sorted({*lab.metadata.get("snapshots", []), name})
        return lab

    def revert(self, lab: LabInstance, name: str) -> LabInstance:
        self._reject_windows_snapshots(lab)
        image = self._snapshot_image(lab, name)
        if name not in lab.metadata.get("snapshots", []):
            raise DriverError(f"lab {lab.lab_id} has no snapshot {name!r}")
        self._remove_container(lab)
        self._run_container(lab, lab_profile(lab), image)
        self._require_running(lab)
        return lab

    def _remove_container(self, lab: LabInstance) -> None:
        result = self._run_tool(["docker", "rm", "-f", "-v", resource_name(lab)])
        if not result.ok and "no such container" not in result.output.lower():
            raise self._failure(result, "docker rm")

    def nuke(self, lab: LabInstance) -> None:
        self._remove_container(lab)
        for name in lab.metadata.get("snapshots", []):
            result = self._run_tool(["docker", "rmi", "-f", self._snapshot_image(lab, name)])
            if not result.ok and "no such image" not in result.output.lower():
                raise self._failure(result, "docker rmi")
        oem_dir = self._oem_dir(lab)
        for item in ("install.bat", "authorized_keys"):
            (oem_dir / item).unlink(missing_ok=True)
        for directory in (oem_dir, oem_dir.parent):
            if directory.is_dir():
                directory.rmdir()

    def doctor(self) -> DoctorCheck:
        try:
            result = self._run_tool(["docker", "version", "--format", "{{.Server.Version}}"], timeout=15)
            if not result.ok:
                raise self._failure(result, "docker version")
        except DriverError as error:
            return DoctorCheck(name="docker", ok=False, detail=error.message, fix=error.hint)
        return DoctorCheck(name="docker", ok=True, detail=f"server {result.stdout.strip()}")
