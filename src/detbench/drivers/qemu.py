from __future__ import annotations

import os
import platform
import re
import shutil
import signal
import socket
import tempfile
from collections.abc import Callable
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
from detbench.models import DoctorCheck, DriverKind, LabInstance
from detbench.procs import CommandResult

MONITOR_PROMPT = b"(qemu) "
MONITOR_TIMEOUT = 120.0
MONITOR_ERROR = re.compile(r"^\s*(error\b|unknown command)", re.IGNORECASE | re.MULTILINE)
KVM_DEVICE = Path("/dev/kvm")
MACHINES = {"x86_64": "x86_64", "amd64": "x86_64", "arm64": "aarch64", "aarch64": "aarch64"}

Monitor = Callable[[Path, str], str]


def monitor_command(path: Path, command: str) -> str:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(MONITOR_TIMEOUT)
        connection.connect(str(path))
        return talk_to_monitor(connection, command)


def talk_to_monitor(connection: socket.socket, command: str) -> str:
    _read_prompt(connection)
    connection.sendall(command.encode("ascii") + b"\n")
    return _read_prompt(connection).decode("utf-8", "replace")


def _read_prompt(connection: socket.socket) -> bytes:
    received = b""
    while not received.endswith(MONITOR_PROMPT):
        chunk = connection.recv(4096)
        if not chunk:
            break
        received += chunk
    return received.removesuffix(MONITOR_PROMPT)


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


class QemuDriver(LabDriver):
    kind = DriverKind.qemu
    tool = "qemu-img"
    missing_tool_hint = (
        "Install QEMU: `apt install qemu-system qemu-utils`, `dnf install qemu-kvm` or `brew install qemu`."
    )

    def __init__(
        self,
        *args: Any,
        monitor: Monitor = monitor_command,
        kill: Callable[[int, int], None] = os.kill,
        pick_port: Callable[[], int] = free_port,
        **kwargs: Any,
    ) -> None:
        super().__init__(*args, **kwargs)
        self.monitor = monitor
        self.kill = kill
        self.pick_port = pick_port

    def _lab_dir(self, lab: LabInstance) -> Path:
        return self.state_dir / "qemu" / lab.lab_id

    def _accelerator(self) -> str:
        if platform.system() == "Darwin":
            return "hvf"
        return "kvm" if os.access(KVM_DEVICE, os.R_OK | os.W_OK) else "tcg"

    def _system_command(self, lab: LabInstance, overlay: Path, options: dict[str, Any]) -> list[str]:
        architecture = str(options.get("arch") or MACHINES.get(platform.machine().lower(), "x86_64"))
        accelerator = str(options.get("accel") or self._accelerator())
        argv = [
            f"qemu-system-{architecture}",
            "-name", resource_name(lab),
            "-accel", accelerator,
            "-cpu", "max" if accelerator == "tcg" else "host",
            "-m", str(options.get("memory", 4096)),
            "-smp", str(options.get("cpus", 2)),
            "-drive", f"file={str(overlay).replace(',', ',,')},if=virtio,format=qcow2",
            "-nic", f"user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:{lab.metadata['ssh_port']}-:22",
            "-display", "none",
            "-monitor", f"unix:{lab.metadata['monitor']},server=on,wait=off",
            "-pidfile", str(self._lab_dir(lab) / "qemu.pid"),
            "-daemonize",
        ]  # fmt: skip
        if architecture == "aarch64":
            argv += ["-machine", "virt", "-bios", str(options.get("bios", "edk2-aarch64-code.fd"))]
        return argv + [str(item) for item in options.get("extra_args", [])]

    def up(self, lab: LabInstance) -> LabInstance:
        profile = lab_profile(lab)
        base = Path(profile.image_or_vm).expanduser().resolve()
        if not base.is_file():
            raise DriverError(f"QEMU base image not found: {base}", "Set image_or_vm to a prepared qcow2 image.")
        lab_dir = self._lab_dir(lab)
        lab_dir.mkdir(parents=True, exist_ok=True)
        overlay = lab_dir / "overlay.qcow2"
        base_format = str(profile.driver_options.get("base_format", "qcow2"))
        self._check_tool(["qemu-img", "create", "-f", "qcow2", "-b", str(base), "-F", base_format, str(overlay)])
        socket_dir = tempfile.mkdtemp(prefix="detbench-")
        lab.metadata |= {
            "overlay": str(overlay),
            "ssh_port": self.pick_port(),
            "socket_dir": socket_dir,
            "monitor": str(Path(socket_dir) / "monitor.sock"),
            "snapshots": [],
        }
        self._check_tool(self._system_command(lab, overlay, profile.driver_options))
        self._wait_for_guest(lab)
        return lab

    def _wait_for_guest(self, lab: LabInstance) -> None:
        timeout = float(lab_profile(lab).driver_options.get("boot_timeout", DEFAULT_BOOT_TIMEOUT))
        self._wait_until(self._guest(lab).is_ready, timeout, "the QEMU guest")

    def _guest(self, lab: LabInstance) -> SshGuest:
        options = lab_profile(lab).driver_options
        user = str(options.get("ssh_user", "detbench"))
        return SshGuest(self._run_tool, lab.os, int(lab.metadata["ssh_port"]), user, options.get("ssh_key"))

    def run_case(self, lab: LabInstance, command: str, shell: str, timeout: float) -> CommandResult:
        return self._require_connection(self._guest(lab).run_case(command, shell, timeout))

    def run_script(self, lab: LabInstance, script: str, timeout: float = DEFAULT_BOOT_TIMEOUT) -> CommandResult:
        return self._require_connection(self._guest(lab).run_script(script, timeout))

    def _require_connection(self, result: CommandResult) -> CommandResult:
        if result.exit_code == 255 and "ssh" in result.stderr.lower():
            raise DriverError(f"lost the SSH connection to the QEMU guest: {result.stderr[:300]}")
        return result

    def copy_in(self, lab: LabInstance, source: Path, destination: str) -> None:
        self._guest(lab).copy_in(source, destination)

    def _monitor(self, lab: LabInstance, command: str) -> None:
        try:
            output = self.monitor(Path(lab.metadata["monitor"]), command)
        except OSError as error:
            raise DriverError(f"cannot reach the QEMU monitor: {error}") from error
        if MONITOR_ERROR.search(output):
            raise DriverError(f"QEMU refused {command.split()[0]}: {output.strip()[:300]}")

    def snapshot(self, lab: LabInstance, name: str) -> LabInstance:
        self._monitor(lab, f"savevm {require_snapshot_name(name)}")
        lab.metadata["snapshots"] = sorted({*lab.metadata.get("snapshots", []), name})
        return lab

    def revert(self, lab: LabInstance, name: str) -> LabInstance:
        if require_snapshot_name(name) not in lab.metadata.get("snapshots", []):
            raise DriverError(f"lab {lab.lab_id} has no snapshot {name!r}")
        self._monitor(lab, f"loadvm {name}")
        self._wait_for_guest(lab)
        return lab

    def _stop(self, lab: LabInstance) -> None:
        pid_file = self._lab_dir(lab) / "qemu.pid"
        if not pid_file.is_file():
            return
        pid = pid_file.read_text(encoding="ascii").strip()
        if not self._is_our_process(lab, pid):
            return
        self.kill(int(pid), signal.SIGTERM)
        self._wait_until(lambda: not self._is_our_process(lab, pid), 30.0, "QEMU shutdown")

    def _is_our_process(self, lab: LabInstance, pid: str) -> bool:
        if not pid.isdigit():
            return False
        result = self._run_tool(["ps", "-p", pid, "-o", "command="])
        return result.ok and resource_name(lab) in result.stdout

    def nuke(self, lab: LabInstance) -> None:
        self._stop(lab)
        lab_dir = self._lab_dir(lab)
        if lab_dir.exists():
            shutil.rmtree(lab_dir)
        socket_dir = Path(str(lab.metadata.get("socket_dir", "")))
        if socket_dir.name.startswith("detbench-") and socket_dir.is_dir():
            (socket_dir / "monitor.sock").unlink(missing_ok=True)
            socket_dir.rmdir()

    def doctor(self) -> DoctorCheck:
        try:
            result = self._check_tool(["qemu-img", "--version"], timeout=15)
        except DriverError as error:
            return DoctorCheck(name="qemu", ok=False, detail=error.message, fix=error.hint)
        accelerator = self._accelerator()
        detail = f"{result.stdout.splitlines()[0] if result.stdout else 'installed'}, accel {accelerator}"
        fix = "Add your user to the kvm group for full speed." if accelerator == "tcg" else ""
        return DoctorCheck(name="qemu", ok=True, detail=detail, fix=fix)
