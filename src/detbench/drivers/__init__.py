from __future__ import annotations

from detbench.drivers.base import LabDriver
from detbench.drivers.docker import DockerDriver
from detbench.drivers.hyperv import HyperVDriver
from detbench.drivers.lima import LimaDriver
from detbench.drivers.local_mock import LocalMockDriver
from detbench.drivers.qemu import QemuDriver
from detbench.models import DriverKind

DRIVERS: dict[DriverKind, type[LabDriver]] = {
    DriverKind.docker: DockerDriver,
    DriverKind.hyperv: HyperVDriver,
    DriverKind.qemu: QemuDriver,
    DriverKind.lima: LimaDriver,
    DriverKind.local_mock: LocalMockDriver,
}

__all__ = [
    "DRIVERS",
    "DockerDriver",
    "HyperVDriver",
    "LabDriver",
    "LimaDriver",
    "LocalMockDriver",
    "QemuDriver",
]
