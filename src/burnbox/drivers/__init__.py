from __future__ import annotations

from burnbox.drivers.base import LabDriver
from burnbox.drivers.docker import DockerDriver
from burnbox.drivers.http_ingest import HttpIngestDriver
from burnbox.drivers.hyperv import HyperVDriver
from burnbox.drivers.lima import LimaDriver
from burnbox.drivers.local_mock import LocalMockDriver
from burnbox.drivers.qemu import QemuDriver
from burnbox.models import DriverKind

DRIVERS: dict[DriverKind, type[LabDriver]] = {
    DriverKind.docker: DockerDriver,
    DriverKind.hyperv: HyperVDriver,
    DriverKind.qemu: QemuDriver,
    DriverKind.lima: LimaDriver,
    DriverKind.local_mock: LocalMockDriver,
    DriverKind.http_ingest: HttpIngestDriver,
}

__all__ = [
    "DRIVERS",
    "DockerDriver",
    "HttpIngestDriver",
    "HyperVDriver",
    "LabDriver",
    "LimaDriver",
    "LocalMockDriver",
    "QemuDriver",
]
