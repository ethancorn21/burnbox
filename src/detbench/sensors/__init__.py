from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

from detbench.httpclient import HttpTransport, urllib_transport
from detbench.models import LabProfile, SensorKind
from detbench.sensors.base import CleanupResult, SensorAdapter
from detbench.sensors.crowdstrike import CrowdStrikeSensor
from detbench.sensors.custom import CustomSensor
from detbench.sensors.local_telemetry import LocalTelemetrySensor
from detbench.sensors.sysmon import SysmonSensor

SENSORS: dict[SensorKind, type[SensorAdapter]] = {
    SensorKind.local_telemetry: LocalTelemetrySensor,
    SensorKind.sysmon: SysmonSensor,
    SensorKind.crowdstrike_falcon: CrowdStrikeSensor,
    SensorKind.custom: CustomSensor,
}


def build_sensor(
    profile: LabProfile,
    env: Mapping[str, str],
    transport: HttpTransport = urllib_transport,
    base_dir: Path | None = None,
) -> SensorAdapter:
    return SENSORS[profile.sensor.kind](profile.sensor, profile.os, env, transport, base_dir)


__all__ = [
    "CleanupResult",
    "CrowdStrikeSensor",
    "CustomSensor",
    "LocalTelemetrySensor",
    "SensorAdapter",
    "SysmonSensor",
    "build_sensor",
]
