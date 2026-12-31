from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from burnbox.config import dump_config, read_text, validate
from burnbox.envfile import ENV_EXAMPLE
from burnbox.errors import ConfigError
from burnbox.models import (
    DriverKind,
    IngestFormat,
    LabProfile,
    OSKind,
    SensorConfig,
    SensorKind,
    TelemetryConfig,
    TelemetryKind,
    WorkbenchConfig,
)
from burnbox.sensors import build_sensor
from burnbox.yamlio import load_yaml

PLACEHOLDER_IMAGES = {DriverKind.qemu: "~/vms/burnbox-base.qcow2"}

INSTALLERS = {
    (SensorKind.crowdstrike_falcon, OSKind.windows): "./sensors/WindowsSensor.exe",
    (SensorKind.crowdstrike_falcon, OSKind.linux): "./sensors/falcon-sensor.deb",
    (SensorKind.sysmon, OSKind.windows): "./sensors/Sysmon64.exe",
}

TOKEN_ENVS = {
    TelemetryKind.local_sigma: ("LOGSCALE_URL", "LOGSCALE_TOKEN"),
    TelemetryKind.logscale: ("LOGSCALE_URL", "LOGSCALE_TOKEN"),
    TelemetryKind.splunk: ("SPLUNK_URL", "SPLUNK_TOKEN"),
    TelemetryKind.sentinel: ("SENTINEL_WORKSPACE_ID", "SENTINEL_TOKEN"),
}

DRIVER_STEPS = {
    DriverKind.docker: ["Start Docker. The first `burnbox up` pulls the image."],
    DriverKind.hyperv: [
        "Create a Windows VM in Hyper-V, finish Windows setup, and set image_or_vm to its name.",
        "Put a guest administrator login in BURNBOX_VM_USER and BURNBOX_VM_PASSWORD.",
        "Join the local 'Hyper-V Administrators' group so that you do not need an elevated shell.",
    ],
    DriverKind.qemu: [
        "Set image_or_vm to a qcow2 image that starts an SSH server.",
        "Add driver_options.ssh_user and driver_options.ssh_key. The user needs sudo without a password.",
    ],
    DriverKind.lima: ["Install Lima. burnbox creates the VM and turns off host folder mounts."],
    DriverKind.local_mock: [
        "Nothing to install. Commands are parsed into telemetry events and never run.",
        "Set driver_options.mode to execute only for harmless commands: they run on this machine as your user.",
    ],
    DriverKind.http_ingest: [
        "Nothing to install. burnbox builds synthetic JSON events and posts them to a SIEM test connector.",
    ],
}

INGEST_FORMATS = {
    TelemetryKind.local_sigma: IngestFormat.logscale_hec,
    TelemetryKind.logscale: IngestFormat.logscale_hec,
    TelemetryKind.splunk: IngestFormat.splunk_hec,
    TelemetryKind.sentinel: IngestFormat.sentinel_dcr,
}

CONNECTOR_STEPS = {
    IngestFormat.logscale_hec: (
        "LogScale: create a test repository with its own ingest token and a JSON parser. Set BURNBOX_INGEST_URL to "
        "https://<host>/api/v1/ingest/hec and BURNBOX_INGEST_TOKEN to that token. In Next-Gen SIEM, create an HEC data "
        "connector for tests and copy its URL and key."
    ),
    IngestFormat.splunk_hec: (
        "Splunk: create an HTTP Event Collector token that may write only to a test index. Set BURNBOX_INGEST_URL to "
        "https://<host>:8088/services/collector/event and BURNBOX_INGEST_TOKEN to that token."
    ),
    IngestFormat.sentinel_dcr: (
        "Sentinel: create a custom table such as BurnboxTest_CL with a data collection rule. SigninLogs and AuditLogs "
        "do not accept this API. Set BURNBOX_INGEST_URL to https://<endpoint>/dataCollectionRules/<dcr-id>/streams/"
        "<stream>?api-version=2023-01-01 and BURNBOX_INGEST_TOKEN to an Entra access token for "
        "https://monitor.azure.com. The token expires after about an hour."
    ),
}
ISOLATION_STEP = (
    "Keep test events away from the SOC: use a dedicated test connector and index, tell the SOC before you send, and "
    "leave events with burnbox_test=true out of production alerts and automated response."
)

TELEMETRY_STEPS = {
    TelemetryKind.local_sigma: ["Rules run locally as Sigma. No SIEM needed."],
    TelemetryKind.logscale: [
        "Set LOGSCALE_URL, LOGSCALE_REPO and LOGSCALE_TOKEN in .env.",
        "Save the LogScale query for rule.yml next to it as rule.cql.",
    ],
    TelemetryKind.splunk: ["Subclass SplunkVerifier in burnbox.telemetry.siem_stubs and add your search client."],
    TelemetryKind.sentinel: ["Subclass SentinelVerifier in burnbox.telemetry.siem_stubs and add your search client."],
}


@dataclass(frozen=True)
class SetupChoices:
    os: OSKind = OSKind.linux
    driver: DriverKind = DriverKind.local_mock
    sensor: SensorKind = SensorKind.local_telemetry
    telemetry: TelemetryKind = TelemetryKind.local_sigma
    profile_name: str = "default"


@dataclass(frozen=True)
class SetupResult:
    config_path: Path
    env_example_path: Path
    env_example_written: bool
    steps: list[str] = field(default_factory=list)


def _ingest_options(choices: SetupChoices) -> dict[str, Any]:
    if choices.driver is not DriverKind.http_ingest:
        return {}
    dry_run = choices.telemetry is TelemetryKind.local_sigma
    return {"format": INGEST_FORMATS[choices.telemetry].value, "dry_run": dry_run}


def _ingest_steps(choices: SetupChoices) -> list[str]:
    if choices.telemetry is not TelemetryKind.local_sigma:
        return [CONNECTOR_STEPS[INGEST_FORMATS[choices.telemetry]], ISOLATION_STEP]
    return [
        "This profile has dry_run: true, so nothing leaves this machine. To send events, set it to false, set "
        "driver_options.format, and follow the steps for your SIEM.",
        *CONNECTOR_STEPS.values(),
        ISOLATION_STEP,
    ]


def build_profile(choices: SetupChoices) -> LabProfile:
    endpoint_env, token_env = TOKEN_ENVS[choices.telemetry]
    sensor = SensorConfig(kind=choices.sensor, installer_path=INSTALLERS.get((choices.sensor, choices.os)))
    if choices.sensor is SensorKind.custom:
        sensor = SensorConfig(kind=choices.sensor, custom_install_script="./sensors/install-sensor")
    return validate(
        LabProfile,
        {
            "name": choices.profile_name,
            "os": choices.os,
            "driver": choices.driver,
            "image_or_vm": PLACEHOLDER_IMAGES.get(choices.driver, ""),
            "sensor": sensor,
            "telemetry": TelemetryConfig(kind=choices.telemetry, endpoint_env=endpoint_env, token_env=token_env),
            "driver_options": _ingest_options(choices),
        },
        "this combination",
    )


def write_setup(choices: SetupChoices, output: Path, env: Mapping[str, str], force: bool = False) -> SetupResult:
    profile = build_profile(choices)
    config = WorkbenchConfig()
    if output.exists():
        config = validate(WorkbenchConfig, load_yaml(read_text(output), str(output)) or {}, str(output))
        if choices.profile_name in config.profiles and not force:
            raise ConfigError(
                f"{output} already has a profile {choices.profile_name!r}",
                "Pick another --profile-name, or pass --force to replace it.",
            )
    config.profiles[choices.profile_name] = profile
    config.default_profile = choices.profile_name
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(dump_config(config), encoding="utf-8")
    env_example = output.parent / ".env.example"
    is_new = not env_example.exists()
    if is_new:
        env_example.write_text(ENV_EXAMPLE, encoding="utf-8")
    guest_steps = (
        _ingest_steps(choices)
        if choices.driver is DriverKind.http_ingest
        else build_sensor(profile, env).setup_instructions()
    )
    steps = [
        *DRIVER_STEPS[choices.driver],
        *guest_steps,
        *TELEMETRY_STEPS[choices.telemetry],
        "Copy .env.example to .env, fill in the values you need, and keep .env out of git.",
        f"Run `burnbox doctor`, then `burnbox up {choices.profile_name}`.",
    ]
    return SetupResult(output, env_example, is_new, steps)
