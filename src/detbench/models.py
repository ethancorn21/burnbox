from __future__ import annotations

import re
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, computed_field, field_validator, model_validator

DEFAULT_GROUPING_TAG = "detbench-ephemeral"
GROUPING_TAG_PATTERN = re.compile(r"^[A-Za-z0-9/_-]+(,[A-Za-z0-9/_-]+)*$")
ENV_NAME_PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

DEFAULT_IMAGES = {
    ("docker", "linux"): "debian:bookworm-slim",
    ("docker", "windows"): "dockurr/windows",
    ("hyperv", "windows"): "detbench-win11",
    ("lima", "linux"): "template:ubuntu-lts",
    ("local-mock", "linux"): "simulated-linux",
    ("local-mock", "windows"): "simulated-windows",
}


def utcnow() -> datetime:
    return datetime.now(UTC)


class OSKind(StrEnum):
    linux = "linux"
    windows = "windows"


class DriverKind(StrEnum):
    docker = "docker"
    hyperv = "hyperv"
    qemu = "qemu"
    lima = "lima"
    local_mock = "local-mock"


class SensorKind(StrEnum):
    local_telemetry = "local-telemetry"
    sysmon = "sysmon"
    crowdstrike_falcon = "crowdstrike-falcon"
    custom = "custom"


class TelemetryKind(StrEnum):
    local_sigma = "local-sigma"
    logscale = "logscale"
    splunk = "splunk"
    sentinel = "sentinel"


class LabStatus(StrEnum):
    starting = "starting"
    running = "running"
    error = "error"


class CaseKind(StrEnum):
    true_positive = "true_positive"
    false_positive = "false_positive"
    evasion_mutation = "evasion_mutation"


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class SensorConfig(StrictModel):
    kind: SensorKind = SensorKind.local_telemetry
    cid_env: str = "FALCON_CID"
    grouping_tag: str = DEFAULT_GROUPING_TAG
    installer_path: str | None = None
    cleanup_on_nuke: bool = True
    custom_install_script: str | None = None
    custom_cleanup_script: str | None = None

    @field_validator("grouping_tag")
    @classmethod
    def require_grouping_tag(cls, value: str) -> str:
        tag = value.strip()
        if not tag:
            raise ValueError("grouping_tag must not be empty: it keeps lab hosts out of production host groups")
        if not GROUPING_TAG_PATTERN.fullmatch(tag):
            raise ValueError("grouping_tag may contain only letters, digits, '/', '_', '-' and commas")
        return tag

    @field_validator("cid_env")
    @classmethod
    def require_env_name(cls, value: str) -> str:
        if not ENV_NAME_PATTERN.fullmatch(value):
            raise ValueError("cid_env must be the NAME of an environment variable, not the CID itself")
        return value


class TelemetryConfig(StrictModel):
    kind: TelemetryKind = TelemetryKind.local_sigma
    endpoint_env: str = "LOGSCALE_URL"
    repo_or_index: str | None = None
    token_env: str = "LOGSCALE_TOKEN"
    ingest_timeout_seconds: float = Field(default=180.0, ge=0)
    poll_interval_seconds: float = Field(default=10.0, gt=0)

    @field_validator("endpoint_env", "token_env")
    @classmethod
    def require_env_name(cls, value: str) -> str:
        if not ENV_NAME_PATTERN.fullmatch(value):
            raise ValueError("must be the NAME of an environment variable, not its value")
        return value


class LabProfile(StrictModel):
    name: str
    os: OSKind = OSKind.linux
    driver: DriverKind = DriverKind.local_mock
    image_or_vm: str = ""
    sensor: SensorConfig = Field(default_factory=SensorConfig)
    telemetry: TelemetryConfig = Field(default_factory=TelemetryConfig)
    env: dict[str, str] = Field(default_factory=dict)
    labels: dict[str, str] = Field(default_factory=dict)
    driver_options: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def check_combination(self) -> LabProfile:
        if self.driver is DriverKind.hyperv and self.os is not OSKind.windows:
            raise ValueError("the hyperv driver uses PowerShell Direct, which needs os: windows")
        if self.driver is DriverKind.lima and self.os is not OSKind.linux:
            raise ValueError("the lima driver only runs Linux guests, use os: linux")
        if not self.image_or_vm:
            default = DEFAULT_IMAGES.get((self.driver.value, self.os.value))
            if default is None:
                raise ValueError(f"image_or_vm is required for driver {self.driver.value}")
            self.image_or_vm = default
        if self.image_or_vm.startswith("-"):
            raise ValueError("image_or_vm must not start with '-'")
        for name in self.env:
            if not ENV_NAME_PATTERN.fullmatch(name):
                raise ValueError(f"invalid environment variable name in env: {name!r}")
        return self


class WorkbenchConfig(StrictModel):
    version: int = 1
    default_profile: str = "local-mock"
    profiles: dict[str, LabProfile] = Field(default_factory=dict)

    @model_validator(mode="before")
    @classmethod
    def fill_profile_names(cls, data: Any) -> Any:
        if not isinstance(data, dict) or not isinstance(data.get("profiles"), dict):
            return data
        profiles = {
            key: {"name": key, **value} if isinstance(value, dict) else value for key, value in data["profiles"].items()
        }
        return {**data, "profiles": profiles}


class LabInstance(BaseModel):
    lab_id: str
    profile_name: str
    driver: DriverKind
    os: OSKind
    status: LabStatus = LabStatus.starting
    created_at: datetime = Field(default_factory=utcnow)
    metadata: dict[str, Any] = Field(default_factory=dict)
    sensor_host_id: str | None = None


class TelemetryEvent(BaseModel):
    timestamp: datetime = Field(default_factory=utcnow)
    event_type: str = "process_creation"
    host: str = ""
    os: OSKind = OSKind.linux
    image: str | None = None
    command_line: str | None = None
    parent_image: str | None = None
    user: str | None = None
    target_filename: str | None = None
    dest_ip: str | None = None
    dest_port: int | None = None
    correlation_id: str | None = None
    raw: dict[str, Any] = Field(default_factory=dict)

    @computed_field
    @property
    def process_name(self) -> str | None:
        return re.split(r"[\\/]", self.image)[-1] if self.image else None


class ExecResult(BaseModel):
    lab_id: str
    command: str
    shell: str
    correlation_id: str
    started_at: datetime
    finished_at: datetime
    exit_code: int
    stdout: str = ""
    stderr: str = ""
    simulated: bool = False
    timed_out: bool = False
    events: list[TelemetryEvent] = Field(default_factory=list)


class DetectionTestCase(StrictModel):
    name: str
    command: str
    description: str = ""
    shell: str | None = None
    tags: list[str] = Field(default_factory=list)


class DetectionSuite(StrictModel):
    name: str
    description: str = ""
    profile: str | None = None
    rule_path: str | None = None
    rule_inline: str | dict[str, Any] | None = None
    true_positives: list[DetectionTestCase] = Field(default_factory=list)
    false_positives: list[DetectionTestCase] = Field(default_factory=list)
    evasion_mutations: list[DetectionTestCase] = Field(default_factory=list)

    @model_validator(mode="after")
    def check_contents(self) -> DetectionSuite:
        if bool(self.rule_path) == bool(self.rule_inline):
            raise ValueError("set exactly one of rule_path or rule_inline")
        if not self.true_positives:
            raise ValueError("a suite needs at least one true_positives case")
        return self

    def cases(self) -> list[tuple[CaseKind, DetectionTestCase]]:
        return [
            *((CaseKind.true_positive, case) for case in self.true_positives),
            *((CaseKind.false_positive, case) for case in self.false_positives),
            *((CaseKind.evasion_mutation, case) for case in self.evasion_mutations),
        ]


class CaseResult(BaseModel):
    name: str
    kind: CaseKind
    command: str
    passed: bool
    rule_fired: bool = False
    correlation_id: str = ""
    exit_code: int | None = None
    simulated: bool = False
    matched_events: list[TelemetryEvent] = Field(default_factory=list)
    missed_events: list[TelemetryEvent] = Field(default_factory=list)
    feedback: str = ""
    warnings: list[str] = Field(default_factory=list)
    error: str | None = None


class VerificationReport(BaseModel):
    suite_name: str
    rule_title: str
    profile_name: str
    lab_id: str
    lab_kept: bool = False
    verifier: TelemetryKind
    simulated: bool = False
    started_at: datetime
    finished_at: datetime
    passed: bool
    verdict: Literal["pass", "pass-with-evasion-gaps", "fail"]
    tp_passed: int
    tp_total: int
    fp_passed: int
    fp_total: int
    evasion_caught: int
    evasion_total: int
    recall: float | None
    fp_rate: float | None
    evasion_survival: float | None
    cases: list[CaseResult] = Field(default_factory=list)
    messages: list[str] = Field(default_factory=list)


class DoctorCheck(BaseModel):
    name: str
    ok: bool
    detail: str
    fix: str = ""
