from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TypeVar

import yaml
from pydantic import BaseModel, ValidationError

from burnbox.errors import ConfigError
from burnbox.models import DetectionSuite, DriverKind, LabProfile, OSKind, WorkbenchConfig
from burnbox.yamlio import load_yaml

Model = TypeVar("Model", bound=BaseModel)

CONFIG_NAME = "burnbox.yaml"
CONFIG_ENV = "BURNBOX_CONFIG"
STATE_ENV = "BURNBOX_STATE_DIR"

BUILTIN_PROFILES = {
    "local-mock": LabProfile(name="local-mock"),
    "local-mock-windows": LabProfile(name="local-mock-windows", os=OSKind.windows),
    "docker-linux": LabProfile(name="docker-linux", driver=DriverKind.docker),
    "identity-local": LabProfile(
        name="identity-local", os=OSKind.identity, driver=DriverKind.http_ingest, driver_options={"dry_run": True}
    ),
}


@dataclass(frozen=True)
class LoadedConfig:
    config: WorkbenchConfig
    base_dir: Path
    state_dir: Path
    path: Path | None = None

    def profile(self, name: str | None = None) -> LabProfile:
        wanted = name or self.config.default_profile
        if wanted not in self.config.profiles:
            raise ConfigError(f"unknown profile {wanted!r}", f"Available: {', '.join(sorted(self.config.profiles))}.")
        return self.config.profiles[wanted]


def describe_validation(error: ValidationError) -> str:
    problems = [
        f"{'.'.join(str(part) for part in item['loc']) or 'document'}: {item['msg']}" for item in error.errors()
    ]
    return "; ".join(problems)


def validate(model: type[Model], data: Any, source: str) -> Model:
    try:
        return model.model_validate(data)
    except ValidationError as error:
        raise ConfigError(f"{source} is not valid: {describe_validation(error)}") from error


def read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except OSError as error:
        raise ConfigError(f"cannot read {path}: {error.strerror}") from error


def load_config(explicit: Path | None = None, environ: Mapping[str, str] = os.environ) -> LoadedConfig:
    chosen = explicit or (Path(environ[CONFIG_ENV]) if environ.get(CONFIG_ENV) else None)
    path = chosen or Path.cwd() / CONFIG_NAME
    if chosen is None and not path.exists():
        config = WorkbenchConfig()
        source = None
    else:
        config = validate(WorkbenchConfig, load_yaml(read_text(path), str(path)) or {}, str(path))
        source = path.resolve()
    base_dir = source.parent if source else Path.cwd()
    state_dir = Path(environ[STATE_ENV]) if environ.get(STATE_ENV) else base_dir / ".burnbox"
    merged = config.model_copy(update={"profiles": {**BUILTIN_PROFILES, **config.profiles}})
    return LoadedConfig(merged, base_dir, state_dir.resolve(), source)


def dump_config(config: WorkbenchConfig) -> str:
    data = config.model_dump(mode="json", exclude_none=True)
    for profile in data["profiles"].values():
        profile.pop("name")
        for key in ("env", "labels", "driver_options"):
            if not profile[key]:
                profile.pop(key)
    return yaml.safe_dump(data, sort_keys=False)


def load_suite(path: Path) -> DetectionSuite:
    return validate(DetectionSuite, load_yaml(read_text(path), str(path)), str(path))


def parse_suite(text: str) -> DetectionSuite:
    return validate(DetectionSuite, load_yaml(text, "suite"), "suite")
