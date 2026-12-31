from __future__ import annotations

import os
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from burnbox.errors import ConfigError

ENV_EXAMPLE = """FALCON_CID=
FALCON_CLIENT_ID=
FALCON_CLIENT_SECRET=
FALCON_BASE_URL=https://api.crowdstrike.com
LOGSCALE_URL=
LOGSCALE_REPO=
LOGSCALE_TOKEN=
SPLUNK_URL=
SPLUNK_TOKEN=
SENTINEL_WORKSPACE_ID=
SENTINEL_TOKEN=
BURNBOX_INGEST_URL=
BURNBOX_INGEST_TOKEN=
BURNBOX_VM_USER=
BURNBOX_VM_PASSWORD=
"""

SECRET_NAMES = (
    "FALCON_CID",
    "FALCON_CLIENT_ID",
    "FALCON_CLIENT_SECRET",
    "LOGSCALE_TOKEN",
    "SPLUNK_TOKEN",
    "SENTINEL_TOKEN",
    "BURNBOX_INGEST_TOKEN",
    "BURNBOX_VM_PASSWORD",
)
SHORTEST_REDACTED_SECRET = 6


def parse_env(text: str, source: str) -> dict[str, str]:
    values = {}
    for number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        name, separator, value = stripped.removeprefix("export ").partition("=")
        if not separator:
            raise ConfigError(f"{source} line {number} is not NAME=value")
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        values[name.strip()] = value
    return values


def load_environment(directory: Path, environ: Mapping[str, str] | None = None) -> dict[str, str]:
    current = dict(os.environ if environ is None else environ)
    path = directory / ".env"
    if not path.is_file():
        return current
    return {**parse_env(path.read_text(encoding="utf-8"), str(path)), **current}


class Redactor:
    def __init__(self, env: Mapping[str, str], extra_names: Iterable[str] = ()) -> None:
        names = dict.fromkeys((*SECRET_NAMES, *extra_names))
        found = [(env[name], name) for name in names if len(env.get(name, "")) >= SHORTEST_REDACTED_SECRET]
        self.secrets = sorted(found, key=lambda item: len(item[0]), reverse=True)

    def text(self, value: str) -> str:
        for secret, name in self.secrets:
            value = value.replace(secret, f"[redacted:{name}]")
        return value

    def data(self, value: Any) -> Any:
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, dict):
            return {key: self.data(item) for key, item in value.items()}
        if isinstance(value, list):
            return [self.data(item) for item in value]
        return value
