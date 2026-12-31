from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from burnbox.config import BUILTIN_PROFILES, LoadedConfig
from burnbox.httpclient import HttpResponse
from burnbox.models import LabProfile, WorkbenchConfig
from burnbox.procs import CommandResult, ToolMissingError, run_command
from burnbox.workbench import Workbench

REPO = Path(__file__).resolve().parent.parent
FAKE_CID = "0123456789ABCDEF0123456789ABCDEF-01"
FAKE_AID = "aabbccddeeff00112233445566778899"


@dataclass
class Call:
    argv: list[str]
    stdin: str | None
    env: dict[str, str] | None

    @property
    def line(self) -> str:
        return " ".join(self.argv)


@dataclass
class FakeRunner:
    rules: list[tuple[str, CommandResult | Callable[[Call], CommandResult]]] = field(default_factory=list)
    calls: list[Call] = field(default_factory=list)
    missing: bool = False

    def on(self, text: str, result: CommandResult | Callable[[Call], CommandResult]) -> FakeRunner:
        self.rules.insert(0, (text, result))
        return self

    def __call__(self, argv, *, stdin=None, timeout=None, env=None, cwd=None) -> CommandResult:
        if self.missing:
            raise ToolMissingError(argv[0])
        call = Call(list(argv), stdin, dict(env) if env is not None else None)
        self.calls.append(call)
        searched = f"{call.line}\n{stdin or ''}"
        for text, result in self.rules:
            if text in searched:
                return result(call) if callable(result) else result
        return CommandResult(0)

    def lines(self) -> list[str]:
        return [call.line for call in self.calls]

    def find(self, text: str) -> Call:
        return next(call for call in self.calls if text in f"{call.line}\n{call.stdin or ''}")


@dataclass
class FakeHttp:
    routes: list[tuple[str, str, HttpResponse]] = field(default_factory=list)
    requests: list[dict[str, Any]] = field(default_factory=list)

    def on(self, method: str, text: str, status: int = 200, body: str = "{}") -> FakeHttp:
        self.routes.append((method, text, HttpResponse(status, body)))
        return self

    def __call__(self, method, url, *, headers=None, json_body=None, form=None, timeout=None) -> HttpResponse:
        self.requests.append(
            {
                "method": method,
                "url": url,
                "headers": dict(headers or {}),
                "json": json_body,
                "form": form,
                "timeout": timeout,
            }
        )
        matching = [item for item in self.routes if item[0] == method and item[1] in url]
        if not matching:
            return HttpResponse(404, '{"errors":[{"message":"no route"}]}')
        if len(matching) > 1:
            self.routes.remove(matching[0])
        return matching[0][2]


@pytest.fixture(autouse=True)
def clean_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("FALCON_CID", "FALCON_CLIENT_ID", "FALCON_CLIENT_SECRET", "FALCON_BASE_URL"):
        monkeypatch.delenv(name, raising=False)
    for name in ("LOGSCALE_URL", "LOGSCALE_TOKEN", "LOGSCALE_REPO", "BURNBOX_CONFIG", "BURNBOX_STATE_DIR"):
        monkeypatch.delenv(name, raising=False)
    for name in ("BURNBOX_INGEST_URL", "BURNBOX_INGEST_TOKEN"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("COLUMNS", "240")


@pytest.fixture
def runner() -> FakeRunner:
    return FakeRunner()


@pytest.fixture
def http() -> FakeHttp:
    return FakeHttp()


@pytest.fixture
def make_workbench(tmp_path: Path):
    def build(*profiles: LabProfile, env=None, runner=run_command, transport=None) -> Workbench:
        named = {profile.name: profile for profile in profiles}
        config = WorkbenchConfig(profiles={**BUILTIN_PROFILES, **named})
        loaded = LoadedConfig(config, tmp_path, tmp_path / ".burnbox")
        return Workbench(loaded, env or {}, runner, transport or FakeHttp(), sleep=lambda seconds: None)

    return build


@pytest.fixture
def execute_profile() -> LabProfile:
    return LabProfile(name="local-exec", driver_options={"mode": "execute"})
