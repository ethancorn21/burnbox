from __future__ import annotations

import subprocess
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

TIMEOUT_EXIT_CODE = 124


@dataclass(frozen=True)
class CommandResult:
    exit_code: int
    stdout: str = ""
    stderr: str = ""
    timed_out: bool = False

    @property
    def ok(self) -> bool:
        return self.exit_code == 0

    @property
    def output(self) -> str:
        return "\n".join(part for part in (self.stderr.strip(), self.stdout.strip()) if part)


class ToolMissingError(Exception):
    def __init__(self, tool: str) -> None:
        super().__init__(f"{tool} was not found on PATH")
        self.tool = tool


class CommandRunner(Protocol):
    def __call__(
        self,
        argv: Sequence[str],
        *,
        stdin: str | None = None,
        timeout: float | None = None,
        env: Mapping[str, str] | None = None,
        cwd: Path | None = None,
    ) -> CommandResult: ...


def _as_text(value: str | bytes | None) -> str:
    if value is None:
        return ""
    return value.decode("utf-8", "replace") if isinstance(value, bytes) else value


def run_command(
    argv: Sequence[str],
    *,
    stdin: str | None = None,
    timeout: float | None = None,
    env: Mapping[str, str] | None = None,
    cwd: Path | None = None,
) -> CommandResult:
    stdin_options = {"stdin": subprocess.DEVNULL} if stdin is None else {"input": stdin}
    try:
        completed = subprocess.run(
            list(argv),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            env=dict(env) if env is not None else None,
            cwd=cwd,
            check=False,
            **stdin_options,
        )
    except FileNotFoundError as error:
        raise ToolMissingError(argv[0]) from error
    except subprocess.TimeoutExpired as error:
        return CommandResult(
            TIMEOUT_EXIT_CODE,
            _as_text(error.stdout),
            f"{_as_text(error.stderr)}\ntimed out after {timeout:g}s".strip(),
            timed_out=True,
        )
    return CommandResult(completed.returncode, completed.stdout, completed.stderr)
