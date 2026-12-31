from __future__ import annotations

import os
import shlex
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from detbench.errors import DriverError
from detbench.models import OSKind
from detbench.procs import CommandResult
from detbench.winguest import POWERSHELL_STDIN_ARGS, parse_case, render_case

SSH_CONNECT_TIMEOUT = 5
WINDOWS_POWERSHELL = f'powershell.exe {" ".join(POWERSHELL_STDIN_ARGS[:-1])} "{POWERSHELL_STDIN_ARGS[-1]}"'


@dataclass(frozen=True)
class SshGuest:
    run_tool: Callable[..., CommandResult]
    os: OSKind
    port: int
    user: str
    key: str | None = None
    host: str = "127.0.0.1"

    def _options(self) -> list[str]:
        options = [
            "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=no",
            "-o", f"UserKnownHostsFile={os.devnull}",
            "-o", "LogLevel=ERROR",
            "-o", f"ConnectTimeout={SSH_CONNECT_TIMEOUT}",
        ]  # fmt: skip
        return [*options, "-i", str(Path(self.key).expanduser())] if self.key else options

    def _run(self, remote: str, timeout: float, stdin: str | None = None) -> CommandResult:
        argv = ["ssh", *self._options(), "-p", str(self.port), f"{self.user}@{self.host}", remote]
        return self.run_tool(argv, stdin=stdin, timeout=timeout)

    def is_ready(self) -> bool:
        return self._run("exit 0", timeout=SSH_CONNECT_TIMEOUT * 3).ok

    def run_script(self, script: str, timeout: float) -> CommandResult:
        if self.os is OSKind.windows:
            return self._run(WINDOWS_POWERSHELL, timeout, script)
        return self._run("sh -s" if self.user == "root" else "sudo -n sh -s", timeout, script)

    def run_case(self, command: str, shell: str, timeout: float) -> CommandResult:
        if self.os is OSKind.windows:
            return parse_case(self._run(WINDOWS_POWERSHELL, timeout, render_case(command, shell)))
        return self._run(f"{shell} -c {shlex.quote(command)}", timeout)

    def copy_in(self, source: Path, destination: str) -> None:
        remote = f"{self.user}@{self.host}:{destination.replace(chr(92), '/')}"
        argv = ["scp", *self._options(), "-P", str(self.port), str(source), remote]
        result = self.run_tool(argv, timeout=600)
        if not result.ok:
            raise DriverError(f"copying {source.name} into the lab failed: {result.output[:300]}")
