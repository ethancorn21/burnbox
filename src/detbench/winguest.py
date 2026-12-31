from __future__ import annotations

import json

from detbench.procs import CommandResult

POWERSHELL_STDIN_ARGS = (
    "-NoProfile",
    "-NonInteractive",
    "-Command",
    "& ([ScriptBlock]::Create([Console]::In.ReadToEnd()))",
)
RESULT_MARKER = "DETBENCH_RESULT:"

RUN_CMD = """
$outFile = [IO.Path]::GetTempFileName()
$errFile = [IO.Path]::GetTempFileName()
$process = Start-Process -FilePath $env:ComSpec -ArgumentList ('/d /s /c "' + $command + '"') `
  -NoNewWindow -Wait -PassThru -RedirectStandardOutput $outFile -RedirectStandardError $errFile
$code = $process.ExitCode
$out = [string](Get-Content -Raw -LiteralPath $outFile)
$err = [string](Get-Content -Raw -LiteralPath $errFile)
Remove-Item -LiteralPath $outFile, $errFile -Force
"""

RUN_POWERSHELL = """
$err = ''
$global:LASTEXITCODE = 0
try {
  $out = [string](& ([ScriptBlock]::Create($command)) 2>&1 | Out-String)
  $code = $global:LASTEXITCODE
} catch {
  $out = ''
  $err = [string]$_
  $code = 1
}
"""

RUN_PWSH = """
$out = [string]($command | & pwsh.exe -NoProfile -NonInteractive -Command - 2>&1 | Out-String)
$err = ''
$code = $LASTEXITCODE
"""

REPORT = f"""
'{RESULT_MARKER}' + (@{{ exit_code = $code; stdout = $out; stderr = $err }} | ConvertTo-Json -Compress)
"""

RUNNERS = {"cmd": RUN_CMD, "powershell": RUN_POWERSHELL, "pwsh": RUN_PWSH}


def ps_quote(text: str) -> str:
    parts = ["'"]
    for unit in _utf16_units(text):
        if unit == ord("'"):
            parts.append("''")
        elif unit < 128:
            parts.append(chr(unit))
        else:
            parts.append(f"'+[char]{unit}+'")
    parts.append("'")
    return f"({''.join(parts)})"


def _utf16_units(text: str) -> list[int]:
    encoded = text.encode("utf-16-le")
    return [int.from_bytes(encoded[index : index + 2], "little") for index in range(0, len(encoded), 2)]


def render_case(command: str, shell: str) -> str:
    return f"$command = {ps_quote(command)}\n{RUNNERS[shell]}\n{REPORT}"


def parse_case(result: CommandResult) -> CommandResult:
    for line in reversed(result.stdout.splitlines()):
        if line.startswith(RESULT_MARKER):
            payload = json.loads(line.removeprefix(RESULT_MARKER))
            return CommandResult(
                int(payload["exit_code"] or 0), payload.get("stdout") or "", payload.get("stderr") or ""
            )
    failure = result.exit_code or 1
    return CommandResult(failure, result.stdout, result.stderr or "the guest returned no result", result.timed_out)
