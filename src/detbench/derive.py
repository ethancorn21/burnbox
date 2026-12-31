from __future__ import annotations

import ipaddress
import ntpath
import posixpath
import re
import shlex
from collections.abc import Iterator
from dataclasses import dataclass, field, replace
from datetime import datetime
from typing import Any
from urllib.parse import urlsplit

from detbench.errors import DetbenchError
from detbench.models import OSKind, TelemetryEvent

MAX_DEPTH = 8
PROCESS_SUBSTITUTION_PATH = "/dev/fd/63"
LINUX_HOME = "/root"

LINUX_SHELLS = {"sh", "bash", "dash", "ash", "zsh", "ksh"}
WINDOWS_SHELLS = {"cmd", "powershell", "pwsh"}
LINUX_BUILTINS = {
    ".", ":", "[", "[[", "alias", "bg", "break", "cd", "continue", "declare", "echo", "eval", "exit", "export",
    "false", "fg", "for", "case", "hash", "jobs", "let", "local", "printf", "pwd", "read", "return", "select",
    "set", "shift", "source", "test", "trap", "true", "type", "ulimit", "umask", "unalias", "unset", "wait",
    "function", "esac", "fi", "done", "}",
}  # fmt: skip
LINUX_PREFIX_WORDS = {"if", "then", "elif", "else", "while", "until", "do", "!", "{", "time", "exec", "command"}
LINUX_LAUNCHERS = {"sudo", "env", "nohup", "setsid", "xargs"}
LAUNCHER_OPTIONS_WITH_VALUE = {"sudo": {"-u", "-g", "-h", "-p", "-C"}, "xargs": {"-I", "-n", "-P", "-L", "-d"}}
CMD_BUILTINS = {
    "assoc", "break", "call", "cd", "chdir", "cls", "color", "copy", "date", "del", "dir", "echo", "echo.",
    "erase", "exit", "for", "ftype", "goto", "if", "md", "mkdir", "mklink", "move", "path", "pause", "popd",
    "prompt", "pushd", "rd", "rem", "ren", "rename", "rmdir", "set", "setlocal", "shift", "time", "title",
    "type", "ver", "verify", "vol",
}  # fmt: skip
POWERSHELL_EXTERNALS = {
    "bitsadmin", "certutil", "cmd", "cscript", "curl.exe", "hostname", "ipconfig", "mshta", "msiexec", "net",
    "net1", "netsh", "nltest", "notepad", "ping", "powershell", "pwsh", "reg", "regsvr32", "rundll32", "schtasks",
    "systeminfo", "taskkill", "tasklist", "vssadmin", "wevtutil", "whoami", "wmic", "wscript",
}  # fmt: skip
WINDOWS_IMAGES = {
    "powershell": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
    "pwsh": r"C:\Program Files\PowerShell\7\pwsh.exe",
}
DOWNLOADERS = {"curl", "wget"}
OUTPUT_OPTIONS = {"curl": {"-o", "--output"}, "wget": {"-O", "--output-document"}}
ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
SHELL_COMMAND_FLAG = re.compile(r"^-[a-z]*c[a-z]*$")
POWERSHELL_COMMAND_FLAG = re.compile(r"\s[-/]c(?:o(?:m(?:m(?:a(?:nd?)?)?)?)?)?\s+(.+)$", re.IGNORECASE | re.DOTALL)
CMD_COMMAND_FLAG = re.compile(r"\s/[ck]\s*(.+)$", re.IGNORECASE | re.DOTALL)
URL = re.compile(r"^(?:https?|ftp)://", re.IGNORECASE)


@dataclass(frozen=True)
class Segment:
    text: str
    writes: tuple[str, ...] = ()


@dataclass
class Script:
    segments: list[Segment] = field(default_factory=list)
    nested: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class Origin:
    os: OSKind
    host: str
    user: str
    at: datetime
    correlation_id: str
    source: str
    side_effects: bool = False


def supported_shells(os_kind: OSKind) -> set[str]:
    return WINDOWS_SHELLS if os_kind is OSKind.windows else LINUX_SHELLS


def resolve_shell(os_kind: OSKind, shell: str | None) -> str:
    chosen = (shell or ("cmd" if os_kind is OSKind.windows else "sh")).lower()
    if chosen not in supported_shells(os_kind):
        options = ", ".join(sorted(supported_shells(os_kind)))
        raise DetbenchError(f"shell {chosen!r} is not available on {os_kind.value}", f"Use one of: {options}.")
    return chosen


class PosixScanner:
    def __init__(self, text: str) -> None:
        self.text = text
        self.position = 0
        self.script = Script()
        self.buffer = ""
        self.writes: list[str] = []
        self.heredocs: list[str] = []

    def scan(self) -> Script:
        while self.position < len(self.text):
            self._step()
        self._flush()
        return self.script

    def _at(self, prefix: str) -> bool:
        return self.text.startswith(prefix, self.position)

    def _flush(self) -> None:
        if self.buffer.strip() or self.writes:
            self.script.segments.append(Segment(self.buffer.strip(), tuple(self.writes)))
        self.buffer = ""
        self.writes = []

    def _step(self) -> None:
        char = self.text[self.position]
        if char == "\\":
            self.buffer += self.text[self.position : self.position + 2]
            self.position += 2
        elif char == "'":
            self.buffer += self._single_quoted()
        elif char == '"':
            self.buffer += self._double_quoted()
        elif self._at("<(") or self._at(">("):
            self.position += 1
            self.script.nested.append(self._parenthesized())
            self.buffer += PROCESS_SUBSTITUTION_PATH
        elif char == "`" or (self._at("$(") and not self._at("$((")):
            self.buffer += self._substitution()
        elif char in "<>" or self._at("&>"):
            self._redirect()
        elif char == "#" and (not self.buffer or self.buffer[-1].isspace()):
            end = self.text.find("\n", self.position)
            self.position = len(self.text) if end < 0 else end
        elif char in "|&;()\n":
            self._flush()
            self.position += 1
            if char == "\n":
                self._skip_heredocs()
        else:
            self.buffer += char
            self.position += 1

    def _single_quoted(self) -> str:
        end = self.text.find("'", self.position + 1)
        end = len(self.text) if end < 0 else end + 1
        quoted = self.text[self.position : end]
        self.position = end
        return quoted

    def _double_quoted(self) -> str:
        result = '"'
        self.position += 1
        while self.position < len(self.text):
            char = self.text[self.position]
            if char == "\\":
                result += self.text[self.position : self.position + 2]
                self.position += 2
            elif char == '"':
                self.position += 1
                return result + '"'
            elif char == "`" or (self._at("$(") and not self._at("$((")):
                result += self._substitution()
            else:
                result += char
                self.position += 1
        return result

    def _substitution(self) -> str:
        start = self.position
        if self.text[start] == "`":
            end = self.text.find("`", start + 1)
            end = len(self.text) if end < 0 else end
            self.script.nested.append(self.text[start + 1 : end])
            self.position = min(end + 1, len(self.text))
        else:
            self.position += 1
            self.script.nested.append(self._parenthesized())
        return self.text[start : self.position]

    def _parenthesized(self) -> str:
        start = self.position + 1
        depth = 0
        while self.position < len(self.text):
            char = self.text[self.position]
            if char == "\\":
                self.position += 2
                continue
            if char == "'":
                self._single_quoted()
                continue
            if char == '"':
                end = re.compile(r'"(?:\\.|[^"\\])*"', re.DOTALL).match(self.text, self.position)
                self.position = end.end() if end else len(self.text)
                continue
            depth += {"(": 1, ")": -1}.get(char, 0)
            self.position += 1
            if depth == 0:
                return self.text[start : self.position - 1]
        return self.text[start:]

    def _redirect(self) -> None:
        self.buffer = re.sub(r"(^|\s)\d+$", r"\1", self.buffer)
        operator_match = re.compile(r"&>>?|<<<|<<-?|<&|<>|<|>>|>&|>\||>").match(self.text, self.position)
        assert operator_match is not None
        operator = operator_match.group()
        self.position = operator_match.end()
        word_match = re.compile(r"[ \t]*((?:'[^']*'|\"[^\"]*\"|\\.|[^\s|&;()<>'\"\\])*)").match(
            self.text, self.position
        )
        word = word_match.group(1) if word_match else ""
        self.position = word_match.end() if word_match else self.position
        target = "".join(_split_words(word))
        if operator in ("<<", "<<-"):
            self.heredocs.append(target)
        elif ">" in operator and operator != "<>" and target and not target.startswith("/dev/"):
            duplicates_descriptor = operator == ">&" and (target.isdigit() or target == "-")
            if not duplicates_descriptor:
                self.writes.append(target)

    def _skip_heredocs(self) -> None:
        for terminator in self.heredocs:
            while self.position < len(self.text):
                end = self.text.find("\n", self.position)
                end = len(self.text) if end < 0 else end
                line = self.text[self.position : end]
                self.position = min(end + 1, len(self.text))
                if line.strip() == terminator:
                    break
        self.heredocs = []


def _split_words(text: str) -> list[str]:
    try:
        return shlex.split(text)
    except ValueError:
        return text.split()


def _linux_image(name: str) -> str:
    return name if "/" in name else f"/usr/bin/{name}"


def _windows_name(token: str) -> str:
    name = ntpath.basename(token).lower()
    return name.removesuffix(".exe")


def _windows_image(token: str) -> str:
    if "\\" in token:
        return token if token.lower().endswith((".exe", ".com", ".scr")) else f"{token}.exe"
    name = _windows_name(token)
    return WINDOWS_IMAGES.get(name, rf"C:\Windows\System32\{name}.exe")


def _event(origin: Origin, role: str, event_type: str = "process_creation", **fields: Any) -> TelemetryEvent:
    extra = fields.pop("raw", {})
    return TelemetryEvent(
        timestamp=origin.at,
        event_type=event_type,
        host=origin.host,
        os=origin.os,
        user=origin.user,
        correlation_id=origin.correlation_id,
        raw={**extra, "detbench": {"source": origin.source, "role": role}},
        **fields,
    )


def _network_event(origin: Origin, image: str, url: str) -> TelemetryEvent | None:
    parts = urlsplit(url)
    if not parts.hostname:
        return None
    try:
        address: str | None = str(ipaddress.ip_address(parts.hostname))
    except ValueError:
        address = None
    default_port = {"https": 443, "http": 80, "ftp": 21}[parts.scheme.lower()]
    try:
        port = parts.port or default_port
    except ValueError:
        port = default_port
    return _event(
        origin,
        "side-effect",
        "network_connection",
        image=image,
        dest_ip=address,
        dest_port=port,
        raw={"DestinationHostname": parts.hostname, "Initiated": "true"},
    )


def _file_event(origin: Origin, image: str, target: str) -> TelemetryEvent:
    return _event(origin, "side-effect", "file_event", image=image, target_filename=posixpath.join(LINUX_HOME, target))


def _linux_side_effects(origin: Origin, name: str, image: str, argv: list[str]) -> Iterator[TelemetryEvent]:
    if name not in DOWNLOADERS:
        return
    for index, token in enumerate(argv[1:], start=1):
        if URL.match(token):
            event = _network_event(origin, image, token)
            if event:
                yield event
        elif token in OUTPUT_OPTIONS[name] and index + 1 < len(argv) and argv[index + 1] != "-":
            yield _file_event(origin, image, argv[index + 1])


def _strip_prefix(argv: list[str]) -> list[str]:
    remaining = list(argv)
    while remaining and (remaining[0] in LINUX_PREFIX_WORDS or ASSIGNMENT.match(remaining[0])):
        remaining.pop(0)
    return remaining


def _launched_command(name: str, argv: list[str]) -> list[str]:
    remaining = argv[1:]
    while remaining and (remaining[0].startswith("-") or ASSIGNMENT.match(remaining[0])):
        option = remaining.pop(0)
        if option in LAUNCHER_OPTIONS_WITH_VALUE.get(name, set()) and remaining:
            remaining.pop(0)
    return remaining


def _linux_process(origin: Origin, argv: list[str], parent: str, depth: int) -> Iterator[TelemetryEvent]:
    argv = _strip_prefix(argv)
    if not argv or argv[0] in LINUX_BUILTINS or argv[0].startswith(("$", "`")) or depth > MAX_DEPTH:
        return
    name = posixpath.basename(argv[0])
    image = _linux_image(argv[0])
    yield _event(origin, "command", image=image, command_line=" ".join(argv), parent_image=parent)
    if origin.side_effects:
        yield from _linux_side_effects(origin, name, image, argv)
    if name in LINUX_LAUNCHERS:
        child_origin = replace(origin, user="root") if name == "sudo" else origin
        yield from _linux_process(child_origin, _launched_command(name, argv), image, depth + 1)
    elif name in LINUX_SHELLS:
        flag = next((index for index, token in enumerate(argv) if SHELL_COMMAND_FLAG.match(token)), None)
        if flag is not None and flag + 1 < len(argv):
            yield from _linux_script(origin, argv[flag + 1], image, depth + 1)


def _linux_script(origin: Origin, text: str, parent: str, depth: int) -> Iterator[TelemetryEvent]:
    if depth > MAX_DEPTH:
        return
    script = PosixScanner(text).scan()
    for nested in script.nested:
        yield from _linux_script(origin, nested, parent, depth + 1)
    for segment in script.segments:
        yield from _linux_process(origin, _split_words(segment.text), parent, depth)
        if origin.side_effects:
            for target in segment.writes:
                yield _file_event(origin, parent, target)


def _split_windows(text: str, separators: str, strip_carets: bool) -> list[str]:
    parts = [""]
    quote = ""
    quotes = '"' if strip_carets else "\"'"
    position = 0
    while position < len(text):
        char = text[position]
        if quote:
            quote = "" if char == quote else quote
            parts[-1] += char
        elif char in quotes:
            quote = char
            parts[-1] += char
        elif strip_carets and char == "^":
            position += 1
            parts[-1] += text[position : position + 1]
        elif char in separators:
            parts.append("")
        else:
            parts[-1] += char
        position += 1
    return [part.strip() for part in parts if part.strip()]


def _windows_first_token(text: str) -> str:
    match = re.match(r'\s*((?:"[^"]*"|[^\s"])+)', text)
    return match.group(1).replace('"', "") if match else ""


def _unquote(text: str) -> str:
    stripped = text.strip()
    if len(stripped) >= 2 and stripped[0] == stripped[-1] and stripped[0] in "\"'":
        return stripped[1:-1]
    return stripped


def _windows_script(origin: Origin, text: str, shell: str, parent: str, depth: int) -> Iterator[TelemetryEvent]:
    if depth > MAX_DEPTH:
        return
    is_cmd = shell == "cmd"
    for part in _split_windows(text, "|&\n" if is_cmd else "|;\n", strip_carets=is_cmd):
        command = re.sub(r"^(?:@|&\s*|start\s+(?:/\w+\s+)*)", "", part, flags=re.IGNORECASE)
        token = _windows_first_token(command)
        name = _windows_name(token)
        is_process = (
            name not in CMD_BUILTINS if is_cmd else token.lower().endswith(".exe") or name in POWERSHELL_EXTERNALS
        )
        if not name or not is_process:
            continue
        image = _windows_image(token)
        yield _event(origin, "command", image=image, command_line=command, parent_image=parent)
        flag = {"cmd": CMD_COMMAND_FLAG, "powershell": POWERSHELL_COMMAND_FLAG, "pwsh": POWERSHELL_COMMAND_FLAG}
        nested = flag[name].search(command) if name in flag else None
        if nested:
            yield from _windows_script(origin, _unquote(nested.group(1)), name, image, depth + 1)


def derive_events(origin: Origin, command: str, shell: str) -> list[TelemetryEvent]:
    if origin.os is OSKind.linux:
        image = _linux_image(shell)
        wrapper = _event(
            origin, "shell-wrapper", image=image, command_line=f"{shell} -c {command}", parent_image="detbench"
        )
        return [wrapper, *_linux_script(origin, command, image, 0)]
    image = _windows_image(shell)
    if shell == "cmd":
        first = _event(
            origin, "shell-wrapper", image=image, command_line=f"cmd.exe /c {command}", parent_image="detbench"
        )
    else:
        first = _event(origin, "shell-wrapper", "ps_script", image=image, raw={"ScriptBlockText": command})
    return [first, *_windows_script(origin, command, shell, image, 0)]
