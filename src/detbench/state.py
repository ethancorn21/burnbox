from __future__ import annotations

import json
import os
import re
import secrets
import tempfile
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from pathlib import Path

from detbench.errors import StateError
from detbench.models import LabInstance, TelemetryEvent

LAB_ID_PATTERN = re.compile(r"^lab-[0-9a-f]{10}$")
LOCK_LENGTH = 1


def new_lab_id() -> str:
    return f"lab-{secrets.token_hex(5)}"


def require_lab_id(lab_id: str) -> str:
    if not LAB_ID_PATTERN.fullmatch(lab_id):
        raise StateError(f"invalid lab id: {lab_id!r}", "Run `detbench status` to list lab ids.")
    return lab_id


@contextmanager
def locked(path: Path) -> Iterator[None]:
    with path.open("a+b") as handle:
        if os.name == "nt":
            import msvcrt

            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK, LOCK_LENGTH)
            try:
                yield
            finally:
                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, LOCK_LENGTH)
        else:
            import fcntl

            fcntl.flock(handle, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(handle, fcntl.LOCK_UN)


class StateStore:
    def __init__(self, root: Path) -> None:
        self.root = root.resolve()
        self.state_file = self.root / "state.json"
        self.logs_dir = self.root / "logs"
        self.lock_file = self.root / "state.lock"

    def _ensure(self) -> None:
        self.logs_dir.mkdir(parents=True, exist_ok=True)

    def _load(self) -> dict[str, LabInstance]:
        if not self.state_file.exists():
            return {}
        try:
            data = json.loads(self.state_file.read_text(encoding="utf-8"))
            return {key: LabInstance.model_validate(value) for key, value in data["labs"].items()}
        except (ValueError, KeyError, AttributeError) as error:
            raise StateError(
                f"{self.state_file} is not readable: {error}",
                "Move the file aside, then check for leftover labs with your driver's own tools.",
            ) from error

    def _write(self, labs: dict[str, LabInstance]) -> None:
        payload = {"version": 1, "labs": {key: lab.model_dump(mode="json") for key, lab in labs.items()}}
        descriptor, name = tempfile.mkstemp(dir=self.root, prefix="state-", suffix=".tmp")
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2)
        os.replace(name, self.state_file)

    def list(self) -> list[LabInstance]:
        return sorted(self._load().values(), key=lambda lab: lab.created_at)

    def get(self, lab_id: str) -> LabInstance:
        lab = self._load().get(require_lab_id(lab_id))
        if lab is None:
            raise StateError(f"no active lab {lab_id}", "Run `detbench status` to list labs.")
        return lab

    def save(self, lab: LabInstance) -> None:
        require_lab_id(lab.lab_id)
        self._ensure()
        with locked(self.lock_file):
            labs = self._load()
            labs[lab.lab_id] = lab
            self._write(labs)

    def remove(self, lab_id: str) -> None:
        require_lab_id(lab_id)
        self._ensure()
        with locked(self.lock_file):
            labs = self._load()
            labs.pop(lab_id, None)
            self._write(labs)

    def log_path(self, lab_id: str) -> Path:
        return self.logs_dir / f"{require_lab_id(lab_id)}.jsonl"

    def append_events(self, lab_id: str, events: Iterable[TelemetryEvent]) -> None:
        path = self.log_path(lab_id)
        self._ensure()
        lines = "".join(event.model_dump_json() + "\n" for event in events)
        with path.open("a", encoding="utf-8") as handle:
            handle.write(lines)

    def read_events(self, lab_id: str) -> list[TelemetryEvent]:
        path = self.log_path(lab_id)
        if not path.exists():
            return []
        with path.open(encoding="utf-8") as handle:
            return [TelemetryEvent.model_validate_json(line) for line in handle if line.strip()]
