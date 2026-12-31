from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ElementTree
from datetime import UTC, datetime
from typing import Any

from pydantic import ValidationError

from detbench.models import OSKind, TelemetryEvent, utcnow

SYSMON_EVENT = re.compile(r"<Event[ >].*?</Event>", re.DOTALL)
SYSMON_CATEGORIES = {
    1: "process_creation",
    3: "network_connection",
    5: "process_termination",
    6: "driver_load",
    7: "image_load",
    8: "create_remote_thread",
    10: "process_access",
    11: "file_event",
    12: "registry_event",
    13: "registry_event",
    14: "registry_event",
    17: "pipe_created",
    18: "pipe_created",
    22: "dns_query",
    23: "file_delete",
}
FIELD_MAP = {
    "Image": "image",
    "CommandLine": "command_line",
    "ParentImage": "parent_image",
    "User": "user",
    "TargetFilename": "target_filename",
    "DestinationIp": "dest_ip",
    "DestinationPort": "dest_port",
}
SENSOR_MARK = {"detbench": {"source": "sensor", "role": "observed"}}


def _parse_sysmon_time(value: str | None) -> datetime:
    if not value:
        return utcnow()
    try:
        return datetime.fromisoformat(value.strip().replace(" ", "T")[:26]).replace(tzinfo=UTC)
    except ValueError:
        return utcnow()


def _mapped_fields(data: dict[str, Any]) -> dict[str, Any]:
    return {target: data[name] for name, target in FIELD_MAP.items() if data.get(name) not in (None, "")}


def parse_sysmon_xml(text: str, os_kind: OSKind, host: str) -> list[TelemetryEvent]:
    events = []
    for block in SYSMON_EVENT.findall(text):
        try:
            root = ElementTree.fromstring(re.sub(r"\sxmlns=(['\"]).*?\1", "", block, count=1))
        except ElementTree.ParseError:
            events.append(_unparsed(block, os_kind, host))
            continue
        event_id = int(root.findtext("System/EventID") or 0)
        data = {item.get("Name", ""): item.text or "" for item in root.iterfind("EventData/Data")}
        events.append(
            TelemetryEvent(
                timestamp=_parse_sysmon_time(data.get("UtcTime")),
                event_type=SYSMON_CATEGORIES.get(event_id, f"sysmon_{event_id}"),
                host=root.findtext("System/Computer") or host,
                os=os_kind,
                raw={**data, "EventID": event_id, **SENSOR_MARK},
                **_mapped_fields(data),
            )
        )
    return events


def _unparsed(text: str, os_kind: OSKind, host: str) -> TelemetryEvent:
    return TelemetryEvent(event_type="unparsed", host=host, os=os_kind, raw={"line": text, **SENSOR_MARK})


def parse_jsonl(text: str, os_kind: OSKind, host: str) -> list[TelemetryEvent]:
    events = []
    for line in filter(str.strip, text.splitlines()):
        try:
            data = json.loads(line)
            if not isinstance(data, dict):
                raise ValueError("not an object")
            native = {key: data[key] for key in TelemetryEvent.model_fields if key in data and key != "raw"}
            nested = data.get("raw") if isinstance(data.get("raw"), dict) else {}
            fields = {"host": host, "os": os_kind, **_mapped_fields(data), **native}
            events.append(TelemetryEvent.model_validate({**fields, "raw": {**data, **nested, **SENSOR_MARK}}))
        except (ValueError, ValidationError):
            events.append(_unparsed(line, os_kind, host))
    return events
