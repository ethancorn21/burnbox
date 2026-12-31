from __future__ import annotations

import functools
from collections.abc import Callable
from dataclasses import asdict
from pathlib import Path
from typing import Any

from mcp.server.mcpserver import MCPServer

from burnbox import __version__
from burnbox.errors import BurnboxError
from burnbox.models import ExecResult, LabInstance
from burnbox.templates import list_templates
from burnbox.workbench import Workbench

INSTRUCTIONS = (
    "Detection engineering workbench. Write a Sigma rule and a suite, call lab_verify, read the feedback for each "
    "case, fix the rule, and repeat. Use lab_up, lab_exec and lab_telemetry to explore an attack by hand. "
    "For identity, SaaS and cloud rules use a profile with the http-ingest driver: pick a template with "
    "lab_list_templates, put events in place of command in the suite, and try single events with lab_send_events. "
    "Call lab_nuke for every lab that you started. A result with simulated=true was not executed or sent."
)
OUTPUT_LIMIT = 8000
DEFAULT_EVENT_LIMIT = 50

Result = dict[str, Any]


def describe_lab(lab: LabInstance) -> Result:
    data = lab.model_dump(mode="json", exclude={"metadata"})
    shown = ("hostname", "user", "mode", "ingest_format", "ingest_host", "snapshots", "warnings", "viewer_port")
    return {**data, **{key: lab.metadata[key] for key in shown if key in lab.metadata}}


def describe_result(result: ExecResult) -> Result:
    data = result.model_dump(mode="json")
    for stream in ("stdout", "stderr"):
        data[f"{stream}_truncated"] = len(data[stream]) > OUTPUT_LIMIT
        data[stream] = data[stream][:OUTPUT_LIMIT]
    return data


def _errors_as_data(function: Callable[..., Result]) -> Callable[..., Result]:
    @functools.wraps(function)
    def wrapper(*args: Any, **kwargs: Any) -> Result:
        try:
            return {"ok": True, **function(*args, **kwargs)}
        except BurnboxError as error:
            return {"ok": False, "error": error.message, "hint": error.hint}

    return wrapper


class LabTools:
    def __init__(self, open_workbench: Callable[[], Workbench]) -> None:
        self.open_workbench = open_workbench

    @_errors_as_data
    def lab_doctor(self) -> Result:
        return {"checks": [check.model_dump(mode="json") for check in self.open_workbench().doctor()]}

    @_errors_as_data
    def lab_list_profiles(self) -> Result:
        workbench = self.open_workbench()
        return {
            "default_profile": workbench.loaded.config.default_profile,
            "profiles": [
                {
                    "name": name,
                    "os": profile.os.value,
                    "driver": profile.driver.value,
                    "image_or_vm": profile.image_or_vm,
                    "sensor": profile.sensor.kind.value,
                    "telemetry": profile.telemetry.kind.value,
                    "driver_options": profile.driver_options,
                }
                for name, profile in workbench.profiles().items()
            ],
        }

    @_errors_as_data
    def lab_status(self) -> Result:
        return {"labs": [describe_lab(lab) for lab in self.open_workbench().status()]}

    @_errors_as_data
    def lab_up(self, profile: str | None = None) -> Result:
        return {"lab": describe_lab(self.open_workbench().up(profile))}

    @_errors_as_data
    def lab_exec(self, lab_id: str, command: str, shell: str | None = None, timeout_seconds: float = 120.0) -> Result:
        return {"result": describe_result(self.open_workbench().exec(lab_id, command, shell, timeout_seconds))}

    @_errors_as_data
    def lab_send_events(self, lab_id: str, events: list[dict[str, Any]]) -> Result:
        return {"result": describe_result(self.open_workbench().send_events(lab_id, events))}

    @_errors_as_data
    def lab_list_templates(self) -> Result:
        return {"templates": list_templates()}

    @_errors_as_data
    def lab_telemetry(self, lab_id: str, rule_path: str | None = None, limit: int = DEFAULT_EVENT_LIMIT) -> Result:
        events = self.open_workbench().telemetry(lab_id, Path(rule_path) if rule_path else None)
        shown = events[-limit:] if limit > 0 else []
        return {
            "total": len(events),
            "returned": len(shown),
            "events": [event.model_dump(mode="json") for event in shown],
        }

    @_errors_as_data
    def lab_verify(
        self,
        suite_path: str | None = None,
        suite_yaml: str | None = None,
        lab_id: str | None = None,
        profile: str | None = None,
        keep_lab: bool = False,
    ) -> Result:
        path = Path(suite_path) if suite_path else None
        report = self.open_workbench().verify(path, suite_yaml, lab_id, profile, keep_lab)
        return {"report": report.model_dump(mode="json")}

    @_errors_as_data
    def lab_revert(self, lab_id: str, name: str = "baseline") -> Result:
        return {"lab": describe_lab(self.open_workbench().revert(lab_id, name))}

    @_errors_as_data
    def lab_nuke(self, lab_id: str) -> Result:
        return asdict(self.open_workbench().nuke(lab_id))


DESCRIPTIONS = {
    "lab_doctor": "Check which lab drivers work on this machine and which environment variables are missing.",
    "lab_list_profiles": "List the lab profiles with their OS, driver, sensor and telemetry verifier.",
    "lab_status": "List the labs that exist now.",
    "lab_up": "Start a clean lab from a profile and take a 'baseline' snapshot. Returns the lab_id.",
    "lab_exec": (
        "Run one command in a lab and return its output and telemetry events. Shells: sh, bash, dash, zsh, ksh, ash "
        "on Linux; cmd, powershell, pwsh on Windows. If simulated is true the command was parsed, not run. "
        "In an http-ingest lab the command is a JSON event or a list of events, and shell must be left out."
    ),
    "lab_send_events": (
        "Send JSON events to the SIEM test connector of an http-ingest lab, in order, and return them as telemetry. "
        'Each item is a raw event, or a template spec such as {"template": "entra.signin", "overrides": '
        '{"location.countryOrRegion": "RU"}, "offset_seconds": -60}. If simulated is true nothing was sent: the '
        "lab is a dry run, and stdout shows the requests."
    ),
    "lab_list_templates": (
        "List the identity event templates for Entra ID, Okta and AWS CloudTrail, each with an example event. "
        "Use the field paths of the example in overrides and in rules."
    ),
    "lab_telemetry": "Return the newest events recorded for a lab, or only those that match a Sigma rule file.",
    "lab_verify": (
        "Run a detection suite and return a scorecard with feedback for each case. Give suite_path, or suite_yaml "
        "with the rule in rule_inline. Without lab_id it starts a lab and removes it afterwards. "
        "passed covers true and false positives; missed evasions show up as the verdict pass-with-evasion-gaps."
    ),
    "lab_revert": "Return a lab to a snapshot, by default the 'baseline' taken at start.",
    "lab_nuke": "Destroy a lab and run its sensor cleanup. This cannot be undone.",
}


def build_server(open_workbench: Callable[[], Workbench] = Workbench.open) -> MCPServer:
    server = MCPServer("burnbox", instructions=INSTRUCTIONS, version=__version__, log_level="WARNING")
    tools = LabTools(open_workbench)
    for name, description in DESCRIPTIONS.items():
        server.add_tool(getattr(tools, name), name=name, description=description)
    return server
