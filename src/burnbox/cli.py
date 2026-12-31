from __future__ import annotations

import json
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Annotated, Any, TypeVar

import typer
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from burnbox import __version__
from burnbox.config import CONFIG_NAME
from burnbox.drivers.http_ingest import HTTP_SHELL
from burnbox.envfile import load_environment
from burnbox.errors import BurnboxError
from burnbox.models import (
    CaseKind,
    CaseResult,
    DriverKind,
    ExecResult,
    OSKind,
    SensorKind,
    TelemetryEvent,
    TelemetryKind,
    VerificationReport,
)
from burnbox.setup_wizard import SetupChoices, write_setup
from burnbox.telemetry.sigma import is_ingested
from burnbox.templates import list_templates
from burnbox.workbench import Workbench

EXIT_FAILED = 1
EXIT_ERROR = 2
VERDICT_STYLES = {"pass": "bold green", "pass-with-evasion-gaps": "bold yellow", "fail": "bold red"}
KIND_LABELS = {
    CaseKind.true_positive: "attack",
    CaseKind.false_positive: "benign",
    CaseKind.evasion_mutation: "evasion",
}

Choice = TypeVar("Choice", OSKind, DriverKind, SensorKind, TelemetryKind)

app = typer.Typer(
    name="burnbox",
    help="Detection engineering workbench: labs, attack and benign tests, and rule scorecards.",
    no_args_is_help=True,
    pretty_exceptions_show_locals=False,
)

ConfigOption = Annotated[Path | None, typer.Option("--config", help="Path to burnbox.yaml.")]
JsonOption = Annotated[bool, typer.Option("--json", help="Print JSON instead of tables.")]
LabArgument = Annotated[str, typer.Argument(help="Lab id from `burnbox status`.")]


def _console() -> Console:
    return Console()


@contextmanager
def _reported_errors() -> Iterator[None]:
    try:
        yield
    except BurnboxError as error:
        errors = Console(stderr=True)
        errors.print(f"[bold red]Error:[/] {escape(error.message)}")
        if error.hint:
            errors.print(f"[yellow]Fix:[/] {escape(error.hint)}")
        raise typer.Exit(EXIT_ERROR) from None


def _open(context: typer.Context) -> Workbench:
    return Workbench.open(context.obj)


def _print_json(data: Any) -> None:
    typer.echo(json.dumps(data, indent=2, ensure_ascii=False))


def _show_version(requested: bool) -> None:
    if requested:
        typer.echo(__version__)
        raise typer.Exit()


@app.callback()
def configure(
    context: typer.Context,
    config: ConfigOption = None,
    version: Annotated[
        bool, typer.Option("--version", callback=_show_version, is_eager=True, help="Print the version.")
    ] = False,
) -> None:
    context.obj = config


def _choose(kind: type[Choice], given: Choice | None, default: Choice, question: str, ask: bool) -> Choice:
    if given is not None:
        return given
    if not ask:
        return default
    options = ", ".join(item.value for item in kind)
    while True:
        answer = typer.prompt(f"{question} ({options})", default=default.value).strip().lower()
        if answer in {item.value for item in kind}:
            return kind(answer)
        typer.echo(f"Pick one of: {options}")


@app.command(help="Set up a lab profile. Asks for anything that you do not pass as a flag.")
def init(
    os: Annotated[OSKind | None, typer.Option("--os", help="Lab operating system.")] = None,
    driver: Annotated[DriverKind | None, typer.Option("--driver", help="What runs the lab.")] = None,
    sensor: Annotated[SensorKind | None, typer.Option("--sensor", help="EDR or telemetry sensor.")] = None,
    telemetry: Annotated[TelemetryKind | None, typer.Option("--telemetry", help="What evaluates rules.")] = None,
    profile_name: Annotated[str | None, typer.Option("--profile-name", help="Name for the profile.")] = None,
    output: Annotated[Path, typer.Option("--output", help="Config file to write.")] = Path(CONFIG_NAME),
    defaults: Annotated[bool, typer.Option("--defaults", help="Do not ask, use defaults for missing flags.")] = False,
    force: Annotated[bool, typer.Option("--force", help="Replace a profile that has the same name.")] = False,
) -> None:
    ask = not defaults and None in (os, driver, sensor, telemetry)
    usual_os = OSKind.identity if driver is DriverKind.http_ingest else OSKind.linux
    chosen_os = _choose(OSKind, os, usual_os, "Lab OS, or identity for SaaS and cloud logs", ask)
    usual_driver = DriverKind.http_ingest if chosen_os is OSKind.identity else DriverKind.local_mock
    chosen_driver = _choose(DriverKind, driver, usual_driver, "Lab runtime", ask)
    has_guest = chosen_driver is not DriverKind.http_ingest
    chosen_sensor = _choose(SensorKind, sensor, SensorKind.local_telemetry, "Sensor", ask and has_guest)
    chosen_telemetry = _choose(TelemetryKind, telemetry, TelemetryKind.local_sigma, "Rule verifier", ask)
    suggested = f"{chosen_os.value}-{chosen_driver.value}"
    name = profile_name or (typer.prompt("Profile name", default=suggested) if ask else suggested)
    choices = SetupChoices(chosen_os, chosen_driver, chosen_sensor, chosen_telemetry, name)
    with _reported_errors():
        result = write_setup(choices, output, load_environment(output.parent), force)
    console = _console()
    console.print(f"[green]Wrote[/] {escape(str(result.config_path))} with profile [bold]{escape(name)}[/]")
    if result.env_example_written:
        console.print(f"[green]Wrote[/] {escape(str(result.env_example_path))}")
    console.print("\n[bold]Next steps[/]")
    for number, step in enumerate(result.steps, start=1):
        console.print(f"  {number}. {escape(step)}")


@app.command(help="Check lab drivers and environment variables.")
def doctor(context: typer.Context, as_json: JsonOption = False) -> None:
    with _reported_errors():
        checks = _open(context).doctor()
    if as_json:
        _print_json([check.model_dump(mode="json") for check in checks])
        return
    table = Table("Check", "Status", "Detail", "Fix", title="burnbox doctor")
    for check in checks:
        status = "[green]ok[/]" if check.ok else "[yellow]not ready[/]"
        table.add_row(check.name, status, escape(check.detail), escape(check.fix))
    _console().print(table)


@app.command(help="Start a clean lab.")
def up(
    context: typer.Context,
    profile: Annotated[str | None, typer.Argument(help="Profile name. Uses the default profile if omitted.")] = None,
    as_json: JsonOption = False,
) -> None:
    with _reported_errors():
        lab = _open(context).up(profile)
    if as_json:
        _print_json(lab.model_dump(mode="json"))
        return
    console = _console()
    console.print(f"[green]Lab ready:[/] [bold]{lab.lab_id}[/] ({lab.os.value}, {lab.driver.value})")
    for warning in lab.metadata.get("warnings", []):
        console.print(f"[yellow]Warning:[/] {escape(warning)}")


def _exec_mode(result: ExecResult) -> str:
    if result.shell == HTTP_SHELL:
        return "dry run, not sent" if result.simulated else "sent"
    return "simulated, not run" if result.simulated else f"exit {result.exit_code}"


@app.command(
    "exec",
    help="Run one command in a lab, or send JSON events in an http-ingest lab. Exits with the command's exit code.",
)
def exec_command(
    context: typer.Context,
    lab_id: LabArgument,
    command: Annotated[str, typer.Argument(help="Command line or JSON, quoted as one argument.")],
    shell: Annotated[str | None, typer.Option("--shell", help="Shell to use inside the lab.")] = None,
    timeout: Annotated[float, typer.Option("--timeout", help="Seconds to wait.")] = 120.0,
    as_json: JsonOption = False,
) -> None:
    with _reported_errors():
        result = _open(context).exec(lab_id, command, shell, timeout)
    if as_json:
        _print_json(result.model_dump(mode="json"))
    else:
        if result.stdout:
            typer.echo(result.stdout, nl=not result.stdout.endswith("\n"))
        if result.stderr:
            typer.echo(result.stderr, nl=not result.stderr.endswith("\n"), err=True)
        mode = _exec_mode(result)
        Console(stderr=True).print(f"[dim]{mode}, {len(result.events)} event(s) recorded[/]")
    raise typer.Exit(result.exit_code)


@app.command(help="List the identity event templates, or print an example event for one of them.")
def templates(name: Annotated[str | None, typer.Argument(help="Template name.")] = None) -> None:
    available = {template["name"]: template for template in list_templates()}
    if name is None:
        table = Table("Template", "Time field", "Description", title="Event templates")
        for template in available.values():
            table.add_row(template["name"], template["time_field"], escape(template["description"]))
        _console().print(table)
        return
    if name not in available:
        raise typer.BadParameter(f"unknown template {name!r}, pick one of: {', '.join(available)}")
    _print_json(available[name]["example"])


def _event_detail(event: TelemetryEvent) -> str:
    if event.command_line:
        return event.command_line
    if event.target_filename:
        return event.target_filename
    if event.dest_port:
        return f"{event.dest_ip or event.raw.get('DestinationHostname', '')}:{event.dest_port}"
    if is_ingested(event) and event.user:
        return f"user {event.user}"
    return str(event.raw.get("ScriptBlockText") or event.raw.get("line") or "")


@app.command(help="Show the events recorded for a lab.")
def telemetry(
    context: typer.Context,
    lab_id: LabArgument,
    rule: Annotated[Path | None, typer.Option("--rule", help="Show only events that match this Sigma rule.")] = None,
    as_json: JsonOption = False,
) -> None:
    with _reported_errors():
        events = _open(context).telemetry(lab_id, rule)
    if as_json:
        _print_json([event.model_dump(mode="json") for event in events])
        return
    table = Table("Time", "Type", "Image", "Detail", title=f"{len(events)} event(s) in {lab_id}")
    for event in events:
        detail = escape(_event_detail(event))
        table.add_row(f"{event.timestamp:%H:%M:%S}", event.event_type, escape(event.image or ""), detail)
    _console().print(table)


def _percent(value: float | None) -> str:
    return "n/a" if value is None else f"{value:.0%}"


def _render_case(console: Console, case: CaseResult, prompt: str) -> None:
    if case.passed and not case.warnings:
        return
    if not case.passed:
        console.print(f"\n[bold]{KIND_LABELS[case.kind]}: {escape(case.name)}[/]")
        console.print(f"  {prompt} {escape(case.command)}")
        console.print(escape(case.feedback))
        if case.error:
            console.print(f"[red]Error:[/] {escape(case.error)}")
    for warning in case.warnings:
        console.print(f"[yellow]Warning[/] {escape(case.name)}: {escape(warning)}")


def _render_report(report: VerificationReport) -> None:
    sends_events = report.driver is DriverKind.http_ingest
    console = _console()
    table = Table("Case", "Kind", "Rule fired", "Result", title=escape(f"{report.rule_title} ({report.suite_name})"))
    for case in report.cases:
        missed = "[yellow]gap[/]" if case.kind is CaseKind.evasion_mutation else "[red]fail[/]"
        table.add_row(
            escape(case.name),
            KIND_LABELS[case.kind],
            "yes" if case.rule_fired else "no",
            "[green]pass[/]" if case.passed else missed,
        )
    console.print(table)
    console.print(f"Attacks caught:    {report.tp_passed}/{report.tp_total} (recall {_percent(report.recall)})")
    console.print(f"Benign left alone: {report.fp_passed}/{report.fp_total} (false alarms {_percent(report.fp_rate)})")
    console.print(
        f"Evasions caught:   {report.evasion_caught}/{report.evasion_total} "
        f"(survival {_percent(report.evasion_survival)})"
    )
    console.print(f"Verdict: [{VERDICT_STYLES[report.verdict]}]{report.verdict}[/]")
    if report.simulated:
        note = (
            "Dry run: events were built and checked here, not sent."
            if sends_events
            else "Simulated lab: commands were parsed into events, not run."
        )
        console.print(f"[dim]{note}[/]")
    for case in report.cases:
        _render_case(console, case, "events:" if sends_events else "$")
    for message in report.messages:
        console.print(f"[dim]{escape(message)}[/]")
    if report.lab_kept:
        console.print(f"Lab kept: [bold]{report.lab_id}[/]")


@app.command(help="Run a detection suite. Exits 0 if all attack and benign cases pass, 1 if not, 2 on an error.")
def verify(
    context: typer.Context,
    suite_path: Annotated[Path, typer.Argument(help="Path to a .burnbox.yaml suite.")],
    lab: Annotated[str | None, typer.Option("--lab", help="Use this running lab and leave it running.")] = None,
    profile: Annotated[str | None, typer.Option("--profile", help="Use this profile, not the suite's.")] = None,
    keep_lab: Annotated[bool, typer.Option("--keep-lab", help="Do not remove the lab afterwards.")] = False,
    as_json: JsonOption = False,
) -> None:
    with _reported_errors():
        report = _open(context).verify(suite_path, None, lab, profile, keep_lab)
    if as_json:
        _print_json(report.model_dump(mode="json"))
    else:
        _render_report(report)
    raise typer.Exit(0 if report.passed else EXIT_FAILED)


@app.command(help="Save the state of a lab under a name.")
def snapshot(
    context: typer.Context, lab_id: LabArgument, name: Annotated[str, typer.Argument(help="Snapshot name.")]
) -> None:
    with _reported_errors():
        _open(context).snapshot(lab_id, name)
    _console().print(f"[green]Saved[/] snapshot {escape(name)} of {lab_id}")


@app.command(help="Return a lab to a snapshot.")
def revert(
    context: typer.Context,
    lab_id: LabArgument,
    name: Annotated[str, typer.Argument(help="Snapshot name.")] = "baseline",
) -> None:
    with _reported_errors():
        _open(context).revert(lab_id, name)
    _console().print(f"[green]Reverted[/] {lab_id} to {escape(name)}")


@app.command(help="List labs.")
def status(context: typer.Context, as_json: JsonOption = False) -> None:
    with _reported_errors():
        labs = _open(context).status()
    if as_json:
        _print_json([lab.model_dump(mode="json") for lab in labs])
        return
    table = Table("Lab", "Profile", "Driver", "OS", "Status", "Created (UTC)", title=f"{len(labs)} lab(s)")
    for lab in labs:
        created = f"{lab.created_at:%Y-%m-%d %H:%M}"
        table.add_row(lab.lab_id, escape(lab.profile_name), lab.driver.value, lab.os.value, lab.status.value, created)
    _console().print(table)


@app.command(help="Destroy one lab, or every lab in this workspace with --all.")
def nuke(
    context: typer.Context,
    lab_id: Annotated[str | None, typer.Argument(help="Lab id from `burnbox status`.")] = None,
    nuke_all: Annotated[bool, typer.Option("--all", help="Destroy every lab in this workspace.")] = False,
) -> None:
    if (lab_id is None) != nuke_all:
        raise typer.BadParameter("give a lab id or --all")
    console = _console()
    failed = False
    with _reported_errors():
        workbench = _open(context)
        targets = [lab.lab_id for lab in workbench.status()] if nuke_all else [str(lab_id)]
    for target in targets:
        try:
            with _reported_errors():
                result = workbench.nuke(target)
        except typer.Exit:
            failed = True
            continue
        console.print(f"[green]Destroyed[/] {target}")
        for message in result.messages:
            console.print(f"  {escape(message)}")
    if not targets:
        console.print("No labs to destroy.")
    if failed:
        raise typer.Exit(EXIT_ERROR)


@app.command(help="Run the MCP server on stdio.")
def mcp(context: typer.Context) -> None:
    from burnbox.mcp_server import build_server

    config = context.obj
    build_server(lambda: Workbench.open(config)).run(transport="stdio")


def main() -> None:
    app()
