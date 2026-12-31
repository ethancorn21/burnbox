from __future__ import annotations

import os
import platform
import time
from collections.abc import Callable, Mapping
from pathlib import Path

from detbench.config import LoadedConfig, load_config, load_suite, parse_suite
from detbench.drivers import DRIVERS
from detbench.drivers.base import DEFAULT_EXEC_TIMEOUT, lab_profile
from detbench.envfile import Redactor, load_environment
from detbench.errors import ConfigError
from detbench.httpclient import HttpTransport, urllib_transport
from detbench.manager import BASELINE, LabManager, NukeResult
from detbench.models import (
    DoctorCheck,
    ExecResult,
    LabInstance,
    LabProfile,
    TelemetryEvent,
    TelemetryKind,
    VerificationReport,
)
from detbench.procs import CommandRunner, run_command
from detbench.runner import VerificationRunner
from detbench.sensors import build_sensor
from detbench.state import StateStore
from detbench.telemetry import RuleSource, SigmaRule, build_verifier


class Workbench:
    def __init__(
        self,
        loaded: LoadedConfig,
        env: Mapping[str, str],
        runner: CommandRunner = run_command,
        transport: HttpTransport = urllib_transport,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.loaded = loaded
        self.env = env
        self.runner = runner
        self.transport = transport
        self.sleep = sleep
        self.store = StateStore(loaded.state_dir)

    @classmethod
    def open(cls, config_path: Path | None = None, environ: Mapping[str, str] = os.environ) -> Workbench:
        loaded = load_config(config_path, environ)
        return cls(loaded, load_environment(loaded.base_dir, environ))

    def _manager(self, profile: LabProfile) -> LabManager:
        driver = DRIVERS[profile.driver](self.loaded.state_dir, self.env, runner=self.runner, sleep=self.sleep)
        sensor = build_sensor(profile, self.env, self.transport, self.loaded.base_dir)
        redactor = Redactor(self.env, (profile.sensor.cid_env, profile.telemetry.token_env))
        return LabManager(profile, driver, sensor, self.store, redactor, self.sleep)

    def _manager_for(self, lab_id: str) -> LabManager:
        return self._manager(lab_profile(self.store.get(lab_id)))

    def profiles(self) -> dict[str, LabProfile]:
        return self.loaded.config.profiles

    def status(self) -> list[LabInstance]:
        return self.store.list()

    def up(self, profile_name: str | None = None) -> LabInstance:
        return self._manager(self.loaded.profile(profile_name)).up()

    def exec(
        self, lab_id: str, command: str, shell: str | None = None, timeout: float = DEFAULT_EXEC_TIMEOUT
    ) -> ExecResult:
        return self._manager_for(lab_id).exec(lab_id, command, shell, timeout=timeout)

    def telemetry(self, lab_id: str, rule_path: Path | None = None) -> list[TelemetryEvent]:
        if not self.store.log_path(lab_id).exists():
            self.store.get(lab_id)
        events = self.store.read_events(lab_id)
        if rule_path is None:
            return events
        rule = SigmaRule.parse(RuleSource.from_file(rule_path).text)
        return [event for event in events if rule.matches(event)]

    def snapshot(self, lab_id: str, name: str) -> LabInstance:
        return self._manager_for(lab_id).snapshot(lab_id, name)

    def revert(self, lab_id: str, name: str = BASELINE) -> LabInstance:
        return self._manager_for(lab_id).revert(lab_id, name)

    def nuke(self, lab_id: str) -> NukeResult:
        return self._manager_for(lab_id).nuke(lab_id)

    def verify(
        self,
        suite_path: Path | None = None,
        suite_yaml: str | None = None,
        lab_id: str | None = None,
        profile_name: str | None = None,
        keep_lab: bool = False,
    ) -> VerificationReport:
        if (suite_path is None) == (suite_yaml is None):
            raise ConfigError("give exactly one of suite_path or suite_yaml")
        if lab_id and profile_name:
            raise ConfigError("give a lab id or a profile, not both", "A running lab already has a profile.")
        if suite_path:
            suite, rule_dir = load_suite(suite_path), suite_path.resolve().parent
        else:
            suite, rule_dir = parse_suite(suite_yaml or ""), Path.cwd()
        rule = RuleSource.from_suite(suite, rule_dir)
        manager = (
            self._manager_for(lab_id) if lab_id else self._manager(self.loaded.profile(profile_name or suite.profile))
        )
        verifier = build_verifier(manager.profile.telemetry, self.env, self.transport)
        return VerificationRunner(manager, verifier).run(suite, rule, lab_id, keep_lab)

    def doctor(self) -> list[DoctorCheck]:
        checks = [DoctorCheck(name="python", ok=True, detail=platform.python_version())]
        for driver in DRIVERS.values():
            checks.append(driver(self.loaded.state_dir, self.env, runner=self.runner, sleep=self.sleep).doctor())
        checks.extend(self._environment_checks())
        return checks

    def _environment_checks(self) -> list[DoctorCheck]:
        users: dict[str, list[str]] = {}
        for name, profile in self.profiles().items():
            for variable in self._variables(profile):
                users.setdefault(variable, []).append(name)
        return [
            DoctorCheck(
                name=f"env {variable}",
                ok=bool(self.env.get(variable)),
                detail=f"{'set' if self.env.get(variable) else 'missing'}, used by {', '.join(names)}",
                fix="" if self.env.get(variable) else "Add it to .env.",
            )
            for variable, names in sorted(users.items())
        ]

    def _variables(self, profile: LabProfile) -> list[str]:
        names = build_sensor(profile, self.env).required_env()
        if profile.telemetry.kind is TelemetryKind.logscale:
            names += [profile.telemetry.endpoint_env, profile.telemetry.token_env]
        if profile.driver.value == "hyperv":
            names += ["DETBENCH_VM_USER", "DETBENCH_VM_PASSWORD"]
        return names
