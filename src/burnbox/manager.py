from __future__ import annotations

import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any

from burnbox.drivers.base import DEFAULT_EXEC_TIMEOUT, LabDriver
from burnbox.envfile import Redactor
from burnbox.errors import BurnboxError, ConfigError, SensorError
from burnbox.models import ExecResult, LabInstance, LabProfile, LabStatus
from burnbox.sensors.base import CleanupResult, SensorAdapter
from burnbox.state import StateStore, new_lab_id

BASELINE = "baseline"
BOOTSTRAP_TIMEOUT = 900.0
HEALTH_ATTEMPTS = 12
HEALTH_POLL_SECONDS = 5.0


@dataclass(frozen=True)
class NukeResult:
    lab_id: str
    cleanup_ok: bool = True
    messages: list[str] = field(default_factory=list)


class LabManager:
    def __init__(
        self,
        profile: LabProfile,
        driver: LabDriver,
        sensor: SensorAdapter,
        store: StateStore,
        redactor: Redactor,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.profile = profile
        self.driver = driver
        self.sensor = sensor
        self.store = store
        self.redactor = redactor
        self.sleep = sleep

    @contextmanager
    def _redacted_errors(self) -> Iterator[None]:
        try:
            yield
        except BurnboxError as error:
            raise type(error)(self.redactor.text(error.message), self.redactor.text(error.hint)) from None

    def up(self, baseline: bool = True) -> LabInstance:
        self._require_free_resource()
        lab = LabInstance(
            lab_id=new_lab_id(),
            profile_name=self.profile.name,
            driver=self.profile.driver,
            os=self.profile.os,
            metadata={"profile": self.profile.model_dump(mode="json"), "warnings": []},
        )
        self.store.save(lab)
        try:
            with self._redacted_errors():
                self.driver.up(lab)
                self.store.save(lab)
                self.driver.identify(lab)
                if self.driver.supports_sensors:
                    self._install_sensor(lab)
        except BaseException as error:
            self._abandon(lab, error)
            raise
        lab.status = LabStatus.running
        if baseline:
            self._take_baseline(lab)
        self.store.save(lab)
        return lab

    def _require_free_resource(self) -> None:
        resource = self.driver.exclusive_resource(self.profile)
        if resource is None:
            return
        for lab in self.store.list():
            other = LabProfile.model_validate(lab.metadata["profile"])
            if lab.driver is self.profile.driver and self.driver.exclusive_resource(other) == resource:
                raise ConfigError(
                    f"VM {self.profile.image_or_vm!r} is in use by {lab.lab_id}",
                    f"Run `burnbox nuke {lab.lab_id}` first.",
                )

    def _abandon(self, lab: LabInstance, error: BaseException) -> None:
        try:
            result = self.nuke(lab.lab_id)
        except BurnboxError as cleanup_error:
            if isinstance(error, BurnboxError):
                note = f"Cleanup also failed ({cleanup_error.message}). Run `burnbox nuke {lab.lab_id}` to retry."
                error.hint = f"{error.hint} {note}".strip()
            return
        if isinstance(error, BurnboxError) and not result.cleanup_ok:
            error.hint = " ".join(filter(None, [error.hint, *result.messages]))

    def _take_baseline(self, lab: LabInstance) -> None:
        try:
            self.driver.snapshot(lab, BASELINE)
        except BurnboxError as error:
            lab.metadata["warnings"].append(self.redactor.text(f"No baseline snapshot: {error.message}"))

    def _install_sensor(self, lab: LabInstance) -> None:
        healthcheck = self.sensor.render_healthcheck()
        if self.sensor.needs_install and healthcheck:
            result = self.driver.run_script(lab, healthcheck)
            if result.ok:
                lab.sensor_host_id = self.sensor.parse_host_id(result.stdout)
                self.store.save(lab)
                return
        script = self.sensor.render_bootstrap()
        source = self.sensor.installer_source()
        if self.sensor.needs_install and source:
            if not source.is_file():
                raise SensorError(f"sensor installer not found: {source}")
            self.driver.copy_in(lab, source, self.sensor.installer_destination())
        if self.sensor.needs_install:
            lab.metadata["sensor_installed_by_burnbox"] = True
            self.store.save(lab)
        result = self.driver.run_script(lab, script, BOOTSTRAP_TIMEOUT)
        if not result.ok:
            raise SensorError(
                f"sensor bootstrap failed (exit {result.exit_code}): {result.output[:500]}",
                " ".join(self.sensor.setup_instructions()[-1:]),
            )
        if self.sensor.needs_install and healthcheck:
            self._wait_for_sensor(lab, healthcheck)

    def _wait_for_sensor(self, lab: LabInstance, healthcheck: str) -> None:
        for attempt in range(HEALTH_ATTEMPTS):
            if attempt:
                self.sleep(HEALTH_POLL_SECONDS)
            result = self.driver.run_script(lab, healthcheck)
            if result.ok:
                lab.sensor_host_id = self.sensor.parse_host_id(result.stdout)
                self.store.save(lab)
                return
        raise SensorError(f"the sensor is installed but not healthy: {result.output[:500]}")

    def exec(
        self,
        lab_id: str,
        command: str,
        shell: str | None = None,
        correlation_id: str | None = None,
        timeout: float = DEFAULT_EXEC_TIMEOUT,
    ) -> ExecResult:
        lab = self.store.get(lab_id)
        with self._redacted_errors():
            result = self.driver.exec(lab, command, shell, self.sensor, correlation_id, timeout)
        return self._record(result)

    def send_events(
        self,
        lab_id: str,
        events: list[dict[str, Any]],
        correlation_id: str | None = None,
        timeout: float = DEFAULT_EXEC_TIMEOUT,
    ) -> ExecResult:
        lab = self.store.get(lab_id)
        with self._redacted_errors():
            result = self.driver.send_events(lab, events, correlation_id, timeout)
        return self._record(result)

    def _record(self, result: ExecResult) -> ExecResult:
        clean = ExecResult.model_validate(self.redactor.data(result.model_dump()))
        self.store.append_events(clean.lab_id, clean.events)
        return clean

    def snapshot(self, lab_id: str, name: str) -> LabInstance:
        with self._redacted_errors():
            lab = self.driver.snapshot(self.store.get(lab_id), name)
        self.store.save(lab)
        return lab

    def revert(self, lab_id: str, name: str = BASELINE) -> LabInstance:
        with self._redacted_errors():
            lab = self.driver.revert(self.store.get(lab_id), name)
        self.store.save(lab)
        return lab

    def nuke(self, lab_id: str) -> NukeResult:
        lab = self.store.get(lab_id)
        results = [self._cleanup_sensor(lab)] if self.sensor.cleanup_before_destroy else []
        try:
            with self._redacted_errors():
                self.driver.nuke(lab)
        except BurnboxError:
            lab.status = LabStatus.error
            self.store.save(lab)
            raise
        if not self.sensor.cleanup_before_destroy:
            results.append(self._cleanup_sensor(lab))
        self.store.remove(lab_id)
        done = [result for result in results if result is not None]
        return NukeResult(
            lab_id, all(result.ok for result in done), [self.redactor.text(result.message) for result in done]
        )

    def _cleanup_sensor(self, lab: LabInstance) -> CleanupResult | None:
        if not self.driver.supports_sensors:
            return None
        try:
            return self.sensor.cleanup_on_nuke(lab, lambda script: self.driver.run_script(lab, script))
        except BurnboxError as error:
            return CleanupResult(False, f"Sensor cleanup failed: {error.message}")
