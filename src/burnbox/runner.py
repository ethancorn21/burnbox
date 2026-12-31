from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime

from burnbox.drivers.base import EVENTS_HINT, new_correlation_id
from burnbox.errors import BurnboxError, ConfigError, DriverError
from burnbox.manager import LabManager
from burnbox.models import (
    CaseKind,
    CaseResult,
    DetectionSuite,
    DetectionTestCase,
    ExecResult,
    LabInstance,
    TelemetryKind,
    VerificationReport,
    utcnow,
)
from burnbox.telemetry.base import QueryWindow, RuleSource, TelemetryVerifier, Verdict
from burnbox.telemetry.sigma import is_wrapper
from burnbox.templates import render_event_spec

MAX_REPORTED_EVENTS = 20
MISSING_COMMAND = re.compile(
    r"(command not found|: not found|executable file not found|is not recognized as)", re.IGNORECASE
)

FEEDBACK = {
    (CaseKind.true_positive, True): "The rule fired on the attack.",
    (CaseKind.true_positive, False): (
        "The rule missed the attack. Loosen the field that did not match, or add a selection for this form."
    ),
    (CaseKind.false_positive, True): (
        "The rule fired on benign activity. Tighten the matched selection, or add a filter for this use."
    ),
    (CaseKind.false_positive, False): "The rule stayed quiet on benign activity.",
    (CaseKind.evasion_mutation, True): "The rule still fired on the mutated attack.",
    (CaseKind.evasion_mutation, False): (
        "The mutation got past the rule. Match on behavior that the attacker cannot rename, or accept the gap."
    ),
}


@dataclass(frozen=True)
class ExecutedCase:
    kind: CaseKind
    case: DetectionTestCase
    correlation_id: str
    result: ExecResult | None = None
    error: str | None = None


def _ratio(part: int, total: int) -> float | None:
    return round(part / total, 4) if total else None


class VerificationRunner:
    def __init__(self, manager: LabManager, verifier: TelemetryVerifier) -> None:
        self.manager = manager
        self.verifier = verifier

    def run(
        self, suite: DetectionSuite, rule: RuleSource, lab_id: str | None = None, keep_lab: bool = False
    ) -> VerificationReport:
        self.verifier.check_rule(rule)
        self._check_events(suite)
        started = utcnow()
        lab = self.manager.store.get(lab_id) if lab_id else self.manager.up(baseline=keep_lab)
        owns_lab = lab_id is None
        messages: list[str] = []
        try:
            self._reject_simulated_remote_search(lab)
            executed = [self._execute(lab, kind, case) for kind, case in suite.cases()]
            cases = [self._judge(lab, rule, item) for item in executed]
        finally:
            if owns_lab and not keep_lab:
                messages = self._tear_down(lab)
        return self._report(suite, rule, lab, cases, started, not owns_lab or keep_lab, messages)

    def _check_events(self, suite: DetectionSuite) -> None:
        driver = self.manager.driver
        for _, case in suite.cases():
            if case.events is None:
                continue
            if not driver.supports_events:
                raise ConfigError(
                    f"case {case.name!r} sends events, but the {driver.kind.value} driver runs commands", EVENTS_HINT
                )
            for spec in case.events:
                try:
                    render_event_spec(spec, utcnow())
                except ConfigError as error:
                    raise ConfigError(f"case {case.name!r}: {error.message}", error.hint) from error

    def _reject_simulated_remote_search(self, lab: LabInstance) -> None:
        if self.verifier.kind is not TelemetryKind.local_sigma and self.manager.driver.is_simulated(lab):
            raise ConfigError(
                f"a simulated lab sends nothing to {self.verifier.kind.value}",
                "Use the local-sigma verifier, a lab with a real sensor, or http-ingest without dry_run.",
            )

    def _tear_down(self, lab: LabInstance) -> list[str]:
        try:
            return self.manager.nuke(lab.lab_id).messages
        except BurnboxError as error:
            return [f"Lab {lab.lab_id} was not removed: {error.message} Run `burnbox nuke {lab.lab_id}`."]

    def _execute(self, lab: LabInstance, kind: CaseKind, case: DetectionTestCase) -> ExecutedCase:
        correlation_id = new_correlation_id()
        try:
            if case.events is not None:
                result = self.manager.send_events(lab.lab_id, case.events, correlation_id)
            else:
                result = self.manager.exec(lab.lab_id, case.action, case.shell, correlation_id)
        except DriverError as error:
            return ExecutedCase(kind, case, correlation_id, error=error.message)
        return ExecutedCase(kind, case, correlation_id, result)

    def _judge(self, lab: LabInstance, rule: RuleSource, item: ExecutedCase) -> CaseResult:
        if item.result is None:
            return CaseResult(
                name=item.case.name,
                kind=item.kind,
                command=item.case.action,
                passed=False,
                correlation_id=item.correlation_id,
                feedback=f"{self._not_run()}, so this case proves nothing about the rule.",
                error=item.error,
            )
        result = item.result
        events = [event for event in result.events if event.correlation_id == item.correlation_id]
        window = QueryWindow(
            result.started_at,
            result.finished_at,
            str(lab.metadata.get("hostname", "")),
            item.correlation_id if self.manager.driver.supports_events else "",
        )
        verdict = self.verifier.evaluate(rule, events, window)
        should_fire = item.kind is not CaseKind.false_positive
        passed = verdict.fired == should_fire
        summary = FEEDBACK[(item.kind, verdict.fired)]
        return CaseResult(
            name=item.case.name,
            kind=item.kind,
            command=item.case.action,
            passed=passed,
            rule_fired=verdict.fired,
            correlation_id=item.correlation_id,
            exit_code=result.exit_code,
            simulated=result.simulated,
            matched_events=verdict.matched[:MAX_REPORTED_EVENTS],
            missed_events=events[:MAX_REPORTED_EVENTS] if should_fire and not verdict.fired else [],
            feedback=summary if passed else f"{summary}\n{verdict.explanation}".strip(),
            warnings=self._warnings(item, result, verdict),
        )

    def _not_run(self) -> str:
        return "The events were not sent" if self.manager.driver.supports_events else "The command did not run"

    def _warnings(self, item: ExecutedCase, result: ExecResult, verdict: Verdict) -> list[str]:
        warnings = list(verdict.warnings)
        if result.timed_out:
            warnings.append("The command timed out.")
        if result.exit_code in (126, 127) or MISSING_COMMAND.search(result.stderr):
            warnings.append(
                f"A program in the command is missing in the lab (exit {result.exit_code}): "
                f"{result.stderr.strip()[:200]}. Process events derived from the command line still count here."
            )
        if verdict.matched and all(is_wrapper(event) for event in verdict.matched):
            warnings.append(
                "The rule matched only the shell that burnbox uses to start the command. The same activity typed "
                "into an open shell would not create that event."
            )
        return warnings

    def _report(
        self,
        suite: DetectionSuite,
        rule: RuleSource,
        lab: LabInstance,
        cases: list[CaseResult],
        started: datetime,
        lab_kept: bool,
        messages: list[str],
    ) -> VerificationReport:
        grouped = {kind: [case for case in cases if case.kind is kind] for kind in CaseKind}
        passed = {kind: sum(case.passed for case in items) for kind, items in grouped.items()}
        total = {kind: len(items) for kind, items in grouped.items()}
        attack, benign, evasion = CaseKind.true_positive, CaseKind.false_positive, CaseKind.evasion_mutation
        succeeded = passed[attack] == total[attack] and passed[benign] == total[benign]
        gaps = passed[evasion] < total[evasion]
        return VerificationReport(
            suite_name=suite.name,
            rule_title=rule.title,
            profile_name=lab.profile_name,
            driver=lab.driver,
            lab_id=lab.lab_id,
            lab_kept=lab_kept,
            verifier=self.verifier.kind,
            simulated=any(case.simulated for case in cases),
            started_at=started,
            finished_at=utcnow(),
            passed=succeeded,
            verdict=("pass-with-evasion-gaps" if gaps else "pass") if succeeded else "fail",
            tp_passed=passed[attack],
            tp_total=total[attack],
            fp_passed=passed[benign],
            fp_total=total[benign],
            evasion_caught=passed[evasion],
            evasion_total=total[evasion],
            recall=_ratio(passed[attack], total[attack]),
            fp_rate=_ratio(sum(case.rule_fired for case in grouped[benign]), total[benign]),
            evasion_survival=_ratio(passed[evasion], total[evasion]),
            cases=cases,
            messages=messages,
        )
