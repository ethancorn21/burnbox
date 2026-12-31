from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import pytest
from conftest import FakeHttp

from burnbox.errors import ConfigError, RuleError, VerifierError
from burnbox.models import TelemetryConfig
from burnbox.telemetry import (
    LogScaleVerifier,
    QueryWindow,
    RuleSource,
    SentinelVerifier,
    SigmaVerifier,
    SplunkVerifier,
    build_verifier,
)

START = datetime(2026, 1, 1, tzinfo=UTC)
WINDOW = QueryWindow(START, START + timedelta(seconds=2), "lab-host")
QUERY = RuleSource.from_inline("#event_simpleName=ProcessRollup2 | ImageFileName=/curl$/", "native")
ROW = {
    "@timestamp": 1767225601000,
    "#event_simpleName": "ProcessRollup2",
    "ComputerName": "lab-host",
    "ImageFileName": "/usr/bin/curl",
    "CommandLine": "curl x",
    "event_platform": "Lin",
}


class Clock:
    def __init__(self) -> None:
        self.now = WINDOW.end.timestamp()
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


def logscale(http: FakeHttp, clock: Clock | None = None, **options) -> LogScaleVerifier:
    clock = clock or Clock()
    return LogScaleVerifier(
        "https://logs.example/", "my repo", "token", http, clock=clock, sleep=clock.sleep, **options
    )


def job(http: FakeHttp, *results: dict) -> FakeHttp:
    http.on("POST", "/queryjobs", 200, '{"id":"job/1"}')
    for result in results:
        http.on("GET", "/queryjobs/", 200, json.dumps(result))
    return http


def test_logscale_runs_a_scoped_query_job(http):
    clock = Clock()
    job(http, {"done": False}, {"done": True, "events": [ROW]})
    verdict = logscale(http, clock).evaluate(QUERY, [], WINDOW)
    assert verdict.fired
    event = verdict.matched[0]
    assert (event.image, event.host, event.command_line) == ("/usr/bin/curl", "lab-host", "curl x")
    request = http.requests[0]
    assert request["url"] == "https://logs.example/api/v1/repositories/my%20repo/queryjobs"
    assert request["headers"]["Authorization"] == "Bearer token"
    assert request["json"]["queryString"] == f'ComputerName="lab-host" | {QUERY.text}'
    assert request["json"]["start"] == int(START.timestamp() * 1000)
    assert request["json"]["isLive"] is False
    assert http.requests[1]["url"].endswith("/queryjobs/job%2F1")
    assert clock.sleeps == [1.0]


def test_logscale_waits_for_late_events(http):
    clock = Clock()
    job(http, {"done": True, "events": []}, {"done": True, "events": [ROW]})
    assert logscale(http, clock, ingest_timeout=60, poll_interval=10).evaluate(QUERY, [], WINDOW).fired
    assert clock.sleeps == [10]


def test_logscale_gives_up_after_the_ingest_timeout(http):
    clock = Clock()
    job(http, {"done": True, "events": []})
    verdict = logscale(http, clock, ingest_timeout=25, poll_interval=10).evaluate(QUERY, [], WINDOW)
    assert not verdict.fired
    assert clock.sleeps == [10, 10, 5]
    assert "after waiting 25s" in verdict.explanation


def test_a_window_that_ends_in_the_future_does_not_extend_the_wait(http):
    clock = Clock()
    job(http, {"done": True, "events": []})
    window = QueryWindow(START, WINDOW.end + timedelta(hours=1), "lab-host")
    assert not logscale(http, clock, ingest_timeout=25, poll_interval=10).evaluate(QUERY, [], window).fired
    assert clock.sleeps == [10, 10, 5]


@pytest.mark.parametrize(("status", "message"), [(401, "refused the token"), (404, "not found"), (500, "HTTP 500")])
def test_logscale_http_errors(http, status, message):
    http.on("POST", "/queryjobs", status, "oops")
    with pytest.raises(VerifierError, match=message):
        logscale(http).evaluate(QUERY, [], WINDOW)


def test_a_cancelled_query_is_an_error_and_not_a_miss(http):
    job(http, {"done": True, "cancelled": True, "events": []})
    with pytest.raises(VerifierError, match="cancelled"):
        logscale(http).evaluate(QUERY, [], WINDOW)


def test_logscale_needs_https(http):
    with pytest.raises(VerifierError, match="https"):
        LogScaleVerifier("http://logs.example", "r", "t", http)


def test_sigma_rules_use_the_query_next_to_them(tmp_path):
    rule = tmp_path / "rule.yml"
    rule.write_text("title: T\ndetection: {sel: {Image: a}, condition: sel}\n")
    source = RuleSource.from_file(rule)
    assert (source.title, source.is_sigma) == ("T", True)
    with pytest.raises(RuleError, match="runs native queries"):
        source.native_query(".cql")
    (tmp_path / "rule.cql").write_text("ImageFileName=/a/\n")
    assert source.native_query(".cql") == "ImageFileName=/a/"


def test_build_verifier_picks_the_right_class(http):
    env = {"LOGSCALE_URL": "https://logs.example", "LOGSCALE_TOKEN": "t", "LOGSCALE_REPO": "r"}
    assert isinstance(build_verifier(TelemetryConfig(), {}, http), SigmaVerifier)
    built = build_verifier(TelemetryConfig(kind="logscale"), env, http)
    assert isinstance(built, LogScaleVerifier)
    assert "/repositories/r/" in built.jobs_url
    assert isinstance(build_verifier(TelemetryConfig(kind="splunk"), {}, http), SplunkVerifier)
    assert isinstance(build_verifier(TelemetryConfig(kind="sentinel"), {}, http), SentinelVerifier)


def test_build_verifier_reports_missing_settings(http):
    with pytest.raises(ConfigError, match="LOGSCALE_URL is not set"):
        build_verifier(TelemetryConfig(kind="logscale"), {}, http)
    with pytest.raises(ConfigError, match="LOGSCALE_TOKEN is not set"):
        build_verifier(TelemetryConfig(kind="logscale"), {"LOGSCALE_URL": "https://a"}, http)


def test_logscale_can_use_a_falcon_login(http):
    http.on("POST", "/oauth2/token", 201, '{"access_token":"falcon-token"}')
    env = {
        "LOGSCALE_URL": "https://api.crowdstrike.com/humio",
        "FALCON_CLIENT_ID": "a",
        "FALCON_CLIENT_SECRET": "b",
    }
    built = build_verifier(TelemetryConfig(kind="logscale"), env, http)
    assert built.token == "falcon-token"
    assert built.jobs_url == "https://api.crowdstrike.com/humio/api/v1/repositories/search-all/queryjobs"


def test_siem_adapters_need_a_search_client():
    with pytest.raises(VerifierError, match="without a search client") as caught:
        SplunkVerifier().evaluate(QUERY, [], WINDOW)
    assert "Subclass SplunkVerifier" in caught.value.hint


def test_siem_adapters_work_with_a_search_client():
    seen = []

    def search(query, window):
        seen.append(query)
        return [{"Image": "a"}]

    query = RuleSource.from_inline("search process=curl", "x")
    assert SplunkVerifier("edr", search).evaluate(query, [], WINDOW).fired
    assert seen == ['search index="edr" host="lab-host" process=curl']
    assert SentinelVerifier(search).evaluate(RuleSource.from_inline("DeviceEvents", "x"), [], WINDOW).fired
