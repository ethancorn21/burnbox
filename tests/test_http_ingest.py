from __future__ import annotations

import json
import threading
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
import yaml
from conftest import REPO, FakeHttp
from pydantic import ValidationError
from typer.testing import CliRunner

from burnbox.cli import app
from burnbox.config import load_config
from burnbox.errors import BurnboxError, ConfigError, DriverError
from burnbox.httpclient import urllib_transport
from burnbox.mcp_server import LabTools
from burnbox.models import DetectionTestCase, LabProfile, TelemetryConfig, TelemetryEvent
from burnbox.telemetry import SigmaRule
from burnbox.telemetry.sigma import event_fields
from burnbox.templates import TEMPLATES, list_templates, render_event_spec

NOW = datetime(2026, 3, 4, 5, 6, 7, 123456, tzinfo=UTC)
URL = "https://siem.example/ingest"
TOKEN = "ingest-token-value-1234"
ENV = {"BURNBOX_INGEST_URL": URL, "BURNBOX_INGEST_TOKEN": TOKEN}
SUITE = REPO / "examples" / "suites" / "entra_device_code_phish.burnbox.yaml"
SIGNIN = {"template": "entra.signin", "overrides": {"location.countryOrRegion": "RU"}}
MARKERS = {"burnbox_test", "burnbox_lab_id", "burnbox_correlation_id"}


def ingest(telemetry: TelemetryConfig | None = None, **options) -> LabProfile:
    return LabProfile(
        name="ingest",
        os="identity",
        driver="http-ingest",
        telemetry=telemetry or TelemetryConfig(),
        driver_options=options,
    )


def accepting() -> FakeHttp:
    return FakeHttp().on("POST", "siem.example", 200, '{"text":"Success","code":0}')


def send(make_workbench, events, http=None, env=None, **options):
    http = http or accepting()
    workbench = make_workbench(ingest(**options), env=ENV if env is None else env, transport=http)
    lab = workbench.up("ingest")
    return workbench.send_events(lab.lab_id, events), http, workbench


def matches(detection: dict, raw: dict, **logsource) -> bool:
    rule = SigmaRule.from_dict({"title": "t", "logsource": logsource, "detection": {**detection, "condition": "sel"}})
    return rule.matches(TelemetryEvent(os="identity", event_type="entra.signin", raw=raw))


class TestTemplates:
    @pytest.mark.parametrize(
        ("name", "field", "stamp"),
        [
            ("entra.signin", "createdDateTime", "2026-03-04T05:05:37.1234560Z"),
            ("entra.audit", "activityDateTime", "2026-03-04T05:05:37.1234560Z"),
            ("okta.system", "published", "2026-03-04T05:05:37.123Z"),
            ("aws.cloudtrail", "eventTime", "2026-03-04T05:05:37Z"),
        ],
    )
    def test_timestamps_follow_the_offset_and_the_schema(self, name, field, stamp):
        rendered = render_event_spec({"template": name, "offset_seconds": -30}, NOW)
        assert rendered.payload[field] == stamp
        assert rendered.timestamp == NOW - timedelta(seconds=30)
        assert rendered.event_type == name

    @pytest.mark.parametrize(
        ("name", "path", "value"),
        [
            ("entra.signin", "location.countryOrRegion", "RU"),
            ("entra.signin", "new.nested.field", [1]),
            ("entra.audit", "targetResources.0.modifiedProperties.0.newValue", "x"),
            ("entra.audit", "initiatedBy.app.displayName", "app"),
            ("okta.system", "actor.alternateId", "bob@corp.example"),
            ("aws.cloudtrail", "userIdentity.type", "AssumedRole"),
        ],
    )
    def test_dot_path_overrides(self, name, path, value):
        payload = render_event_spec({"template": name, "overrides": {path: value}}, NOW).payload
        for part in path.split("."):
            payload = payload[int(part)] if isinstance(payload, list) else payload[part]
        assert payload == value

    def test_an_override_keeps_its_siblings(self):
        payload = render_event_spec(SIGNIN, NOW).payload
        assert payload["location"]["city"] == "Seattle"

    def test_a_list_can_grow_by_one_item(self):
        spec = {"template": "okta.system", "overrides": {"target.1.alternateId": "second"}}
        assert render_event_spec(spec, NOW).payload["target"][1] == {"alternateId": "second"}

    def test_events_do_not_share_ids_or_nested_values(self):
        first, second = (render_event_spec({"template": "okta.system"}, NOW).payload for _ in range(2))
        assert first["uuid"] != second["uuid"]
        first["client"]["geographicalContext"]["city"] = "changed"
        assert first["request"]["ipChain"][0]["geographicalContext"]["city"] == "Seattle"

    def test_an_overridden_time_wins(self):
        spec = {"template": "aws.cloudtrail", "overrides": {"eventTime": "2026-01-02T03:04:05Z"}}
        assert render_event_spec(spec, NOW).timestamp == datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)

    def test_markers_never_replace_event_fields(self):
        payload = render_event_spec({"a": 1, "burnbox_test": "mine"}, NOW, {"burnbox_test": True, "extra": 2}).payload
        assert payload == {"a": 1, "burnbox_test": "mine", "extra": 2}

    @pytest.mark.parametrize("name", list(TEMPLATES))
    def test_a_copied_event_is_recognized(self, name):
        example = next(item for item in list_templates() if item["name"] == name)
        rendered = render_event_spec(example["example"], NOW)
        assert (rendered.event_type, bool(rendered.user)) == (name, True)
        assert rendered.payload == example["example"]

    @pytest.mark.parametrize(
        ("event", "event_type"),
        [
            ({"a": 1}, "http_json"),
            ({"CommandLine": "id"}, "process_creation"),
            ({"EventID": 3}, "network_connection"),
            ({"event_type": "custom"}, "custom"),
        ],
    )
    def test_types_of_raw_events(self, event, event_type):
        assert render_event_spec(event, NOW).event_type == event_type

    @pytest.mark.parametrize(
        ("spec", "message"),
        [
            ({"template": "nope"}, "unknown event template"),
            ({"overrides": {}}, "template: Field required"),
            ({"template": "entra.signin", "override": {}}, "override"),
            ({"template": "entra.signin", "offset_seconds": float("inf")}, "not valid JSON"),
            ({"template": "entra.signin", "offset_seconds": 1e12}, "offset_seconds"),
            ({"template": "entra.signin", "overrides": {"location..city": 1}}, "invalid override path"),
            ({"template": "entra.signin", "overrides": {"appId.x": 1}}, "holds a plain value"),
            ({"template": "okta.system", "overrides": {"target.5.id": 1}}, "does not fit a list"),
            ({"template": "okta.system", "overrides": {"target.alternateId": 1}}, "does not fit a list"),
            ({}, "must not be empty"),
            (["x"], "must be a JSON object"),
        ],
    )
    def test_bad_specs(self, spec, message):
        with pytest.raises(ConfigError, match=message):
            render_event_spec(spec, NOW)


class TestWireFormats:
    def test_logscale_hec(self, make_workbench):
        result, http, _ = send(make_workbench, [SIGNIN, {"template": "okta.system"}], sourcetype="json", host="idp")
        assert len(http.requests) == 2
        request = http.requests[0]
        assert (request["method"], request["url"]) == ("POST", URL)
        assert request["headers"] == {"Authorization": f"Bearer {TOKEN}"}
        assert request["timeout"] == 15.0
        body = request["json"]
        assert (body["host"], body["source"], body["sourcetype"]) == ("idp", "burnbox", "json")
        assert body["event"]["location"]["countryOrRegion"] == "RU"
        assert body["time"] == pytest.approx(result.events[0].timestamp.timestamp(), abs=0.001)
        assert set(body["fields"]) == MARKERS <= set(body["event"])
        assert body["fields"]["burnbox_test"] == "true"
        assert body["fields"]["burnbox_correlation_id"] == result.correlation_id

    def test_splunk_hec(self, make_workbench):
        result, http, _ = send(make_workbench, [SIGNIN], format="splunk-hec")
        request = http.requests[0]
        assert request["headers"] == {"Authorization": f"Splunk {TOKEN}"}
        assert request["json"]["host"] == f"burnbox-{result.lab_id}"
        assert "sourcetype" not in request["json"]

    def test_sentinel_dcr_sends_one_array(self, make_workbench):
        _, http, _ = send(make_workbench, [SIGNIN, {"template": "entra.audit"}], format="sentinel-dcr")
        (request,) = http.requests
        assert request["headers"] == {"Authorization": f"Bearer {TOKEN}"}
        assert [set(item) >= {"TimeGenerated", *MARKERS} for item in request["json"]] == [True, True]
        assert request["json"][1]["activityDisplayName"] == "Add member to role"

    def test_generic_sends_the_bare_event_with_custom_headers(self, make_workbench):
        options = {"auth_header": "X-Api-Key", "auth_prefix": "", "extra_headers": {"X-Source": "lab"}}
        _, http, _ = send(make_workbench, [{"a": 1}], format="generic", test_marker=False, **options)
        assert http.requests[0]["json"] == {"a": 1}
        assert http.requests[0]["headers"] == {"X-Api-Key": TOKEN, "X-Source": "lab"}

    def test_without_markers_hec_still_carries_them_in_fields(self, make_workbench):
        _, http, _ = send(make_workbench, [{"a": 1}], test_marker=False)
        assert http.requests[0]["json"]["event"] == {"a": 1}
        assert set(http.requests[0]["json"]["fields"]) == MARKERS

    def test_generic_works_without_a_token_and_warns(self, make_workbench):
        env = {"BURNBOX_INGEST_URL": URL}
        _, http, workbench = send(make_workbench, [{"a": 1}], env=env, format="generic")
        assert http.requests[0]["headers"] == {}
        assert "BURNBOX_INGEST_TOKEN is not set" in workbench.status()[0].metadata["warnings"][0]


class TestDriver:
    def test_events_are_normalized_and_recorded(self, make_workbench):
        result, _, workbench = send(make_workbench, [SIGNIN])
        (event,) = result.events
        assert (event.os, event.event_type, event.user) == ("identity", "entra.signin", "alice@corp.example")
        assert event.raw["burnbox"] == {"source": "synthetic-json", "format": "logscale-hec", "sent": True}
        assert event.raw["location"]["countryOrRegion"] == "RU"
        assert (result.exit_code, result.simulated) == (0, False)
        assert workbench.telemetry(result.lab_id) == result.events

    def test_exec_takes_one_event_or_a_list(self, make_workbench):
        workbench = make_workbench()
        lab = workbench.up("identity-local")
        assert len(workbench.exec(lab.lab_id, json.dumps(SIGNIN)).events) == 1
        assert len(workbench.exec(lab.lab_id, json.dumps([SIGNIN, {"a": 1}])).events) == 2
        for command in ("whoami", "[]", "[1]", '"text"'):
            with pytest.raises(DriverError):
                workbench.exec(lab.lab_id, command)
        with pytest.raises(DriverError, match="no shell"):
            workbench.exec(lab.lab_id, "{}", "bash")

    def test_dry_run_shows_the_request_and_sends_nothing(self, make_workbench):
        result, http, _ = send(make_workbench, [SIGNIN], dry_run=True, format="splunk-hec")
        assert http.requests == []
        assert result.simulated
        assert TOKEN not in result.model_dump_json()
        (request,) = json.loads(result.stdout)["requests"]
        assert request["url"] == "$BURNBOX_INGEST_URL"
        assert request["headers"]["Authorization"] == "Splunk [redacted:BURNBOX_INGEST_TOKEN]"
        event = {key: value for key, value in result.events[0].raw.items() if key != "burnbox"}
        assert request["body"]["event"] == event

    def test_dry_run_body_equals_the_live_body(self, make_workbench):
        event = {"a": 1, "timestamp": "2026-01-01T00:00:00Z"}
        options = {"host": "h", "test_marker": False}
        live, http, _ = send(make_workbench, [event], **options)
        dry, _, _ = send(make_workbench, [event], dry_run=True, **options)
        sent, shown = http.requests[0]["json"], json.loads(dry.stdout)["requests"][0]["body"]
        assert sent.pop("fields")["burnbox_lab_id"] == live.lab_id
        assert shown.pop("fields")["burnbox_lab_id"] == dry.lab_id
        assert sent == shown

    def test_the_token_is_redacted_everywhere(self, make_workbench):
        env = {"BURNBOX_INGEST_URL": URL, "MY_TOKEN": TOKEN}
        result, _, workbench = send(make_workbench, [{"note": f"x {TOKEN}"}], env=env, token_env="MY_TOKEN")
        assert TOKEN not in result.model_dump_json()
        assert TOKEN not in workbench.store.log_path(result.lab_id).read_text()
        assert TOKEN not in workbench.store.state_file.read_text()

    @pytest.mark.parametrize(
        ("status", "hint"), [(401, "is current"), (302, "Redirects"), (404, "full path"), (413, "smaller"), (500, "")]
    )
    def test_http_errors(self, make_workbench, status, hint):
        http = FakeHttp().on("POST", "siem.example", status, f"bad token {TOKEN}")
        with pytest.raises(DriverError, match=f"HTTP {status}") as caught:
            send(make_workbench, [SIGNIN], http)
        assert TOKEN not in caught.value.message
        assert "[redacted:BURNBOX_INGEST_TOKEN]" in caught.value.message
        assert hint in caught.value.hint

    def test_a_chain_that_breaks_says_where(self, make_workbench):
        http = accepting().on("POST", "siem.example", 503, "busy")
        with pytest.raises(DriverError, match="request 2 of 3 failed"):
            send(make_workbench, [SIGNIN, SIGNIN, SIGNIN], http)

    def test_network_errors_become_driver_errors(self, make_workbench):
        def broken(*args, **kwargs):
            raise BurnboxError(f"cannot reach host with {TOKEN}")

        with pytest.raises(DriverError, match="cannot reach") as caught:
            send(make_workbench, [SIGNIN], broken)
        assert TOKEN not in caught.value.message

    @pytest.mark.parametrize(
        ("env", "message"),
        [
            ({}, "BURNBOX_INGEST_URL is not set"),
            ({"BURNBOX_INGEST_URL": URL}, "BURNBOX_INGEST_TOKEN is not set"),
            ({**ENV, "BURNBOX_INGEST_URL": "http://siem.example"}, "must start with https"),
            ({**ENV, "BURNBOX_INGEST_URL": "http://localhost.evil.example"}, "must start with https"),
            ({**ENV, "BURNBOX_INGEST_URL": "https://a:secret@siem.example"}, "must not contain a login"),
            ({**ENV, "BURNBOX_INGEST_URL": "siem.example"}, "not a valid URL"),
            ({**ENV, "BURNBOX_INGEST_TOKEN": "line\nbreak-secret"}, "not allowed in an HTTP header"),
        ],
    )
    def test_up_checks_the_settings(self, make_workbench, env, message):
        workbench = make_workbench(ingest(), env=env)
        with pytest.raises(DriverError, match=message) as caught:
            workbench.up("ingest")
        assert "secret" not in caught.value.message
        assert workbench.status() == []

    def test_lifecycle(self, make_workbench):
        workbench = make_workbench()
        lab = workbench.up("identity-local")
        assert (lab.status, lab.metadata["mode"]) == ("running", "dry-run")
        assert (lab.metadata["snapshots"], lab.metadata["warnings"]) == (["baseline"], [])
        workbench.revert(lab.lab_id)
        with pytest.raises(DriverError, match="no snapshot"):
            workbench.revert(lab.lab_id, "other")
        assert workbench.nuke(lab.lab_id).cleanup_ok
        assert workbench.status() == []

    def test_doctor(self, make_workbench):
        checks = {check.name: check for check in make_workbench(ingest(), env={}).doctor()}
        assert checks["http-ingest"].ok
        assert "BURNBOX_INGEST_URL not set" in checks["http-ingest"].detail
        assert not checks["env BURNBOX_INGEST_TOKEN"].ok
        checks = {check.name: check for check in make_workbench(env=ENV).doctor()}
        assert "BURNBOX_INGEST_URL set" in checks["http-ingest"].detail
        assert "env BURNBOX_INGEST_TOKEN" not in checks
        assert TOKEN not in checks["http-ingest"].detail

    def test_a_real_http_request(self, make_workbench):
        received = []

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                received.append((self.path, self.headers["Authorization"], json.loads(body)))
                self.send_response(200)
                self.end_headers()

            def log_message(self, *args):
                return None

        server = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            env = {**ENV, "BURNBOX_INGEST_URL": f"http://127.0.0.1:{server.server_port}/services/collector/event"}
            send(make_workbench, [SIGNIN], urllib_transport, env)
        finally:
            server.shutdown()
            server.server_close()
        path, auth, body = received[0]
        assert (path, auth) == ("/services/collector/event", f"Bearer {TOKEN}")
        assert body["event"]["location"]["countryOrRegion"] == "RU"

    def test_a_dropped_connection_is_a_driver_error(self, make_workbench):
        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                self.close_connection = True

            def log_message(self, *args):
                return None

        server = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            env = {**ENV, "BURNBOX_INGEST_URL": f"http://127.0.0.1:{server.server_port}/"}
            with pytest.raises(DriverError, match="cannot reach"):
                send(make_workbench, [SIGNIN], urllib_transport, env)
        finally:
            server.shutdown()
            server.server_close()


class TestModels:
    @pytest.mark.parametrize("os_kind", ["identity", "linux", "windows"])
    def test_profiles(self, os_kind):
        assert LabProfile(name="a", os=os_kind, driver="http-ingest").image_or_vm == "http-ingest"

    @pytest.mark.parametrize(
        ("options", "message"),
        [
            ({"format": "xml"}, "driver_options.format"),
            ({"token_env": "abc-secret"}, "NAME of an environment variable"),
            ({"typo": 1}, "driver_options.typo"),
            ({"extra_headers": {"authorization": "x"}}, "must not set the auth header"),
            ({"extra_headers": {"X-A": "a\r\nb"}}, "not allowed"),
            ({"timeout_seconds": 0}, "driver_options.timeout_seconds"),
        ],
    )
    def test_bad_options(self, options, message):
        with pytest.raises(ValidationError, match=message):
            ingest(**options)

    @pytest.mark.parametrize("wire_format", ["sentinel-dcr", "generic"])
    def test_a_remote_verifier_needs_a_marker(self, wire_format):
        remote = TelemetryConfig(kind="logscale")
        with pytest.raises(ValidationError, match="no way to find the test events"):
            ingest(remote, format=wire_format, test_marker=False)
        assert ingest(remote, format="logscale-hec", test_marker=False)

    def test_identity_needs_the_ingest_driver(self):
        with pytest.raises(ValidationError, match="http-ingest"):
            LabProfile(name="a", os="identity", driver="docker")

    @pytest.mark.parametrize(
        "case", [{}, {"command": "id", "events": [{"a": 1}]}, {"events": []}, {"events": [{"a": 1}], "shell": "sh"}]
    )
    def test_a_case_has_a_command_or_events(self, case):
        with pytest.raises(ValidationError):
            DetectionTestCase(name="a", **case)

    def test_yaml_dates_become_text(self):
        case = DetectionTestCase(name="a", events=yaml.safe_load("[{eventTime: 2026-01-02T03:04:05Z}]"))
        assert case.action == '[{"eventTime":"2026-01-02T03:04:05Z"}]'


class TestSigmaFields:
    @pytest.mark.parametrize(
        ("template", "selection", "expected"),
        [
            ("entra.signin", {"authenticationProtocol": "oAuth2", "ResultType": 0}, True),
            ("entra.signin", {"conditionalAccessStatus": "failure"}, False),
            ("entra.signin", {"location.countryOrRegion": ["US", "CA"]}, True),
            ("entra.signin", {"deviceDetail.isCompliant": False}, True),
            ("entra.signin", {"status.additionalDetails": None}, True),
            ("entra.signin", {"location.missing|exists": False}, True),
            ("entra.audit", {"targetResources.modifiedProperties.newValue|contains": "Global Admin"}, True),
            ("entra.audit", {"targetResources.0.type": "User", "targetResources.1.type": None}, True),
            ("okta.system", {"eventType": "user.session.start", "actor.alternateId|endswith": "@corp.example"}, True),
            ("okta.system", {"client.userAgent.rawUserAgent|contains": "Chrome"}, True),
            ("aws.cloudtrail", {"eventSource": "iam.amazonaws.com", "userIdentity.type": "IAMUser"}, True),
            ("aws.cloudtrail", {"requestParameters.policyArn|endswith": "/AdministratorAccess"}, True),
            ("aws.cloudtrail", {"requestParameters|contains": '"userName":"alice"'}, True),
            ("aws.cloudtrail", ["AttachUserPolicy"], True),
            ("aws.cloudtrail", ["policyArn"], False),
        ],
    )
    def test_nested_fields(self, template, selection, expected):
        raw = render_event_spec({"template": template}, NOW).payload
        assert matches({"sel": selection}, raw) is expected

    def test_a_flat_key_with_dots_wins(self):
        raw = {"actor.alternateId": "flat", "actor": {"alternateId": "nested"}}
        assert event_fields(TelemetryEvent(raw=raw), "actor.alternateId") == ["flat"]

    def test_mapped_fields_still_win_for_endpoint_events(self):
        event = TelemetryEvent(user="mapped", raw={"user": "raw"})
        assert event_fields(event, "User") == ["mapped"]

    def test_event_fields_win_over_mapped_ones_for_ingested_events(self, make_workbench):
        result, _, _ = send(make_workbench, [{"hostname": "server-1"}], dry_run=True)
        assert event_fields(result.events[0], "hostname") == ["server-1"]
        assert event_fields(result.events[0], "ComputerName") == [f"burnbox-{result.lab_id}"]

    def test_markers_do_not_match_keywords(self, make_workbench):
        result, _, _ = send(make_workbench, [{"a": "b"}], dry_run=True)
        rule = SigmaRule.from_dict({"detection": {"sel": ["lab-", "synthetic"], "condition": "sel"}})
        assert not rule.matches(result.events[0])

    def test_an_os_rule_does_not_apply_to_identity_events(self):
        assert not matches({"sel": {"a": 1}}, {"a": 1}, product="windows")
        assert matches({"sel": {"a": 1}}, {"a": 1}, product="azure", service="signinlogs")


class TestVerify:
    def test_example_suite(self, make_workbench):
        report = make_workbench().verify(SUITE)
        assert (report.verdict, report.simulated) == ("pass-with-evasion-gaps", True)
        assert (report.recall, report.fp_rate) == (1.0, 0.0)
        assert (report.evasion_caught, report.evasion_total) == (3, 4)
        (gap,) = [case for case in report.cases if not case.passed]
        assert gap.name == "non-interactive token refresh after the phish"
        assert "authenticationProtocol wants 'deviceCode', got 'none'" in gap.feedback
        assert "entra.signin | user alice@corp.example" in gap.feedback
        assert not any(case.warnings for case in report.cases)

    def test_each_filter_in_the_example_is_needed(self, make_workbench):
        rule = yaml.safe_load((REPO / "examples" / "rules" / "entra_device_code_phish.yml").read_text())
        rule["detection"]["condition"] = "selection"
        suite = yaml.safe_load(SUITE.read_text())
        del suite["rule_path"]
        report = make_workbench().verify(suite_yaml=yaml.safe_dump({**suite, "rule_inline": rule}))
        assert (report.verdict, report.fp_passed, report.fp_total) == ("fail", 2, 4)

    def test_cli(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        result = CliRunner().invoke(app, ["verify", str(SUITE)])
        assert result.exit_code == 0, result.output
        assert "Dry run: events were built and checked here, not sent." in result.output
        assert "$ [" not in result.output

    def test_live_events_with_local_sigma(self, make_workbench):
        http = accepting()
        report = make_workbench(ingest(), env=ENV, transport=http).verify(SUITE, profile_name="ingest")
        assert (report.verdict, report.simulated) == ("pass-with-evasion-gaps", False)
        assert len(http.requests) == 11

    def test_logscale_searches_by_correlation_id_and_event_time(self, make_workbench):
        http = accepting()
        http.on("POST", "/queryjobs", 200, '{"id":"1"}')
        http.on("GET", "/queryjobs/", 200, '{"done":true,"events":[{"authenticationProtocol":"deviceCode"}]}')
        env = {**ENV, "LOGSCALE_URL": "https://logs.example", "LOGSCALE_TOKEN": "search-token"}
        profile = ingest(TelemetryConfig(kind="logscale", ingest_timeout_seconds=0))
        suite = {
            "name": "s",
            "rule_inline": 'authenticationProtocol="deviceCode"',
            "true_positives": [
                {"name": "chain", "events": [{**SIGNIN, "offset_seconds": -600}, {**SIGNIN, "offset_seconds": 60}]}
            ],
        }
        report = make_workbench(profile, env=env, transport=http).verify(
            suite_yaml=yaml.safe_dump(suite), profile_name="ingest"
        )
        assert report.verdict == "pass"
        query = next(item["json"] for item in http.requests if item["url"].endswith("/queryjobs"))
        assert query["queryString"] == (
            f'burnbox_correlation_id="{report.cases[0].correlation_id}" | authenticationProtocol="deviceCode"'
        )
        sent = [item["json"]["time"] * 1000 for item in http.requests if item["url"] == URL]
        assert query["start"] <= min(sent) < max(sent) < query["end"]

    def test_the_example_rule_has_a_logscale_query(self, make_workbench):
        env = {**ENV, "LOGSCALE_URL": "https://logs.example", "LOGSCALE_TOKEN": "search-token"}
        http = accepting().on("POST", "/queryjobs", 200, '{"id":"1"}')
        http.on("GET", "/queryjobs/", 200, '{"done":true,"events":[]}')
        profile = ingest(TelemetryConfig(kind="logscale", ingest_timeout_seconds=0))
        report = make_workbench(profile, env=env, transport=http).verify(SUITE, profile_name="ingest")
        assert (report.verdict, report.tp_passed) == ("fail", 0)
        assert "with burnbox_correlation_id" in report.cases[0].feedback

    def test_a_dry_run_cannot_feed_a_siem(self, make_workbench):
        env = {"LOGSCALE_URL": "https://logs.example", "LOGSCALE_TOKEN": "search-token"}
        profile = ingest(TelemetryConfig(kind="logscale"), dry_run=True)
        with pytest.raises(ConfigError, match="simulated lab sends nothing"):
            make_workbench(profile, env=env).verify(SUITE, profile_name="ingest")

    def test_a_failed_send_never_passes(self, make_workbench):
        http = FakeHttp().on("POST", "siem.example", 500, "down")
        report = make_workbench(ingest(), env=ENV, transport=http).verify(SUITE, profile_name="ingest")
        assert not any(case.passed for case in report.cases)
        assert "The events were not sent" in report.cases[0].feedback
        assert "HTTP 500" in report.cases[0].error

    def test_events_need_the_ingest_driver(self, make_workbench):
        workbench = make_workbench()
        with pytest.raises(ConfigError, match="local-mock driver runs commands"):
            workbench.verify(SUITE, profile_name="local-mock")
        assert not workbench.store.logs_dir.exists()

    def test_a_bad_event_stops_before_anything_is_sent(self, make_workbench):
        http = accepting()
        text = SUITE.read_text().replace("incomingTokenType: refreshToken", "appId.x: 1")
        text = text.replace("rule_path: ../rules/entra_device_code_phish.yml", "rule_inline: {detection: {a: {b: c}}}")
        text = text.replace("{b: c}}", "{b: c}, condition: a}")
        with pytest.raises(ConfigError, match="non-interactive token refresh"):
            make_workbench(ingest(), env=ENV, transport=http).verify(suite_yaml=text, profile_name="ingest")
        assert http.requests == []


class TestCli:
    @pytest.fixture(autouse=True)
    def workspace(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)

    def invoke(self, *arguments, stdin=None):
        result = CliRunner().invoke(app, list(arguments), input=stdin)
        assert result.exit_code == 0, result.output
        return result

    def test_exec_and_telemetry(self):
        lab_id = json.loads(self.invoke("up", "identity-local", "--json").output)["lab_id"]
        assert "dry run, not sent" in self.invoke("exec", lab_id, json.dumps(SIGNIN)).output
        assert "user alice@corp.example" in self.invoke("telemetry", lab_id).output

    def test_templates(self):
        assert all(name in self.invoke("templates").output for name in TEMPLATES)
        assert json.loads(self.invoke("templates", "okta.system").output)["eventType"] == "user.session.start"
        assert CliRunner().invoke(app, ["templates", "nope"]).exit_code == 2

    @pytest.mark.parametrize(
        ("telemetry", "wire_format", "dry_run"),
        [
            ("local-sigma", "logscale-hec", True),
            ("logscale", "logscale-hec", False),
            ("splunk", "splunk-hec", False),
            ("sentinel", "sentinel-dcr", False),
        ],
    )
    def test_init(self, telemetry, wire_format, dry_run):
        output = self.invoke("init", "--defaults", "--driver", "http-ingest", "--telemetry", telemetry).output
        assert "BURNBOX_INGEST_URL" in output
        assert "tell the SOC" in output
        profile = load_config().profile()
        assert (profile.name, profile.os.value) == ("identity-http-ingest", "identity")
        assert (profile.ingest_options().format.value, profile.ingest_options().dry_run) == (wire_format, dry_run)

    def test_init_offers_the_ingest_driver_for_identity(self):
        self.invoke("init", stdin="identity\n\n\n\n")
        assert load_config().profile().driver.value == "http-ingest"

    def test_example_profiles(self):
        profiles = load_config(REPO / "examples" / "burnbox.example.yaml").config.profiles
        assert profiles["identity-local"].ingest_options().dry_run
        assert not profiles["identity-logscale"].ingest_options().dry_run
        assert profiles["identity-logscale"].telemetry.kind.value == "logscale"


class TestMcp:
    @pytest.fixture
    def tools(self, make_workbench) -> LabTools:
        workbench = make_workbench()
        return LabTools(lambda: workbench)

    def test_send_events(self, tools):
        lab = tools.lab_up("identity-local")["lab"]
        assert (lab["mode"], lab["ingest_format"]) == ("dry-run", "logscale-hec")
        result = tools.lab_send_events(lab["lab_id"], [SIGNIN, {"template": "aws.cloudtrail"}])["result"]
        assert result["simulated"]
        assert [event["event_type"] for event in result["events"]] == ["entra.signin", "aws.cloudtrail"]
        assert tools.lab_exec(lab["lab_id"], json.dumps(SIGNIN))["result"]["events"]
        assert tools.lab_telemetry(lab["lab_id"])["total"] == 3
        failed = tools.lab_send_events(lab["lab_id"], [{"template": "nope"}])
        assert not failed["ok"]
        assert "entra.signin" in failed["hint"]
        json.dumps(result)

    def test_send_events_in_a_command_lab(self, tools):
        lab = tools.lab_up("local-mock")["lab"]
        result = tools.lab_send_events(lab["lab_id"], [SIGNIN])
        assert "cannot send events" in result["error"]
        assert "identity-local" in result["hint"]

    def test_list_templates(self, tools):
        listed = tools.lab_list_templates()["templates"]
        assert [item["name"] for item in listed] == list(TEMPLATES)
        assert all(item["example"][item["time_field"]] for item in listed)

    def test_verify(self, tools):
        assert tools.lab_verify(suite_path=str(SUITE))["report"]["verdict"] == "pass-with-evasion-gaps"
