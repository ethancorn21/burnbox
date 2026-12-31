from __future__ import annotations

import base64

import pytest

from detbench.errors import ConfigError, RuleError
from detbench.models import OSKind, TelemetryEvent
from detbench.telemetry import QueryWindow, RuleSource, SigmaRule, SigmaVerifier


def event(**fields) -> TelemetryEvent:
    return TelemetryEvent(**{"image": "/usr/bin/curl", "command_line": "curl -s http://a.example/x", **fields})


def rule(detection: dict, **logsource) -> SigmaRule:
    return SigmaRule.from_dict({"title": "t", "logsource": logsource, "detection": detection})


def matches(selection, condition="sel", target=None) -> bool:
    return rule({"sel": selection, "condition": condition}).matches(target or event())


@pytest.mark.parametrize(
    ("selection", "expected"),
    [
        ({"Image": "/usr/bin/curl"}, True),
        ({"Image": "curl"}, False),
        ({"Image": "/USR/BIN/CURL"}, True),
        ({"Image|cased": "/USR/BIN/CURL"}, False),
        ({"Image|endswith": "/curl"}, True),
        ({"Image|endswith": "/cur"}, False),
        ({"Image|startswith": "/usr"}, True),
        ({"Image|startswith": "usr"}, False),
        ({"CommandLine|contains": "HTTP://"}, True),
        ({"CommandLine|contains|cased": "HTTP://"}, False),
        ({"CommandLine|contains": ["wget", "curl"]}, True),
        ({"CommandLine|contains|all": ["curl", "-s"]}, True),
        ({"CommandLine|contains|all": ["curl", "wget"]}, False),
        ({"CommandLine|all|contains": ["curl", "wget"]}, False),
        ({"CommandLine|re": r"http://\w+\.example"}, True),
        ({"CommandLine|re": r"^CURL"}, False),
        ({"CommandLine|re|i": r"^CURL"}, True),
        ({"CommandLine|re": [r"nope", r"x$"]}, True),
        ({"CommandLine|re|all": [r"nope", r"x$"]}, False),
        ({"Image": "/usr/*/curl"}, True),
        ({"Image": "/usr/bin/cur?"}, True),
        ({"Image": "/usr/bin/cur\\?"}, False),
        ({"Image|endswith": "/curl", "CommandLine|contains": "wget"}, False),
        ({"Missing": "x"}, False),
        ({"Missing": None}, True),
        ({"Image": None}, False),
        ({"Missing|exists": False}, True),
        ({"Image|exists": True}, True),
        ({"Missing|exists": True}, False),
        ([{"Image|endswith": "/wget"}, {"Image|endswith": "/curl"}], True),
        ([{"Image|endswith": "/wget"}, {"Image|endswith": "/fetch"}], False),
        (["nothing", "a.example"], True),
        ("a.example", True),
        (["nothing"], False),
        ({"|all": ["curl", "a.example"]}, True),
        ({"|all": ["curl", "nothing"]}, False),
        ({"|re": [r"a\.exam"]}, True),
    ],
)
def test_selection_matching(selection, expected):
    assert matches(selection) is expected


def test_base64_encodes_the_rule_value_and_not_the_event():
    encoded = base64.b64encode(b"whoami").decode()
    target = event(command_line=f"echo {encoded}")
    assert matches({"CommandLine|base64|contains": "whoami"}, target=target)
    assert not matches({"CommandLine|base64|contains": "whoami"}, target=event(command_line="echo whoami"))


@pytest.mark.parametrize("prefix", ["", "a", "ab", "abc"])
def test_base64offset_finds_the_value_at_any_alignment(prefix):
    encoded = base64.b64encode(f"{prefix}http://evil and more".encode()).decode()
    target = event(command_line=f"run {encoded}")
    assert matches({"CommandLine|base64offset|contains": "http://evil"}, target=target)


def test_wide_base64_matches_powershell_encoding():
    encoded = base64.b64encode("IEX (New-Object".encode("utf-16-le")).decode()
    target = event(command_line=f"powershell -enc {encoded}")
    assert matches({"CommandLine|wide|base64offset|contains": "New-Object"}, target=target)
    assert matches({"CommandLine|utf16le|base64offset|contains": "New-Object"}, target=target)


def test_base64_rejects_wildcards():
    with pytest.raises(RuleError, match="wildcards"):
        rule({"sel": {"CommandLine|base64": "who*"}, "condition": "sel"})


@pytest.mark.parametrize("dash", ["-", "/", "\u2013", "\u2014", "\u2015"])
def test_windash_accepts_every_dash(dash):
    target = event(command_line=f"cmd {dash}enc AAA")
    assert matches({"CommandLine|windash|contains": " -enc "}, target=target)


def test_windash_leaves_inner_dashes_alone():
    assert not matches({"CommandLine|windash|contains": "a-b"}, target=event(command_line="a/b"))


@pytest.mark.parametrize(
    ("pattern", "value", "expected"),
    [
        (r"C:\Windows\cmd.exe", r"C:\Windows\cmd.exe", True),
        (r"C:\\Windows\\cmd.exe", r"C:\Windows\cmd.exe", True),
        (r"C:\\*\cmd.exe", r"C:\Windows\cmd.exe", True),
        (r"a\*b", "a*b", True),
        (r"a\*b", "axb", False),
        (r"\\\\server\\share", r"\\server\share", True),
        ("a.b", "axb", False),
    ],
)
def test_backslashes_and_wildcards(pattern, value, expected):
    assert matches({"Image": pattern}, target=event(image=value)) is expected


@pytest.mark.parametrize(
    ("selection", "expected"),
    [
        ({"DestinationPort": 443}, True),
        ({"DestinationPort": "443"}, True),
        ({"DestinationPort": 80}, False),
        ({"DestinationPort|gte": 443}, True),
        ({"DestinationPort|gt": 443}, False),
        ({"DestinationPort|lt": 1024}, True),
        ({"DestinationPort|lte": 442}, False),
        ({"DestinationIp|cidr": "10.0.0.0/8"}, True),
        ({"DestinationIp|cidr": ["192.168.0.0/16", "172.16.0.0/12"]}, False),
        ({"Initiated": True}, True),
    ],
)
def test_numbers_networks_and_booleans(selection, expected):
    target = event(dest_ip="10.1.2.3", dest_port=443, raw={"Initiated": "true"})
    assert matches(selection, target=target) is expected


@pytest.mark.parametrize(
    ("sigma_field", "attribute", "value"),
    [
        ("Image", "image", "/bin/a"),
        ("CommandLine", "command_line", "a b"),
        ("ParentImage", "parent_image", "/bin/p"),
        ("User", "user", "root"),
        ("TargetFilename", "target_filename", "/tmp/a"),
        ("DestinationIp", "dest_ip", "1.2.3.4"),
        ("DestinationPort", "dest_port", 22),
    ],
)
def test_field_aliases(sigma_field, attribute, value):
    assert matches({sigma_field: value}, target=event(**{attribute: value}))


def test_raw_fields_are_found_without_regard_to_case():
    target = event(raw={"OriginalFileName": "PowerShell.EXE", "Hashes": ["a", "b"]})
    assert matches({"originalfilename": "powershell.exe"}, target=target)
    assert matches({"Hashes": "b"}, target=target)


def test_keywords_ignore_harness_data():
    target = event(raw={"detbench": {"stdout": "secretword"}, "Note": "visible"})
    assert not matches(["secretword"], target=target)
    assert matches(["visible"], target=target)


@pytest.mark.parametrize(
    ("condition", "expected"),
    [
        ("yes_a", True),
        ("no_a", False),
        ("not no_a", True),
        ("not not yes_a", True),
        ("yes_a and yes_b", True),
        ("yes_a and no_a", False),
        ("yes_a or no_a and no_b", True),
        ("(yes_a or no_a) and no_b", False),
        ("not no_a and yes_a", True),
        ("not (no_a or yes_a)", False),
        ("1 of yes_*", True),
        ("1 of no_*", False),
        ("any of yes_*", True),
        ("all of yes_*", True),
        ("all of *_a", False),
        ("1 of them", True),
        ("all of them", False),
        ("not 1 of no_*", True),
        ("yes_a and not 1 of no_*", True),
        ("yes_a AND NOT no_a", True),
        ("(1 of yes_*) and (all of yes_*)", True),
    ],
)
def test_conditions(condition, expected):
    detection = {
        "yes_a": {"Image|endswith": "curl"},
        "yes_b": {"CommandLine|contains": "http"},
        "no_a": {"Image|endswith": "wget"},
        "no_b": {"CommandLine|contains": "ftp"},
        "condition": condition,
    }
    assert rule(detection).matches(event()) is expected


def test_them_skips_selections_that_start_with_an_underscore():
    detection = {"_hidden": {"Image": "nope"}, "sel": {"Image|endswith": "curl"}, "condition": "all of them"}
    assert rule(detection).matches(event())


def test_condition_list_means_or():
    detection = {"a": {"Image": "nope"}, "b": {"Image|endswith": "curl"}, "condition": ["a", "b"]}
    assert rule(detection).matches(event())


@pytest.mark.parametrize(
    ("condition", "message"),
    [
        ("missing", "not a defined selection"),
        ("sel and", "unexpected end"),
        ("(sel", "unexpected end"),
        ("sel sel", "unexpected"),
        ("sel | count() > 5", "aggregation"),
        ("1 of other*", "matches no selection"),
        ("3 of them", "unsupported quantifier"),
    ],
)
def test_bad_conditions_are_errors(condition, message):
    with pytest.raises(RuleError, match=message):
        rule({"sel": {"Image": "a"}, "condition": condition})


@pytest.mark.parametrize(
    ("detection", "message"),
    [
        ({"sel": {"Image|fieldref": "a"}, "condition": "sel"}, "unsupported modifier"),
        ({"sel": {"Image|re": "("}, "condition": "sel"}, "invalid regular expression"),
        ({"sel": {"Image|re|contains": "a"}, "condition": "sel"}, "cannot be combined"),
        ({"sel": {"Image|i": "a"}, "condition": "sel"}, "regex flags"),
        ({"sel": {"DestinationIp|cidr": "x"}, "condition": "sel"}, "invalid network"),
        ({"sel": {"DestinationPort|gt": "x"}, "condition": "sel"}, "needs a number"),
        ({"sel": {"Image": []}, "condition": "sel"}, "empty value list"),
        ({"sel": {}, "condition": "sel"}, "is empty"),
        ({"sel": {"Image": "a"}}, "condition is missing"),
        ({"condition": "sel"}, "no selections"),
        ({"sel": {"Image": "a"}, "timeframe": "5m", "condition": "sel"}, "timeframe"),
    ],
)
def test_bad_rules_are_errors(detection, message):
    with pytest.raises(RuleError, match=message):
        rule(detection)


def test_duplicate_yaml_keys_are_errors():
    text = "detection:\n  sel:\n    Image: a\n    Image: b\n  condition: sel\n"
    with pytest.raises(ConfigError, match="duplicate key 'Image' on line 4"):
        SigmaRule.parse(text)


@pytest.mark.parametrize("text", ["a: [", "just text", "a: 1\n---\nb: 2\n", ""])
def test_unusable_documents_are_errors(text):
    with pytest.raises(RuleError):
        SigmaRule.parse(text)


@pytest.mark.parametrize(
    ("logsource", "expected"),
    [
        ({}, True),
        ({"product": "linux"}, True),
        ({"product": "windows"}, False),
        ({"category": "process_creation"}, True),
        ({"category": "file_event"}, False),
        ({"product": "linux", "service": "auditd"}, True),
    ],
)
def test_logsource_must_fit(logsource, expected):
    parsed = rule({"sel": {"Image|endswith": "curl"}, "condition": "sel"}, **logsource)
    assert parsed.matches(event(os=OSKind.linux)) is expected


def evaluate(text: str, events: list[TelemetryEvent]):
    moment = event().timestamp
    return SigmaVerifier().evaluate(RuleSource.from_inline(text, "x"), events, QueryWindow(moment, moment))


RULE_TEXT = """
title: Curl
logsource: {product: linux, category: process_creation}
detection:
  image: {Image|endswith: /curl}
  pipe: {CommandLine|contains: '| sh'}
  condition: image and pipe
"""


def test_a_miss_names_the_field_that_failed():
    verdict = evaluate(RULE_TEXT, [event()])
    assert not verdict.fired
    assert "image: matched" in verdict.explanation
    assert "CommandLine|contains wants '| sh', got 'curl -s http://a.example/x'" in verdict.explanation
    assert verdict.warnings == []


def test_a_case_without_fitting_events_is_flagged():
    verdict = evaluate(RULE_TEXT, [event(event_type="file_event")])
    assert "linux/file_event" in verdict.explanation
    assert "does not exercise the rule" in verdict.warnings[0]


def test_native_query_is_refused_by_the_sigma_verifier():
    with pytest.raises(RuleError, match="not Sigma"):
        SigmaVerifier().check_rule(RuleSource.from_inline("ImageFileName=/curl/", "x"))
