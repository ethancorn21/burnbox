from __future__ import annotations

import base64
import ipaddress
import itertools
import json
import operator
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from enum import Enum
from fnmatch import fnmatchcase
from typing import Any

import yaml

from burnbox.errors import RuleError
from burnbox.models import TelemetryEvent, TelemetryKind
from burnbox.paths import read_path
from burnbox.telemetry.base import CORRELATION_FIELD, QueryWindow, RuleSource, TelemetryVerifier, Verdict
from burnbox.yamlio import UniqueKeyLoader

HARNESS_KEY = "burnbox"
WRAPPER_ROLE = "shell-wrapper"
INGESTED_SOURCE = "synthetic-json"
MARKER_FIELDS = {"burnbox_test", "burnbox_lab_id", CORRELATION_FIELD}
SHOWN_LENGTH = 160
OS_PRODUCTS = {"linux", "windows", "macos"}

FIELD_ALIASES = {
    "image": "image",
    "newprocessname": "image",
    "processname": "process_name",
    "commandline": "command_line",
    "processcommandline": "command_line",
    "parentimage": "parent_image",
    "parentprocessname": "parent_image",
    "user": "user",
    "username": "user",
    "targetfilename": "target_filename",
    "destinationip": "dest_ip",
    "destinationport": "dest_port",
    "computername": "host",
    "computer": "host",
    "hostname": "host",
}

KEYWORD_FIELDS = (
    "image",
    "command_line",
    "parent_image",
    "user",
    "target_filename",
    "dest_ip",
    "dest_port",
)

COMPARISONS: dict[str, Callable[[float, float], bool]] = {
    "lt": operator.lt,
    "lte": operator.le,
    "gt": operator.gt,
    "gte": operator.ge,
}
REGEX_FLAGS = {"i": re.IGNORECASE, "m": re.MULTILINE, "s": re.DOTALL}
WIDE_ENCODINGS = {"wide": "utf-16-le", "utf16le": "utf-16-le", "utf16be": "utf-16-be", "utf16": "utf-16"}
STRING_MODIFIERS = {"contains", "startswith", "endswith", "windash", "base64", "base64offset", "cased"}
SUPPORTED_MODIFIERS = (
    STRING_MODIFIERS | set(WIDE_ENCODINGS) | set(COMPARISONS) | set(REGEX_FLAGS) | {"re", "all", "cidr", "exists"}
)
TYPE_MODIFIERS = {"re", "cidr", "exists", *COMPARISONS}
BASE64_OFFSET_STARTS = (0, 2, 3)
BASE64_OFFSET_ENDS = (None, -3, -2)


class Special(Enum):
    ANY = ".*"
    ONE = "."
    DASH = "[-/\u2013\u2014\u2015]"


Tokens = tuple[str | Special, ...]
ValueTest = Callable[[Any], bool]


def parse_tokens(text: str) -> Tokens:
    tokens: list[str | Special] = []
    position = 0
    while position < len(text):
        char = text[position]
        following = text[position + 1 : position + 2]
        if char == "\\" and following and following in "*?\\":
            tokens.append(following)
            position += 2
            continue
        tokens.append({"*": Special.ANY, "?": Special.ONE}.get(char, char))
        position += 1
    return tuple(tokens)


def _plain_text(tokens: Tokens, modifier: str) -> str:
    if any(isinstance(token, Special) for token in tokens):
        raise RuleError(f"the {modifier} modifier cannot encode a value that contains wildcards")
    return "".join(str(token) for token in tokens)


def _windash(tokens: Tokens) -> Tokens:
    result = list(tokens)
    for index, token in enumerate(tokens):
        previous = tokens[index - 1] if index else " "
        following = tokens[index + 1] if index + 1 < len(tokens) else " "
        starts_flag = not (isinstance(previous, str) and (previous.isalnum() or previous == "_"))
        names_flag = isinstance(following, str) and (following.isalnum() or following == "_")
        if token in ("-", "/") and starts_flag and names_flag:
            result[index] = Special.DASH
    return tuple(result)


def _base64_offsets(payload: bytes) -> list[str]:
    variants = []
    for offset in range(3):
        encoded = base64.b64encode(b" " * offset + payload).decode("ascii")
        variants.append(encoded[BASE64_OFFSET_STARTS[offset] : BASE64_OFFSET_ENDS[(len(payload) + offset) % 3]])
    return variants


def _transform(value: Tokens, modifiers: list[str]) -> list[Tokens]:
    variants: list[Tokens | bytes] = [value]
    for modifier in modifiers:
        changed: list[Tokens | bytes] = []
        for item in variants:
            if modifier in WIDE_ENCODINGS:
                if isinstance(item, bytes):
                    raise RuleError(f"the {modifier} modifier cannot follow another encoding")
                changed.append(_plain_text(item, modifier).encode(WIDE_ENCODINGS[modifier]))
            elif modifier in ("base64", "base64offset"):
                payload = item if isinstance(item, bytes) else _plain_text(item, modifier).encode("utf-8")
                encoded = (
                    [base64.b64encode(payload).decode("ascii")] if modifier == "base64" else _base64_offsets(payload)
                )
                changed.extend(tuple(text) for text in encoded)
            else:
                tokens = tuple(item.decode("latin-1")) if isinstance(item, bytes) else item
                changed.append(_position(tokens, modifier))
        variants = changed
    return [tuple(item.decode("latin-1")) if isinstance(item, bytes) else item for item in variants]


def _position(tokens: Tokens, modifier: str) -> Tokens:
    match modifier:
        case "contains":
            return (Special.ANY, *tokens, Special.ANY)
        case "startswith":
            return (*tokens, Special.ANY)
        case "endswith":
            return (Special.ANY, *tokens)
        case "windash":
            return _windash(tokens)
        case _:
            return tokens


def _compile_tokens(tokens: Tokens, cased: bool) -> re.Pattern[str]:
    pattern = "".join(token.value if isinstance(token, Special) else re.escape(token) for token in tokens)
    return re.compile(pattern, re.DOTALL | (0 if cased else re.IGNORECASE))


def _to_text(value: Any) -> str:
    if isinstance(value, dict | list):
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"), default=str)
    return str(value).lower() if isinstance(value, bool) else str(value)


def _string_test(value: Any, modifiers: list[str]) -> ValueTest:
    cased = "cased" in modifiers
    patterns = [_compile_tokens(tokens, cased) for tokens in _transform(parse_tokens(_to_text(value)), modifiers)]
    return lambda actual: any(pattern.fullmatch(_to_text(actual)) for pattern in patterns)


def _regex_test(value: Any, modifiers: list[str]) -> ValueTest:
    flags = 0
    for name, flag in REGEX_FLAGS.items():
        if name in modifiers:
            flags |= flag
    try:
        pattern = re.compile(_to_text(value), flags)
    except re.error as error:
        raise RuleError(f"invalid regular expression {value!r}: {error}") from error
    return lambda actual: pattern.search(_to_text(actual)) is not None


def _cidr_test(value: Any) -> ValueTest:
    try:
        network = ipaddress.ip_network(_to_text(value), strict=False)
    except ValueError as error:
        raise RuleError(f"invalid network for the cidr modifier: {value!r}") from error

    def test(actual: Any) -> bool:
        try:
            return ipaddress.ip_address(_to_text(actual)) in network
        except ValueError:
            return False

    return test


def _number_test(value: Any, modifier: str) -> ValueTest:
    try:
        expected = float(value)
    except (TypeError, ValueError) as error:
        raise RuleError(f"the {modifier} modifier needs a number, got {value!r}") from error

    def test(actual: Any) -> bool:
        try:
            return COMPARISONS[modifier](float(actual), expected)
        except (TypeError, ValueError):
            return False

    return test


def _is_empty(actual: Any) -> bool:
    return actual is None or actual == ""


def _value_test(value: Any, modifiers: list[str]) -> ValueTest:
    if value is None:
        if modifiers:
            raise RuleError(f"null cannot be combined with modifiers: {'|'.join(modifiers)}")
        return _is_empty
    if isinstance(value, dict | list):
        raise RuleError(f"nested value is not allowed here: {value!r}")
    if "exists" in modifiers:
        if not isinstance(value, bool):
            raise RuleError("the exists modifier needs true or false")
        return lambda actual: (actual is not None) == value
    if "re" in modifiers:
        test = _regex_test(value, modifiers)
    elif "cidr" in modifiers:
        test = _cidr_test(value)
    elif comparison := next((name for name in modifiers if name in COMPARISONS), None):
        test = _number_test(value, comparison)
    else:
        test = _string_test(value, modifiers)
    return lambda actual: actual is not None and test(actual)


def _check_modifiers(key: str, modifiers: list[str]) -> None:
    unknown = [name for name in modifiers if name not in SUPPORTED_MODIFIERS]
    if unknown:
        raise RuleError(
            f"unsupported modifier in {key!r}: {', '.join(unknown)}",
            f"Supported: {', '.join(sorted(SUPPORTED_MODIFIERS))}.",
        )
    kinds = [name for name in modifiers if name in TYPE_MODIFIERS]
    if len(kinds) > 1 or (kinds and STRING_MODIFIERS & set(modifiers)):
        raise RuleError(f"modifiers cannot be combined in {key!r}")
    if set(REGEX_FLAGS) & set(modifiers) and "re" not in modifiers:
        raise RuleError(f"regex flags need the re modifier in {key!r}")


def is_wrapper(event: TelemetryEvent) -> bool:
    return event.raw.get(HARNESS_KEY, {}).get("role") == WRAPPER_ROLE


def is_ingested(event: TelemetryEvent) -> bool:
    return event.raw.get(HARNESS_KEY, {}).get("source") == INGESTED_SOURCE


def describe_event(event: TelemetryEvent) -> str:
    if event.image or event.command_line or not is_ingested(event):
        return f"{event.image} | {event.command_line}"
    return f"{event.event_type} | user {event.user or 'unknown'}"


def event_fields(event: TelemetryEvent, name: str) -> list[Any]:
    attribute = FIELD_ALIASES.get(name.lower())
    mapped = getattr(event, attribute) if attribute else None
    if mapped is not None and not is_ingested(event):
        return [mapped]
    found = [
        item
        for value in read_path(event.raw, name)
        for item in (value if isinstance(value, list) else [value])
        if item is not None
    ]
    return found or [mapped]


def _leaf_values(value: Any) -> Iterator[str]:
    if isinstance(value, dict | list):
        for item in value.values() if isinstance(value, dict) else value:
            yield from _leaf_values(item)
    elif value is not None:
        yield _to_text(value)


def keyword_values(event: TelemetryEvent) -> Iterator[str]:
    for attribute in KEYWORD_FIELDS:
        value = getattr(event, attribute)
        if value is not None:
            yield _to_text(value)
    for key, value in event.raw.items():
        if key != HARNESS_KEY and key not in MARKER_FIELDS:
            yield from _leaf_values(value)


@dataclass(frozen=True)
class DetectionTest:
    label: str
    field: str | None
    tests: tuple[ValueTest, ...]
    require_all: bool
    expected: str

    def matches(self, event: TelemetryEvent) -> bool:
        values = list(keyword_values(event)) if self.field is None else event_fields(event, self.field)
        outcomes = (any(test(value) for value in values) for test in self.tests)
        return all(outcomes) if self.require_all else any(outcomes)

    def describe_failure(self, event: TelemetryEvent) -> str:
        if self.field is None:
            return f"no event field contains {self.expected}"
        actual = _describe_values(event_fields(event, self.field), False)
        return f"{self.label} wants {self.expected}, got {actual}"


@dataclass(frozen=True)
class Selection:
    alternatives: tuple[tuple[DetectionTest, ...], ...]

    def matches(self, event: TelemetryEvent) -> bool:
        return any(all(test.matches(event) for test in group) for group in self.alternatives)

    def failures(self, event: TelemetryEvent) -> list[str]:
        candidates = [
            [test.describe_failure(event) for test in group if not test.matches(event)] for group in self.alternatives
        ]
        return min(candidates, key=len)


def _show(value: Any) -> str:
    if not isinstance(value, str):
        return "nothing" if value is None else str(value)
    return f"'{value}'" if len(value) <= SHOWN_LENGTH else f"'{value[:SHOWN_LENGTH]}...'"


def _describe_values(values: list[Any], require_all: bool) -> str:
    shown = ", ".join(_show(value) for value in values[:4])
    suffix = f" and {len(values) - 4} more" if len(values) > 4 else ""
    prefix = "" if len(values) == 1 else ("all of " if require_all else "one of ")
    return f"{prefix}{shown}{suffix}"


def _build_test(key: str, value: Any) -> DetectionTest:
    name, *modifiers = key.split("|")
    is_keyword = not name
    _check_modifiers(key, modifiers)
    values = value if isinstance(value, list) else [value]
    if not values:
        raise RuleError(f"{key!r} has an empty value list")
    require_all = "all" in modifiers
    effective = [modifier for modifier in modifiers if modifier != "all"]
    if is_keyword and not effective:
        effective = ["contains"]
    tests = tuple(_value_test(item, effective) for item in values)
    return DetectionTest(
        label=key or "keywords",
        field=None if is_keyword else name,
        tests=tests,
        require_all=require_all,
        expected=_describe_values(values, require_all),
    )


def _build_selection(name: str, definition: Any) -> Selection:
    if isinstance(definition, dict):
        if not definition:
            raise RuleError(f"selection {name!r} is empty")
        return Selection((tuple(_build_test(str(key), value) for key, value in definition.items()),))
    if isinstance(definition, list):
        if not definition:
            raise RuleError(f"selection {name!r} is empty")
        groups: list[tuple[DetectionTest, ...]] = []
        for item in definition:
            if isinstance(item, dict | list):
                groups.extend(_build_selection(name, item).alternatives)
            else:
                groups.append((_build_test("", item),))
        return Selection(tuple(groups))
    if definition is None:
        raise RuleError(f"selection {name!r} is empty")
    return Selection(((_build_test("", definition),),))


Condition = Callable[[dict[str, bool]], bool]


class ConditionParser:
    def __init__(self, text: str, names: list[str]) -> None:
        if "|" in text:
            raise RuleError(
                f"aggregation conditions are not supported: {text!r}",
                "Test the base condition here, and test counting or correlation in your SIEM.",
            )
        self.text = text
        self.names = names
        self.tokens = re.findall(r"[()]|[^\s()]+", text)
        self.position = 0

    def parse(self) -> Condition:
        condition = self._or()
        if self.position != len(self.tokens):
            raise self._error(f"unexpected {self.tokens[self.position]!r}")
        return condition

    def _error(self, problem: str) -> RuleError:
        return RuleError(f"invalid condition {self.text!r}: {problem}", f"Defined: {', '.join(self.names)}.")

    def _peek(self, offset: int = 0) -> str:
        index = self.position + offset
        return self.tokens[index].lower() if index < len(self.tokens) else ""

    def _take(self) -> str:
        if self.position >= len(self.tokens):
            raise self._error("unexpected end")
        token = self.tokens[self.position]
        self.position += 1
        return token

    def _or(self) -> Condition:
        parts = [self._and()]
        while self._peek() == "or":
            self._take()
            parts.append(self._and())
        return lambda results: any(part(results) for part in parts)

    def _and(self) -> Condition:
        parts = [self._not()]
        while self._peek() == "and":
            self._take()
            parts.append(self._not())
        return lambda results: all(part(results) for part in parts)

    def _not(self) -> Condition:
        if self._peek() == "not":
            self._take()
            inner = self._not()
            return lambda results: not inner(results)
        return self._primary()

    def _primary(self) -> Condition:
        if self._peek(1) == "of":
            return self._quantified()
        token = self._take()
        if token == "(":
            inner = self._or()
            if self._take() != ")":
                raise self._error("missing closing parenthesis")
            return inner
        if token not in self.names:
            raise self._error(f"{token!r} is not a defined selection")
        return lambda results: results[token]

    def _quantified(self) -> Condition:
        quantifier = self._take().lower()
        self._take()
        pattern = self._take()
        selected = (
            [name for name in self.names if not name.startswith("_")]
            if pattern.lower() == "them"
            else [name for name in self.names if fnmatchcase(name, pattern)]
        )
        if not selected:
            raise self._error(f"{pattern!r} matches no selection")
        if quantifier == "all":
            return lambda results: all(results[name] for name in selected)
        if quantifier in ("1", "any"):
            return lambda results: any(results[name] for name in selected)
        raise self._error(f"unsupported quantifier {quantifier!r}, use '1 of' or 'all of'")


@dataclass(frozen=True)
class SigmaRule:
    title: str
    logsource: dict[str, Any]
    selections: dict[str, Selection]
    conditions: tuple[Condition, ...]

    @classmethod
    def parse(cls, text: str) -> SigmaRule:
        try:
            documents = [item for item in yaml.load_all(text, Loader=UniqueKeyLoader) if item is not None]
        except (yaml.YAMLError, TypeError) as error:
            raise RuleError(f"rule is not valid YAML: {error}") from error
        if len(documents) != 1:
            raise RuleError(f"expected one Sigma rule in the file, found {len(documents)}")
        return cls.from_dict(documents[0])

    @classmethod
    def from_dict(cls, document: Any) -> SigmaRule:
        if not isinstance(document, dict) or not isinstance(document.get("detection"), dict):
            raise RuleError("a Sigma rule needs a detection block")
        detection = dict(document["detection"])
        condition = detection.pop("condition", None)
        timeframe = detection.pop("timeframe", None)
        if timeframe is not None:
            raise RuleError("detection.timeframe is not supported: each event is evaluated on its own")
        if not condition:
            raise RuleError("detection.condition is missing")
        if not detection:
            raise RuleError("the detection block defines no selections")
        logsource = document.get("logsource") or {}
        if not isinstance(logsource, dict):
            raise RuleError("logsource must be a mapping")
        selections = {str(name): _build_selection(str(name), value) for name, value in detection.items()}
        names = list(selections)
        texts = condition if isinstance(condition, list) else [condition]
        return cls(
            title=str(document.get("title", "untitled rule")),
            logsource=logsource,
            selections=selections,
            conditions=tuple(ConditionParser(str(item), names).parse() for item in texts),
        )

    def applies_to(self, event: TelemetryEvent) -> bool:
        product = str(self.logsource.get("product", "")).lower()
        category = str(self.logsource.get("category", "")).lower()
        if product in OS_PRODUCTS and product != event.os.value:
            return False
        return not category or category == event.event_type

    def matches(self, event: TelemetryEvent) -> bool:
        if not self.applies_to(event):
            return False
        results = {name: selection.matches(event) for name, selection in self.selections.items()}
        return any(condition(results) for condition in self.conditions)

    def selection_results(self, event: TelemetryEvent) -> dict[str, bool]:
        return {name: selection.matches(event) for name, selection in self.selections.items()}

    def explain_miss(self, events: list[TelemetryEvent]) -> str:
        applicable = [event for event in events if self.applies_to(event)]
        if not applicable:
            seen = sorted({f"{event.os.value}/{event.event_type}" for event in events}) or ["none"]
            wanted = "/".join(str(self.logsource.get(key, "any")) for key in ("product", "category"))
            return f"No event fits the rule logsource {wanted}. Event types seen: {', '.join(seen)}."
        closest = max(
            applicable, key=lambda event: (sum(self.selection_results(event).values()), not is_wrapper(event))
        )
        results = self.selection_results(closest)
        lines = [f"Closest event: {describe_event(closest)}"]
        for name, matched in results.items():
            if matched:
                lines.append(f"  {name}: matched")
            else:
                lines.append(f"  {name}: no match ({'; '.join(self.selections[name].failures(closest))})")
        return "\n".join(lines)

    def explain_hit(self, event: TelemetryEvent) -> str:
        matched = [name for name, hit in self.selection_results(event).items() if hit]
        return f"Fired on: {describe_event(event)}\n  matched: {', '.join(matched) or 'none'}"


class SigmaVerifier(TelemetryVerifier):
    kind = TelemetryKind.local_sigma

    def __init__(self) -> None:
        self._cache: dict[str, SigmaRule] = {}

    def _rule(self, source: RuleSource) -> SigmaRule:
        if not source.is_sigma:
            raise RuleError(
                f"rule {source.title!r} is not Sigma YAML",
                "The local-sigma verifier only evaluates Sigma. Use a logscale profile for native queries.",
            )
        if source.text not in self._cache:
            self._cache[source.text] = SigmaRule.parse(source.text)
        return self._cache[source.text]

    def check_rule(self, rule: RuleSource) -> None:
        self._rule(rule)

    def evaluate(self, rule: RuleSource, events: list[TelemetryEvent], window: QueryWindow) -> Verdict:
        parsed = self._rule(rule)
        matched = [event for event in events if parsed.matches(event)]
        warnings = []
        if not any(parsed.applies_to(event) for event in events):
            warnings.append("No collected event fits the rule logsource, so this case does not exercise the rule.")
        explanation = (
            "\n".join(parsed.explain_hit(event) for event in itertools.islice(matched, 3))
            if matched
            else parsed.explain_miss(events)
        )
        return Verdict(bool(matched), matched, explanation, warnings)
