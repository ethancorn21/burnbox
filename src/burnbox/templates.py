from __future__ import annotations

import json
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError
from pydantic_core import PydanticSerializationError, to_jsonable_python

from burnbox.errors import ConfigError
from burnbox.normalize import SYSMON_CATEGORIES
from burnbox.paths import read_path, write_path

SPEC_KEYS = {"template", "overrides", "offset_seconds"}
MAX_OFFSET_SECONDS = 366 * 24 * 3600
GENERIC_EVENT_TYPE = "http_json"
GENERIC_TIME_FIELDS = ("@timestamp", "timestamp", "TimeGenerated", "time", "UtcTime")

TENANT_ID = "11111111-2222-3333-4444-555555555555"
USER_ID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
AZURE_CLI_APP_ID = "04b07795-8ddb-461a-bbee-02f9e1bf7b46"
GRAPH_RESOURCE_ID = "00000003-0000-0000-c000-000000000000"
BROWSER = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"
)

Payload = dict[str, Any]


def _entra_time(moment: datetime) -> str:
    return f"{moment:%Y-%m-%dT%H:%M:%S.%f}0Z"


def _okta_time(moment: datetime) -> str:
    return f"{moment:%Y-%m-%dT%H:%M:%S}.{moment.microsecond // 1000:03d}Z"


def _aws_time(moment: datetime) -> str:
    return f"{moment:%Y-%m-%dT%H:%M:%SZ}"


def _new_id() -> str:
    return str(uuid.uuid4())


def _entra_signin() -> Payload:
    return {
        "id": _new_id(),
        "createdDateTime": "",
        "category": "SignInLogs",
        "operationName": "Sign-in activity",
        "resultType": "0",
        "userDisplayName": "Alice Example",
        "userPrincipalName": "alice@corp.example",
        "userId": USER_ID,
        "userType": "member",
        "appId": AZURE_CLI_APP_ID,
        "appDisplayName": "Microsoft Azure CLI",
        "resourceDisplayName": "Microsoft Graph",
        "resourceId": GRAPH_RESOURCE_ID,
        "homeTenantId": TENANT_ID,
        "resourceTenantId": TENANT_ID,
        "crossTenantAccessType": "none",
        "ipAddress": "203.0.113.10",
        "autonomousSystemNumber": 64496,
        "clientAppUsed": "Mobile Apps and Desktop clients",
        "userAgent": BROWSER,
        "correlationId": _new_id(),
        "sessionId": _new_id(),
        "isInteractive": True,
        "signInEventTypes": ["interactiveUser"],
        "authenticationProtocol": "oAuth2",
        "originalTransferMethod": "none",
        "authenticationRequirement": "multiFactorAuthentication",
        "incomingTokenType": "none",
        "conditionalAccessStatus": "success",
        "appliedConditionalAccessPolicies": [],
        "tokenIssuerType": "AzureAD",
        "riskDetail": "none",
        "riskLevelAggregated": "none",
        "riskLevelDuringSignIn": "none",
        "riskState": "none",
        "riskEventTypes_v2": [],
        "status": {"errorCode": 0, "failureReason": "Other.", "additionalDetails": None},
        "deviceDetail": {
            "deviceId": "",
            "displayName": "",
            "operatingSystem": "Windows10",
            "browser": "Chrome 140.0.0",
            "isCompliant": False,
            "isManaged": False,
            "trustType": "",
        },
        "location": {
            "city": "Seattle",
            "state": "Washington",
            "countryOrRegion": "US",
            "geoCoordinates": {"altitude": None, "latitude": 47.6062, "longitude": -122.3321},
        },
    }


def _entra_audit() -> Payload:
    return {
        "id": f"Directory_{_new_id()}",
        "category": "RoleManagement",
        "correlationId": _new_id(),
        "result": "success",
        "resultReason": "",
        "activityDisplayName": "Add member to role",
        "activityDateTime": "",
        "loggedByService": "Core Directory",
        "operationType": "Assign",
        "initiatedBy": {
            "user": {
                "id": USER_ID,
                "displayName": "Alice Example",
                "userPrincipalName": "alice@corp.example",
                "ipAddress": "203.0.113.10",
            },
            "app": None,
        },
        "targetResources": [
            {
                "id": "ffffffff-0000-1111-2222-333333333333",
                "displayName": "Bob Example",
                "type": "User",
                "userPrincipalName": "bob@corp.example",
                "groupType": None,
                "modifiedProperties": [
                    {
                        "displayName": "Role.DisplayName",
                        "oldValue": None,
                        "newValue": '"Global Administrator"',
                    }
                ],
            }
        ],
        "additionalDetails": [{"key": "User-Agent", "value": BROWSER}],
    }


def _okta_geography() -> Payload:
    return {
        "city": "Seattle",
        "state": "Washington",
        "country": "United States",
        "postalCode": "98101",
        "geolocation": {"lat": 47.6062, "lon": -122.3321},
    }


def _okta_system() -> Payload:
    return {
        "uuid": _new_id(),
        "published": "",
        "eventType": "user.session.start",
        "version": "0",
        "severity": "INFO",
        "legacyEventType": "core.user_auth.login_success",
        "displayMessage": "User login to Okta",
        "actor": {
            "id": "00uexample00000001",
            "type": "User",
            "alternateId": "alice@corp.example",
            "displayName": "Alice Example",
            "detailEntry": None,
        },
        "client": {
            "userAgent": {"rawUserAgent": BROWSER, "os": "Windows 10", "browser": "CHROME"},
            "zone": "null",
            "device": "Computer",
            "id": None,
            "ipAddress": "203.0.113.10",
            "geographicalContext": _okta_geography(),
        },
        "device": None,
        "authenticationContext": {
            "authenticationProvider": None,
            "credentialProvider": None,
            "credentialType": None,
            "issuer": None,
            "interface": None,
            "authenticationStep": 0,
            "externalSessionId": f"idx{uuid.uuid4().hex[:20]}",
        },
        "outcome": {"result": "SUCCESS", "reason": None},
        "securityContext": {
            "asNumber": 64496,
            "asOrg": "example isp",
            "isp": "example isp",
            "domain": "isp.example",
            "isProxy": False,
        },
        "debugContext": {
            "debugData": {
                "requestId": uuid.uuid4().hex,
                "requestUri": "/idp/idx/identify",
                "url": "/idp/idx/identify?",
                "threatSuspected": "false",
            }
        },
        "transaction": {"type": "WEB", "id": uuid.uuid4().hex, "detail": {}},
        "request": {
            "ipChain": [
                {"ip": "203.0.113.10", "geographicalContext": _okta_geography(), "version": "V4", "source": None}
            ]
        },
        "target": [
            {
                "id": "0oaexample00000001",
                "type": "AppInstance",
                "alternateId": "Okta Dashboard",
                "displayName": "Okta Dashboard",
                "detailEntry": None,
            }
        ],
    }


def _aws_cloudtrail() -> Payload:
    return {
        "eventVersion": "1.11",
        "userIdentity": {
            "type": "IAMUser",
            "principalId": "burnbox-example-principal",
            "arn": "arn:aws:iam::123456789012:user/alice",
            "accountId": "123456789012",
            "accessKeyId": "burnbox-example-access-key",
            "userName": "alice",
        },
        "eventTime": "",
        "eventSource": "iam.amazonaws.com",
        "eventName": "AttachUserPolicy",
        "awsRegion": "us-east-1",
        "sourceIPAddress": "203.0.113.10",
        "userAgent": "aws-cli/2.31.0 md/awscrt#0.27.6 ua/2.1 os/linux#6.8.0 lang/python#3.13.7",
        "requestParameters": {
            "userName": "alice",
            "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess",
        },
        "responseElements": None,
        "requestID": _new_id(),
        "eventID": _new_id(),
        "readOnly": False,
        "eventType": "AwsApiCall",
        "managementEvent": True,
        "recipientAccountId": "123456789012",
        "eventCategory": "Management",
        "tlsDetails": {
            "tlsVersion": "TLSv1.3",
            "cipherSuite": "TLS_AES_128_GCM_SHA256",
            "clientProvidedHostHeader": "iam.amazonaws.com",
        },
    }


@dataclass(frozen=True)
class EventTemplate:
    name: str
    description: str
    build: Callable[[], Payload]
    time_field: str
    format_time: Callable[[datetime], str]
    signature: frozenset[str]
    user_fields: tuple[str, ...]


TEMPLATES = {
    template.name: template
    for template in (
        EventTemplate(
            name="entra.signin",
            description=(
                "Microsoft Entra ID sign-in: Microsoft Graph signIn fields plus category, operationName and resultType."
            ),
            build=_entra_signin,
            time_field="createdDateTime",
            format_time=_entra_time,
            signature=frozenset({"createdDateTime", "userPrincipalName", "appId"}),
            user_fields=("userPrincipalName",),
        ),
        EventTemplate(
            name="entra.audit",
            description="Microsoft Entra ID audit log: Microsoft Graph directoryAudit, a role assignment by default.",
            build=_entra_audit,
            time_field="activityDateTime",
            format_time=_entra_time,
            signature=frozenset({"activityDateTime", "activityDisplayName"}),
            user_fields=("initiatedBy.user.userPrincipalName", "initiatedBy.app.displayName"),
        ),
        EventTemplate(
            name="okta.system",
            description="Okta System Log event, a successful sign-in by default.",
            build=_okta_system,
            time_field="published",
            format_time=_okta_time,
            signature=frozenset({"published", "eventType", "actor"}),
            user_fields=("actor.alternateId",),
        ),
        EventTemplate(
            name="aws.cloudtrail",
            description="AWS CloudTrail management event, IAM AttachUserPolicy by default.",
            build=_aws_cloudtrail,
            time_field="eventTime",
            format_time=_aws_time,
            signature=frozenset({"eventTime", "eventSource", "eventName"}),
            user_fields=("userIdentity.userName", "userIdentity.arn"),
        ),
    )
}


class EventSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    template: str
    overrides: dict[str, Any] = Field(default_factory=dict)
    offset_seconds: float = Field(
        default=0.0, ge=-MAX_OFFSET_SECONDS, le=MAX_OFFSET_SECONDS, allow_inf_nan=False, strict=True
    )


@dataclass(frozen=True)
class RenderedEvent:
    payload: Payload
    timestamp: datetime
    event_type: str
    user: str | None = None


def list_templates() -> list[dict[str, Any]]:
    now = datetime.now(UTC)
    return [
        {
            "name": template.name,
            "description": template.description,
            "time_field": template.time_field,
            "example": _build(template, now),
        }
        for template in TEMPLATES.values()
    ]


def _build(template: EventTemplate, moment: datetime) -> Payload:
    return {**template.build(), template.time_field: template.format_time(moment)}


def is_template_spec(item: Mapping[str, Any]) -> bool:
    name = item.get("template")
    return set(item) <= SPEC_KEYS or (isinstance(name, str) and name in TEMPLATES)


def parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.strip())
        return (parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)).astimezone(UTC)
    except (ValueError, OverflowError):
        return None


def json_ready(value: Any) -> Any:
    try:
        plain = to_jsonable_python(value)
        json.dumps(plain, allow_nan=False)
    except (PydanticSerializationError, TypeError, ValueError) as error:
        raise ConfigError(f"event is not valid JSON: {error}") from error
    return plain


def _parse_spec(item: Payload) -> tuple[EventSpec, EventTemplate]:
    try:
        spec = EventSpec.model_validate(item)
    except ValidationError as error:
        problems = "; ".join(f"{'.'.join(map(str, part['loc']))}: {part['msg']}" for part in error.errors())
        raise ConfigError(
            f"invalid event template spec: {problems}", "Allowed keys: template, overrides, offset_seconds."
        ) from None
    template = TEMPLATES.get(spec.template)
    if template is None:
        raise ConfigError(f"unknown event template {spec.template!r}", f"Available: {', '.join(TEMPLATES)}.")
    return spec, template


def _user(payload: Payload, template: EventTemplate) -> str | None:
    found = (value for path in template.user_fields for value in read_path(payload, path))
    return next((str(value) for value in found if value), None)


def _render_template(item: Payload, base_time: datetime) -> RenderedEvent:
    spec, template = _parse_spec(item)
    moment = (base_time + timedelta(seconds=spec.offset_seconds)).astimezone(UTC)
    payload = _build(template, moment)
    for path, value in spec.overrides.items():
        write_path(payload, path, value)
    if template.time_field in spec.overrides:
        moment = parse_time(payload[template.time_field]) or moment
    return RenderedEvent(payload, moment, template.name, _user(payload, template))


def _generic_type(payload: Payload) -> str:
    named = payload.get("event_type")
    if isinstance(named, str) and named:
        return named
    event_id = payload.get("EventID")
    if isinstance(event_id, int) and event_id in SYSMON_CATEGORIES:
        return SYSMON_CATEGORIES[event_id]
    return "process_creation" if "CommandLine" in payload else GENERIC_EVENT_TYPE


def _describe_raw(payload: Payload, base_time: datetime) -> RenderedEvent:
    template = next((item for item in TEMPLATES.values() if item.signature <= set(payload)), None)
    time_fields = (template.time_field,) if template else GENERIC_TIME_FIELDS
    moment = next(filter(None, (parse_time(payload.get(name)) for name in time_fields)), base_time)
    if template:
        return RenderedEvent(payload, moment, template.name, _user(payload, template))
    user = payload.get("User") or payload.get("user")
    return RenderedEvent(payload, moment, _generic_type(payload), user if isinstance(user, str) else None)


def render_event_spec(
    spec: Mapping[str, Any], base_time: datetime, test_meta: Mapping[str, Any] | None = None
) -> RenderedEvent:
    if not isinstance(spec, Mapping):
        raise ConfigError(f"an event must be a JSON object, got {type(spec).__name__}")
    if not spec:
        raise ConfigError("an event must not be empty")
    item = json_ready(dict(spec))
    rendered = _render_template(item, base_time) if is_template_spec(item) else _describe_raw(item, base_time)
    for name, value in (test_meta or {}).items():
        rendered.payload.setdefault(name, value)
    return rendered
