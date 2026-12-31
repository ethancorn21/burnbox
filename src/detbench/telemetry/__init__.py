from __future__ import annotations

from collections.abc import Mapping

from detbench.errors import ConfigError
from detbench.falcon import FalconClient
from detbench.httpclient import HttpTransport, urllib_transport
from detbench.models import TelemetryConfig, TelemetryKind
from detbench.telemetry.base import QueryWindow, RuleSource, TelemetryVerifier, Verdict
from detbench.telemetry.logscale import LogScaleVerifier
from detbench.telemetry.siem_stubs import SentinelVerifier, SplunkVerifier
from detbench.telemetry.sigma import SigmaRule, SigmaVerifier

DEFAULT_REPOSITORY = "search-all"


def build_verifier(
    config: TelemetryConfig, env: Mapping[str, str], transport: HttpTransport = urllib_transport
) -> TelemetryVerifier:
    timing = {"ingest_timeout": config.ingest_timeout_seconds, "poll_interval": config.poll_interval_seconds}
    match config.kind:
        case TelemetryKind.local_sigma:
            return SigmaVerifier()
        case TelemetryKind.splunk:
            return SplunkVerifier(index=config.repo_or_index or "main", **timing)
        case TelemetryKind.sentinel:
            return SentinelVerifier(**timing)
    url = env.get(config.endpoint_env, "")
    if not url:
        raise ConfigError(f"{config.endpoint_env} is not set", "Add it to .env or your shell environment.")
    token = env.get(config.token_env, "") or _falcon_token(env, transport)
    if not token:
        raise ConfigError(
            f"{config.token_env} is not set",
            "Set it, or set FALCON_CLIENT_ID and FALCON_CLIENT_SECRET to use a Falcon API token.",
        )
    repository = config.repo_or_index or env.get("LOGSCALE_REPO") or DEFAULT_REPOSITORY
    return LogScaleVerifier(url, repository, token, transport, **timing)


def _falcon_token(env: Mapping[str, str], transport: HttpTransport) -> str:
    client = FalconClient.from_env(env, transport)
    return client.token() if client else ""


__all__ = [
    "LogScaleVerifier",
    "QueryWindow",
    "RuleSource",
    "SentinelVerifier",
    "SigmaRule",
    "SigmaVerifier",
    "SplunkVerifier",
    "TelemetryVerifier",
    "Verdict",
    "build_verifier",
]
