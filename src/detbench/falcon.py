from __future__ import annotations

from collections.abc import Mapping
from typing import Any
from urllib.parse import urlencode

from detbench.errors import SensorError
from detbench.httpclient import HttpResponse, HttpTransport, urllib_transport

DEFAULT_BASE_URL = "https://api.crowdstrike.com"
TAG_PREFIX = "FalconGroupingTags/"


class FalconClient:
    def __init__(
        self,
        client_id: str,
        client_secret: str,
        base_url: str = DEFAULT_BASE_URL,
        transport: HttpTransport = urllib_transport,
    ) -> None:
        if not base_url.startswith("https://"):
            raise SensorError("FALCON_BASE_URL must start with https://")
        self.client_id = client_id
        self.client_secret = client_secret
        self.base_url = base_url.rstrip("/")
        self.transport = transport
        self._token = ""

    @classmethod
    def from_env(cls, env: Mapping[str, str], transport: HttpTransport = urllib_transport) -> FalconClient | None:
        client_id = env.get("FALCON_CLIENT_ID", "")
        client_secret = env.get("FALCON_CLIENT_SECRET", "")
        if not client_id or not client_secret:
            return None
        return cls(client_id, client_secret, env.get("FALCON_BASE_URL") or DEFAULT_BASE_URL, transport)

    def token(self) -> str:
        if not self._token:
            response = self.transport(
                "POST",
                f"{self.base_url}/oauth2/token",
                form={"client_id": self.client_id, "client_secret": self.client_secret},
            )
            if response.status not in (200, 201):
                raise SensorError(
                    f"Falcon OAuth2 login failed (HTTP {response.status})",
                    "Check FALCON_CLIENT_ID, FALCON_CLIENT_SECRET and FALCON_BASE_URL for your cloud.",
                )
            self._token = str(response.json().get("access_token", ""))
            if not self._token:
                raise SensorError("Falcon OAuth2 login returned no access token")
        return self._token

    def _call(self, method: str, path: str, query: dict[str, str], body: Any = None) -> dict[str, Any]:
        response: HttpResponse = self.transport(
            method,
            f"{self.base_url}{path}?{urlencode(query)}",
            headers={"Authorization": f"Bearer {self.token()}"},
            json_body=body,
        )
        if response.status == 403:
            raise SensorError("Falcon API refused the call (HTTP 403)", "Give the API client Hosts read and write.")
        payload = response.json() if response.text else {}
        if not 200 <= response.status < 300 or payload.get("errors"):
            raise SensorError(f"Falcon API error (HTTP {response.status}): {response.text[:300]}")
        return payload

    def find_host_ids(self, hostname: str, tag: str) -> list[str]:
        if "'" in hostname or not hostname:
            raise SensorError(f"unsafe hostname for a Falcon filter: {hostname!r}")
        query = {"filter": f"hostname:'{hostname}'+tags:'{TAG_PREFIX}{tag}'", "limit": "10"}
        return list(self._call("GET", "/devices/queries/devices/v1", query).get("resources") or [])

    def host_tags(self, host_id: str) -> list[str]:
        resources = self._call("GET", "/devices/entities/devices/v2", {"ids": host_id}).get("resources") or []
        return list(resources[0].get("tags") or []) if resources else []

    def hide_host(self, host_id: str) -> None:
        self._call("POST", "/devices/entities/devices-actions/v2", {"action_name": "hide_host"}, {"ids": [host_id]})
