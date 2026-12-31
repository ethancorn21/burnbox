from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from http.client import HTTPException
from typing import Any, Protocol
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener

from burnbox.errors import BurnboxError

REQUEST_TIMEOUT_SECONDS = 30.0


@dataclass(frozen=True)
class HttpResponse:
    status: int
    text: str = ""

    def json(self) -> Any:
        try:
            return json.loads(self.text or "{}")
        except ValueError as error:
            raise BurnboxError(f"expected JSON but got: {self.text[:200]}") from error


class HttpTransport(Protocol):
    def __call__(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        json_body: Any = None,
        form: Mapping[str, str] | None = None,
        timeout: float = REQUEST_TIMEOUT_SECONDS,
    ) -> HttpResponse: ...


class RefuseRedirects(HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


def urllib_transport(
    method: str,
    url: str,
    *,
    headers: Mapping[str, str] | None = None,
    json_body: Any = None,
    form: Mapping[str, str] | None = None,
    timeout: float = REQUEST_TIMEOUT_SECONDS,
) -> HttpResponse:
    prepared = {"Accept": "application/json", **(headers or {})}
    data = None
    if json_body is not None:
        data = json.dumps(json_body).encode("utf-8")
        prepared["Content-Type"] = "application/json"
    elif form is not None:
        data = urlencode(form).encode("ascii")
        prepared["Content-Type"] = "application/x-www-form-urlencoded"
    request = Request(url, data=data, headers=prepared, method=method)
    try:
        with build_opener(RefuseRedirects).open(request, timeout=timeout) as response:
            return HttpResponse(response.status, response.read().decode("utf-8", "replace"))
    except HTTPError as error:
        return HttpResponse(error.code, error.read().decode("utf-8", "replace"))
    except (OSError, HTTPException) as error:
        reason = getattr(error, "reason", error)
        raise BurnboxError(f"cannot reach {request.host}: {reason}") from error
