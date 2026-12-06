"""A small, polite HTTP helper built on the standard library.

Features: per-host rate limiting, retries with back-off, an identifying
User-Agent and an optional on-disk cache so repeated runs do not hammer
public services.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any


class FetchError(Exception):
    """Raised when a request fails. ``status`` holds the HTTP status if known."""

    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


_last_request: dict[str, float] = {}


def user_agent() -> str:
    """Identify the tool and, if configured, a contact address."""
    contact = os.environ.get("OPENLENS_CONTACT", "unset")
    return f"openlens/0.1 (OSINT portfolio project; contact={contact})"


def fetch_json(
    url: str,
    *,
    timeout: float = 30,
    retries: int = 2,
    min_interval: float = 1.0,
    cache_dir: str | os.PathLike[str] | None = None,
    ttl: int = 3600,
    headers: dict[str, str] | None = None,
) -> Any:
    """GET ``url`` and decode the JSON body."""
    cache_file: Path | None = None
    if cache_dir:
        Path(cache_dir).mkdir(parents=True, exist_ok=True)
        key = hashlib.sha256(url.encode()).hexdigest()
        cache_file = Path(cache_dir) / f"{key}.json"
        if cache_file.exists() and time.time() - cache_file.stat().st_mtime < ttl:
            return json.loads(cache_file.read_text(encoding="utf-8"))

    host = urllib.parse.urlparse(url).netloc
    req_headers = {"User-Agent": user_agent(), "Accept": "application/json"}
    req_headers.update(headers or {})

    for attempt in range(retries + 1):
        wait = min_interval - (time.monotonic() - _last_request.get(host, 0.0))
        if wait > 0:
            time.sleep(wait)
        _last_request[host] = time.monotonic()
        try:
            request = urllib.request.Request(url, headers=req_headers)
            with urllib.request.urlopen(request, timeout=timeout) as response:
                data = json.loads(response.read().decode("utf-8"))
            if cache_file is not None:
                cache_file.write_text(json.dumps(data), encoding="utf-8")
            return data
        except urllib.error.HTTPError as exc:
            if exc.code in (429, 500, 502, 503, 504) and attempt < retries:
                time.sleep(2**attempt)
                continue
            raise FetchError(f"HTTP {exc.code} for {url}", status=exc.code) from exc
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            if attempt < retries:
                time.sleep(2**attempt)
                continue
            raise FetchError(f"request failed for {url}: {exc}") from exc

    raise FetchError(f"request failed for {url}")  # pragma: no cover
