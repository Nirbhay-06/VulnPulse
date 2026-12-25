"""Bounded retry/backoff helper for async external threat-intel HTTP calls."""

from __future__ import annotations

import asyncio
from typing import Any

import httpx

RETRYABLE_STATUS_CODES = frozenset({429, 500, 502, 503, 504})


async def request_with_retry(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    *,
    max_retries: int = 3,
    base_delay: float = 0.5,
    **kwargs: Any,
) -> httpx.Response:
    """Execute an HTTP request with bounded exponential backoff on transient failures."""
    last_exc: Exception | None = None
    attempts = max(1, max_retries)

    for attempt in range(attempts):
        try:
            response = await client.request(method, url, **kwargs)
            if response.status_code in RETRYABLE_STATUS_CODES and attempt < attempts - 1:
                await asyncio.sleep(base_delay * (2**attempt))
                continue
            response.raise_for_status()
            return response
        except httpx.HTTPStatusError as exc:
            last_exc = exc
            if exc.response.status_code not in RETRYABLE_STATUS_CODES or attempt == attempts - 1:
                raise
            await asyncio.sleep(base_delay * (2**attempt))
        except (httpx.TimeoutException, httpx.RequestError) as exc:
            last_exc = exc
            if attempt == attempts - 1:
                raise
            await asyncio.sleep(base_delay * (2**attempt))

    if last_exc is not None:
        raise last_exc
    raise RuntimeError("HTTP request failed without exception.")
