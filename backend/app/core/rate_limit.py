"""Rate limiting configuration using slowapi."""

from __future__ import annotations

from slowapi import Limiter
from slowapi.util import get_remote_address

from app.core.config import get_settings


def _rate_limit_key(request) -> str:  # type: ignore[no-untyped-def]
    return get_remote_address(request)


settings = get_settings()
limiter = Limiter(
    key_func=_rate_limit_key,
    default_limits=[settings.rate_limit_default],
    headers_enabled=False,
)
