"""Pure-Python Python requirements.txt parser."""

from __future__ import annotations

import re

from app.services.parsers.models import ParsedComponent, ParserError

# Matches e.g. requests==2.31.0, django[argon2]>=4.2,<5.0, Flask~=3.0 ; python_version >= "3.11"
_REQ_RE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)"  # package name
    r"(?:\s*\[[^\]]*\])?"  # optional extras
    r"(?:\s*(===|==|~=|>=|<=|!=|>|<)\s*([A-Za-z0-9.*+!_-]+))?"  # primary version specifier
)


def parse_requirements_txt(
    content: str | bytes, source_file: str = "requirements.txt"
) -> list[ParsedComponent]:
    """Parse pip requirements.txt into deduplicated PyPI ParsedComponent entries."""
    try:
        text = content.decode("utf-8") if isinstance(content, bytes) else content
    except UnicodeDecodeError as exc:
        raise ParserError(f"Malformed requirements.txt encoding: {exc}") from exc

    if "\x00" in text:
        raise ParserError("Malformed requirements.txt: binary/NUL bytes detected.")

    seen: set[tuple[str, str]] = set()
    results: list[ParsedComponent] = []
    line_joined = text.replace("\\\n", " ").replace("\\\r\n", " ")

    for raw_line in line_joined.splitlines():
        # Strip inline comments and environment markers
        line = raw_line.split("#", 1)[0].split(";", 1)[0].strip()
        if not line:
            continue
        # Safely skip pip options (-r, -c, -e, --index-url, --hash, etc.) and VCS URLs
        if line.startswith("-") or "://" in line or line.startswith("."):
            continue
        # Strip trailing --hash=... tokens if present inline
        line = re.sub(r"\s+--\S+", "", line).strip()

        match = _REQ_RE.match(line)
        if not match:
            continue
        name = match.group(1).strip()
        version = (match.group(3) or "").strip()
        normalized = re.sub(r"[-_.]+", "-", name).lower()
        purl = f"pkg:pypi/{normalized}@{version}" if version else f"pkg:pypi/{normalized}"
        key = (normalized, version)
        if key in seen:
            continue
        seen.add(key)
        results.append(
            ParsedComponent(
                ecosystem="PyPI",
                name=name,
                version=version,
                purl=purl,
                source_file=source_file,
            )
        )

    return results
