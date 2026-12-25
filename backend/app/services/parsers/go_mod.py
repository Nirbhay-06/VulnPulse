"""Pure-Python Go go.mod parser."""

from __future__ import annotations

import re

from app.services.parsers.models import ParsedComponent, ParserError

_SINGLE_REQ_RE = re.compile(r"^require\s+([^\s]+)\s+([^\s]+)")
_BLOCK_REQ_RE = re.compile(r"^([^\s]+)\s+([^\s]+)")


def parse_go_mod(content: str | bytes, source_file: str = "go.mod") -> list[ParsedComponent]:
    """Parse a Go go.mod file into deduplicated Go ParsedComponent entries."""
    try:
        text = content.decode("utf-8") if isinstance(content, bytes) else content
    except UnicodeDecodeError as exc:
        raise ParserError(f"Malformed go.mod encoding: {exc}") from exc

    if "\x00" in text:
        raise ParserError("Malformed go.mod: binary/NUL bytes detected.")

    if "module " not in text and "require" not in text:
        raise ParserError("Invalid go.mod: missing module or require directive.")

    in_require_block = False
    seen: set[tuple[str, str]] = set()
    results: list[ParsedComponent] = []

    for raw_line in text.splitlines():
        line = raw_line.split("//", 1)[0].strip()
        if not line:
            continue
        if in_require_block:
            if line == ")":
                in_require_block = False
                continue
            match = _BLOCK_REQ_RE.match(line)
            if not match:
                continue
            mod_name, version = match.group(1), match.group(2)
        elif re.match(r"^require\s*\(", line):
            in_require_block = True
            continue
        else:
            match = _SINGLE_REQ_RE.match(line)
            if not match:
                continue
            mod_name, version = match.group(1), match.group(2)

        version = version.strip()
        # Strip leading "v" only in display? Keep exact Go version (OSV Go ecosystem expects vX.Y.Z or X.Y.Z)
        clean_ver = version.lstrip("v") if version.startswith("v") else version
        purl = f"pkg:golang/{mod_name}@{version}"
        key = (mod_name.lower(), clean_ver)
        if key in seen:
            continue
        seen.add(key)
        results.append(
            ParsedComponent(
                ecosystem="Go",
                name=mod_name,
                version=clean_ver,
                purl=purl,
                source_file=source_file,
            )
        )

    return results
