"""Pure-Python SPDX JSON SBOM parser."""

from __future__ import annotations

import json

from app.services.parsers.models import ParsedComponent, ParserError, ecosystem_from_purl


def parse_spdx_json(content: str | bytes, source_file: str = "bom.spdx.json") -> list[ParsedComponent]:
    """Parse an SPDX 2.x JSON document into deduplicated ParsedComponent entries."""
    try:
        data = json.loads(content)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ParserError(f"Malformed SPDX JSON: {exc}") from exc

    if not isinstance(data, dict) or not str(data.get("spdxVersion", "")).startswith("SPDX-"):
        raise ParserError("Invalid SPDX JSON: missing valid 'spdxVersion' field.")

    packages = data.get("packages")
    if packages is None:
        return []
    if not isinstance(packages, list):
        raise ParserError("Invalid SPDX JSON: 'packages' must be a list.")

    unique: list[ParsedComponent] = []
    seen: set[tuple[str, str, str]] = set()

    for pkg in packages:
        if not isinstance(pkg, dict):
            continue
        name = str(pkg.get("name", "")).strip()
        if not name:
            continue
        version = str(pkg.get("versionInfo", "")).strip()
        purl: str | None = None
        for ref in pkg.get("externalRefs") or []:
            if isinstance(ref, dict) and ref.get("referenceType") == "purl":
                candidate = str(ref.get("referenceLocator", "")).strip()
                if candidate.startswith("pkg:"):
                    purl = candidate
                    break

        eco = ecosystem_from_purl(purl)
        key = (eco.lower(), name.lower(), version)
        if key in seen:
            continue
        seen.add(key)
        unique.append(
            ParsedComponent(
                ecosystem=eco,
                name=name,
                version=version,
                purl=purl,
                source_file=source_file,
            )
        )

    return unique
