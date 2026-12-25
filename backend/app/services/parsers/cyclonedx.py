"""Pure-Python CycloneDX JSON SBOM parser."""

from __future__ import annotations

import json
from typing import Any

from app.services.parsers.models import ParsedComponent, ParserError, ecosystem_from_purl


def _flatten_components(items: list[Any], out: list[ParsedComponent], source_file: str) -> None:
    for comp in items:
        if not isinstance(comp, dict):
            continue
        name = str(comp.get("name", "")).strip()
        version = str(comp.get("version", "")).strip()
        purl = str(comp.get("purl", "")).strip() or None
        group = str(comp.get("group", "")).strip()
        if group and name and "/" not in name and not name.startswith("@"):
            full_name = f"{group}/{name}"
        else:
            full_name = name

        if full_name:
            eco = ecosystem_from_purl(purl)
            if eco == "generic" and comp.get("type") == "library" and group:
                eco = "Maven"
            out.append(
                ParsedComponent(
                    ecosystem=eco,
                    name=full_name,
                    version=version,
                    purl=purl,
                    source_file=source_file,
                )
            )
        nested = comp.get("components")
        if isinstance(nested, list):
            _flatten_components(nested, out, source_file)


def parse_cyclonedx_json(content: str | bytes, source_file: str = "bom.cdx.json") -> list[ParsedComponent]:
    """Parse a CycloneDX JSON document into deduplicated ParsedComponent entries."""
    try:
        data = json.loads(content)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ParserError(f"Malformed CycloneDX JSON: {exc}") from exc

    if not isinstance(data, dict) or str(data.get("bomFormat", "")).lower() != "cyclonedx":
        raise ParserError("Invalid CycloneDX JSON: missing bomFormat='CycloneDX'.")

    raw_components = data.get("components")
    if raw_components is None:
        return []
    if not isinstance(raw_components, list):
        raise ParserError("Invalid CycloneDX JSON: 'components' must be a list.")

    collected: list[ParsedComponent] = []
    _flatten_components(raw_components, collected, source_file)

    seen: set[tuple[str, str, str]] = set()
    unique: list[ParsedComponent] = []
    for comp in collected:
        key = (comp.ecosystem.lower(), comp.name.lower(), comp.version)
        if key not in seen:
            seen.add(key)
            unique.append(comp)
    return unique
