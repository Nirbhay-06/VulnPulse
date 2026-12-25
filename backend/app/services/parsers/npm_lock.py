"""Pure-Python npm package-lock.json (v1, v2, v3) parser."""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import quote

from app.services.parsers.models import ParsedComponent, ParserError


def _npm_purl(name: str, version: str) -> str:
    if name.startswith("@") and "/" in name:
        scope, pkg = name.split("/", 1)
        encoded = f"{quote(scope, safe='')}/{quote(pkg, safe='')}"
    else:
        encoded = quote(name, safe="")
    return f"pkg:npm/{encoded}@{version}" if version else f"pkg:npm/{encoded}"


def _extract_name_from_package_path(pkg_path: str) -> str:
    marker = "node_modules/"
    if marker not in pkg_path:
        return pkg_path
    return pkg_path.rsplit(marker, 1)[-1].strip()


def _walk_v1_deps(deps: dict[str, Any], out: list[ParsedComponent], source_file: str) -> None:
    for name, info in deps.items():
        if not isinstance(info, dict):
            continue
        version = str(info.get("version", "")).strip()
        if name and version:
            out.append(
                ParsedComponent(
                    ecosystem="npm",
                    name=name,
                    version=version,
                    purl=_npm_purl(name, version),
                    source_file=source_file,
                )
            )
        nested = info.get("dependencies")
        if isinstance(nested, dict):
            _walk_v1_deps(nested, out, source_file)


def parse_package_lock_json(
    content: str | bytes, source_file: str = "package-lock.json"
) -> list[ParsedComponent]:
    """Parse npm package-lock.json v1, v2, or v3 into deduplicated components."""
    try:
        data = json.loads(content)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ParserError(f"Malformed package-lock.json: {exc}") from exc

    if not isinstance(data, dict):
        raise ParserError("Invalid package-lock.json: root must be a JSON object.")

    lock_version = data.get("lockfileVersion")
    packages = data.get("packages")
    dependencies = data.get("dependencies")

    if lock_version is None and packages is None and dependencies is None:
        raise ParserError("Invalid package-lock.json: missing lockfileVersion/packages/dependencies.")

    collected: list[ParsedComponent] = []
    if isinstance(packages, dict):
        for pkg_path, info in packages.items():
            if not pkg_path or not isinstance(info, dict):
                continue
            if info.get("link") is True:
                continue
            name = str(info.get("name") or _extract_name_from_package_path(pkg_path)).strip()
            version = str(info.get("version", "")).strip()
            if name and version:
                collected.append(
                    ParsedComponent(
                        ecosystem="npm",
                        name=name,
                        version=version,
                        purl=_npm_purl(name, version),
                        source_file=source_file,
                    )
                )
    elif isinstance(dependencies, dict):
        _walk_v1_deps(dependencies, collected, source_file)

    seen: set[tuple[str, str]] = set()
    unique: list[ParsedComponent] = []
    for comp in collected:
        key = (comp.name.lower(), comp.version)
        if key not in seen:
            seen.add(key)
            unique.append(comp)
    return unique
