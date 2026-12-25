"""Common data structures for SBOM and lockfile parsers."""

from __future__ import annotations

from dataclasses import dataclass


class ParserError(ValueError):
    """Raised when an SBOM or lockfile cannot be parsed."""


@dataclass(frozen=True)
class ParsedComponent:
    ecosystem: str
    name: str
    version: str
    purl: str | None = None
    source_file: str = ""


def ecosystem_from_purl(purl: str | None) -> str:
    """Map a Package URL (pkg:<type>/...) to an OSV ecosystem name."""
    if not purl or not purl.startswith("pkg:"):
        return "generic"
    purl_type = purl.removeprefix("pkg:").split("/", 1)[0].split("@", 1)[0].lower()
    mapping = {
        "pypi": "PyPI",
        "npm": "npm",
        "golang": "Go",
        "maven": "Maven",
        "cargo": "crates.io",
        "nuget": "NuGet",
        "gem": "RubyGems",
        "composer": "Packagist",
        "deb": "Debian",
        "apk": "Alpine",
        "rpm": "Rocky Linux",
        "hex": "Hex",
        "pub": "Pub",
    }
    return mapping.get(purl_type, purl_type or "generic")
