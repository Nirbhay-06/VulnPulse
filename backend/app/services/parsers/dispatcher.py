"""Auto-detecting SBOM/lockfile parser dispatcher and safe file loader."""

from __future__ import annotations

import json
from pathlib import Path

from app.core.config import get_settings
from app.core.errors import PayloadTooLargeError
from app.services.parsers.cyclonedx import parse_cyclonedx_json
from app.services.parsers.go_mod import parse_go_mod
from app.services.parsers.models import ParsedComponent, ParserError
from app.services.parsers.npm_lock import parse_package_lock_json
from app.services.parsers.requirements import parse_requirements_txt
from app.services.parsers.spdx import parse_spdx_json

SUPPORTED_FILENAMES = {
    "package-lock.json",
    "requirements.txt",
    "go.mod",
}
ALLOWED_EXTENSIONS = {".json", ".txt", ".mod"}


def validate_upload_size(byte_length: int) -> None:
    """Enforce the configured maximum upload size (default 15 MB)."""
    settings = get_settings()
    if byte_length > settings.max_upload_bytes:
        raise PayloadTooLargeError(
            f"Uploaded file exceeds the {settings.max_upload_mb} MB limit."
        )


def parse_file_bytes(
    filename: str, content: bytes, source_hint: str | None = None
) -> tuple[str, list[ParsedComponent]]:
    """Detect format from filename/content and invoke the matching pure-Python parser.

    Returns (detected_format, components).
    """
    validate_upload_size(len(content))
    if not content.strip():
        raise ParserError("Uploaded file is empty.")

    safe_name = Path(filename).name
    lower_name = safe_name.lower()
    suffix = Path(lower_name).suffix
    source_file = source_hint or safe_name

    if suffix and suffix not in ALLOWED_EXTENSIONS and lower_name not in SUPPORTED_FILENAMES:
        raise ParserError(
            f"Unsupported file type '{safe_name}'. Supported: CycloneDX JSON, SPDX JSON, "
            "package-lock.json, requirements.txt, go.mod."
        )

    if lower_name == "go.mod" or suffix == ".mod":
        return "go_mod", parse_go_mod(content, source_file)

    if lower_name == "requirements.txt" or (suffix == ".txt" and "req" in lower_name):
        return "requirements_txt", parse_requirements_txt(content, source_file)

    if suffix == ".json" or content.lstrip().startswith(b"{"):
        try:
            doc = json.loads(content)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ParserError(f"Invalid JSON file '{safe_name}': {exc}") from exc
        if not isinstance(doc, dict):
            raise ParserError("Invalid JSON document: root must be an object.")

        if str(doc.get("bomFormat", "")).lower() == "cyclonedx":
            return "cyclonedx_json", parse_cyclonedx_json(content, source_file)
        if str(doc.get("spdxVersion", "")).startswith("SPDX-"):
            return "spdx_json", parse_spdx_json(content, source_file)
        if (
            lower_name == "package-lock.json"
            or "lockfileVersion" in doc
            or ("packages" in doc and isinstance(doc.get("packages"), dict))
        ):
            return "package_lock_json", parse_package_lock_json(content, source_file)
        raise ParserError(
            "Unrecognized JSON SBOM/lockfile format. Expected CycloneDX JSON, SPDX JSON, or package-lock.json."
        )

    if suffix == ".txt":
        return "requirements_txt", parse_requirements_txt(content, source_file)

    raise ParserError(f"Could not detect supported SBOM/lockfile format for '{safe_name}'.")


def parse_local_path(target_path: str | Path) -> tuple[str, list[ParsedComponent]]:
    """Parse a validated file or directory inside SCAN_ALLOWED_ROOT.

    Callers MUST validate target_path using `resolve_safe_scan_path` first.
    """
    path = Path(target_path)
    if path.is_file():
        data = path.read_bytes()
        return parse_file_bytes(path.name, data, source_hint=path.name)

    if not path.is_dir():
        raise ParserError("Target path is neither a regular file nor a directory.")

    all_components: list[ParsedComponent] = []
    formats_used: list[str] = []
    skip_dirs = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build"}

    for candidate in sorted(path.rglob("*")):
        if not candidate.is_file():
            continue
        if any(part in skip_dirs for part in candidate.parts):
            continue
        lower = candidate.name.lower()
        is_candidate = (
            lower in SUPPORTED_FILENAMES
            or lower.endswith(".cdx.json")
            or lower.endswith(".spdx.json")
            or lower.endswith(".sbom.json")
            or (lower.startswith("requirements") and lower.endswith(".txt"))
        )
        if not is_candidate:
            continue
        try:
            raw = candidate.read_bytes()
            if len(raw) > get_settings().max_upload_bytes:
                continue
            rel = str(candidate.relative_to(path))
            fmt, comps = parse_file_bytes(candidate.name, raw, source_hint=rel)
            if fmt not in formats_used:
                formats_used.append(fmt)
            all_components.extend(comps)
        except (ParserError, PayloadTooLargeError, OSError):
            continue

    seen: set[tuple[str, str, str]] = set()
    deduped: list[ParsedComponent] = []
    for comp in all_components:
        key = (comp.ecosystem.lower(), comp.name.lower(), comp.version)
        if key not in seen:
            seen.add(key)
            deduped.append(comp)

    return ",".join(formats_used) or "directory", deduped
