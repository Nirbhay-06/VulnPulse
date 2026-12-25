"""Optional CLI scanner detection and safe subprocess wrappers (shell=False)."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from app.core.config import get_settings
from app.core.logging import get_logger
from app.services.parsers.cyclonedx import parse_cyclonedx_json
from app.services.parsers.models import ParsedComponent, ParserError

logger = get_logger("vulnpulse.services.scanners")

CLI_TOOLS = ("syft", "trivy", "osv-scanner")
_IMAGE_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,254}$")


@dataclass(frozen=True)
class ScannerAvailability:
    name: str
    available: bool
    path: str | None
    version: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "available": self.available,
            "path": self.path,
            "version": self.version,
        }


_detected_scanners: dict[str, ScannerAvailability] = {}


def _probe_version(binary_path: str, tool_name: str) -> str | None:
    try:
        args = [binary_path, "--version"] if tool_name != "syft" else [binary_path, "version"]
        res = subprocess.run(
            args,
            shell=False,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        output = (res.stdout or res.stderr or "").strip().splitlines()
        return output[0][:120] if output else None
    except Exception:
        return None


def detect_cli_scanners(refresh: bool = False) -> dict[str, ScannerAvailability]:
    """Probe PATH for optional external scanners using shutil.which()."""
    global _detected_scanners
    if _detected_scanners and not refresh:
        return _detected_scanners

    result: dict[str, ScannerAvailability] = {}
    for tool in CLI_TOOLS:
        resolved = shutil.which(tool)
        if resolved:
            result[tool] = ScannerAvailability(
                name=tool,
                available=True,
                path=resolved,
                version=_probe_version(resolved, tool),
            )
        else:
            result[tool] = ScannerAvailability(name=tool, available=False, path=None, version=None)

    _detected_scanners = result
    logger.info(
        "CLI scanner detection complete",
        extra={"extra_fields": {k: v.available for k, v in result.items()}},
    )
    return result


def validate_docker_image_ref(image_ref: str) -> str:
    """Validate Docker image reference strictly to avoid argument injection."""
    ref = image_ref.strip()
    if not ref or ref.startswith("-") or not _IMAGE_REF_RE.fullmatch(ref):
        raise ValueError(
            "Invalid Docker image reference. Must match registry/repo:tag without shell characters."
        )
    return ref


def run_syft_docker_scan(image_ref: str) -> list[ParsedComponent]:
    """Generate a CycloneDX SBOM for a Docker image using syft (if installed)."""
    scanners = detect_cli_scanners()
    syft = scanners.get("syft")
    if not syft or not syft.available or not syft.path:
        raise RuntimeError(
            "Optional scanner 'syft' is not installed on this host. "
            "Install syft or upload a CycloneDX/SPDX SBOM JSON file instead."
        )

    safe_ref = validate_docker_image_ref(image_ref)
    settings = get_settings()
    cmd = [syft.path, safe_ref, "-o", "cyclonedx-json", "--quiet"]
    res = subprocess.run(
        cmd,
        shell=False,
        capture_output=True,
        text=True,
        timeout=settings.cli_scan_timeout_seconds,
        check=False,
    )
    if res.returncode != 0:
        err = (res.stderr or res.stdout or "syft failed").strip()[:400]
        raise RuntimeError(f"syft exited with code {res.returncode}: {err}")
    return parse_cyclonedx_json(res.stdout, source_file=f"docker:{safe_ref}")


def run_trivy_sbom_scan(image_ref: str) -> list[ParsedComponent]:
    """Generate a CycloneDX SBOM for a Docker image using trivy (if installed)."""
    scanners = detect_cli_scanners()
    trivy = scanners.get("trivy")
    if not trivy or not trivy.available or not trivy.path:
        raise RuntimeError(
            "Optional scanner 'trivy' is not installed on this host. "
            "Install trivy or upload a CycloneDX/SPDX SBOM JSON file instead."
        )

    safe_ref = validate_docker_image_ref(image_ref)
    settings = get_settings()
    cmd = [trivy.path, "image", "--format", "cyclonedx", "--quiet", safe_ref]
    res = subprocess.run(
        cmd,
        shell=False,
        capture_output=True,
        text=True,
        timeout=settings.cli_scan_timeout_seconds,
        check=False,
    )
    if res.returncode != 0:
        err = (res.stderr or res.stdout or "trivy failed").strip()[:400]
        raise RuntimeError(f"trivy exited with code {res.returncode}: {err}")
    return parse_cyclonedx_json(res.stdout, source_file=f"docker:{safe_ref}")


def run_osv_scanner_path(target_path: Path) -> list[dict[str, Any]]:
    """Run osv-scanner JSON output against a validated local path (if installed)."""
    scanners = detect_cli_scanners()
    osv_bin = scanners.get("osv-scanner")
    if not osv_bin or not osv_bin.available or not osv_bin.path:
        raise RuntimeError(
            "Optional scanner 'osv-scanner' is not installed on this host. "
            "Pure-Python lockfile parsing + OSV.dev API matching remains available."
        )

    settings = get_settings()
    flag = "--recursive" if target_path.is_dir() else "--lockfile"
    cmd = [osv_bin.path, "--format", "json", flag, str(target_path)]
    res = subprocess.run(
        cmd,
        shell=False,
        capture_output=True,
        text=True,
        timeout=settings.cli_scan_timeout_seconds,
        check=False,
    )
    # osv-scanner exits with 1 when vulnerabilities are found
    if res.returncode not in (0, 1):
        err = (res.stderr or res.stdout or "osv-scanner failed").strip()[:400]
        raise RuntimeError(f"osv-scanner exited with code {res.returncode}: {err}")
    try:
        data = json.loads(res.stdout or "{}")
    except json.JSONDecodeError as exc:
        raise ParserError(f"Failed to parse osv-scanner JSON output: {exc}") from exc
    return data.get("results") or []
