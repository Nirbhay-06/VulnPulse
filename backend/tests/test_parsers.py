"""Unit tests for all 5 pure-Python SBOM and lockfile parsers (valid + malformed)."""

from __future__ import annotations

import json

import pytest

from app.services.parsers.cyclonedx import parse_cyclonedx_json
from app.services.parsers.dispatcher import parse_file_bytes
from app.services.parsers.go_mod import parse_go_mod
from app.services.parsers.models import ParserError
from app.services.parsers.npm_lock import parse_package_lock_json
from app.services.parsers.requirements import parse_requirements_txt
from app.services.parsers.spdx import parse_spdx_json


def test_cyclonedx_valid_and_malformed() -> None:
    doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            {
                "type": "library",
                "name": "requests",
                "version": "2.28.1",
                "purl": "pkg:pypi/requests@2.28.1",
                "components": [
                    {
                        "type": "library",
                        "name": "urllib3",
                        "version": "1.26.12",
                        "purl": "pkg:pypi/urllib3@1.26.12",
                    }
                ],
            },
            {
                "type": "library",
                "name": "requests",
                "version": "2.28.1",
                "purl": "pkg:pypi/requests@2.28.1",
            },
        ],
    }
    comps = parse_cyclonedx_json(json.dumps(doc))
    assert len(comps) == 2
    assert {c.name for c in comps} == {"requests", "urllib3"}
    assert all(c.ecosystem == "PyPI" for c in comps)

    with pytest.raises(ParserError):
        parse_cyclonedx_json("{not json")
    with pytest.raises(ParserError):
        parse_cyclonedx_json(json.dumps({"bomFormat": "Wrong"}))


def test_spdx_valid_and_malformed() -> None:
    doc = {
        "spdxVersion": "SPDX-2.3",
        "packages": [
            {
                "name": "lodash",
                "versionInfo": "4.17.20",
                "externalRefs": [
                    {"referenceType": "purl", "referenceLocator": "pkg:npm/lodash@4.17.20"}
                ],
            }
        ],
    }
    comps = parse_spdx_json(json.dumps(doc))
    assert len(comps) == 1
    assert comps[0].ecosystem == "npm"
    assert comps[0].version == "4.17.20"

    with pytest.raises(ParserError):
        parse_spdx_json("{bad")
    with pytest.raises(ParserError):
        parse_spdx_json(json.dumps({"packages": []}))


def test_package_lock_v2_v1_and_malformed() -> None:
    v2_doc = {
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "root-app", "version": "1.0.0"},
            "node_modules/lodash": {"version": "4.17.21"},
            "node_modules/@types/node": {"version": "20.11.0"},
        },
    }
    comps = parse_package_lock_json(json.dumps(v2_doc))
    assert {c.name for c in comps} == {"lodash", "@types/node"}

    v1_doc = {
        "lockfileVersion": 1,
        "dependencies": {
            "express": {
                "version": "4.18.2",
                "dependencies": {"qs": {"version": "6.11.0"}},
            }
        },
    }
    comps_v1 = parse_package_lock_json(json.dumps(v1_doc))
    assert {c.name for c in comps_v1} == {"express", "qs"}

    with pytest.raises(ParserError):
        parse_package_lock_json(json.dumps({"foo": "bar"}))


def test_requirements_txt_valid_and_malformed() -> None:
    text = """
    # Core dependencies
    -r base.txt
    requests==2.31.0 ; python_version >= "3.10"
    Django[argon2]>=4.2.0,<5.0 # web framework
    flask~=3.0.1
    git+https://github.com/example/pkg.git
    """
    comps = parse_requirements_txt(text)
    assert [(c.name, c.version) for c in comps] == [
        ("requests", "2.31.0"),
        ("Django", "4.2.0"),
        ("flask", "3.0.1"),
    ]

    with pytest.raises(ParserError):
        parse_requirements_txt("bad\x00binary")


def test_go_mod_valid_and_malformed() -> None:
    text = """
    module github.com/example/service

    go 1.22

    require github.com/gin-gonic/gin v1.9.1

    require (
        golang.org/x/net v0.17.0 // indirect
        github.com/google/uuid v1.6.0
    )
    """
    comps = parse_go_mod(text)
    assert len(comps) == 3
    assert {c.name for c in comps} == {
        "github.com/gin-gonic/gin",
        "golang.org/x/net",
        "github.com/google/uuid",
    }
    assert all(c.ecosystem == "Go" for c in comps)

    with pytest.raises(ParserError):
        parse_go_mod("random unstructured text")


def test_dispatcher_auto_detection() -> None:
    fmt, comps = parse_file_bytes("requirements.txt", b"fastapi==0.115.0\n")
    assert fmt == "requirements_txt"
    assert len(comps) == 1

    with pytest.raises(ParserError):
        parse_file_bytes("malware.exe", b"MZ")
