#!/usr/bin/env python3
# DepSweep – Python Dependency Health Scanner
# A CLI tool that scans Python projects for outdated and vulnerable dependencies
# and generates a prioritized upgrade report.
#
# Usage:
#   python depsweep.py scan requirements.txt
#   python depsweep.py scan pyproject.toml --format json
#   python depsweep.py scan requirements.txt --output report.json --format json
#   python depsweep.py scan requirements.txt --output report.yaml --format yaml
#   python depsweep.py scan requirements.txt --ignore requests,flask
#
# Dependencies:
#   pip install httpx packaging rich typer pyyaml tomli

import sys
import os
import re
import json
import time
import hashlib
from pathlib import Path
from typing import Optional, List, Dict, Any, Tuple
from enum import Enum
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor, as_completed

import httpx
import yaml
import typer
from packaging.version import Version, InvalidVersion
from packaging.requirements import Requirement, InvalidRequirement
from packaging.specifiers import SpecifierSet
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskID
from rich.text import Text
from rich.markup import escape
from rich import box

# ---------------------------------------------------------------------------
# Try to import tomli (Python < 3.11) or fall back to stdlib tomllib
# ---------------------------------------------------------------------------
try:
    import tomli as tomllib
except ImportError:
    try:
        import tomllib  # Python 3.11+
    except ImportError:
        tomllib = None  # type: ignore[assignment]

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
PYPI_JSON_URL = "https://pypi.org/pypi/{package}/json"
OSV_QUERY_URL = "https://api.osv.dev/v1/query"
OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
MAX_WORKERS = 10
REQUEST_TIMEOUT = 30.0
USER_AGENT = "DepSweep/1.0 (Python Dependency Health Scanner)"

# ---------------------------------------------------------------------------
# Enums & Data Classes
# ---------------------------------------------------------------------------

class Severity(str, Enum):
    """Vulnerability severity levels."""
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    UNKNOWN = "UNKNOWN"


class Priority(str, Enum):
    """Upgrade priority – computed from staleness + vulnerability data."""
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    UP_TO_DATE = "UP_TO_DATE"


class OutputFormat(str, Enum):
    """Supported output formats for the report."""
    table = "table"
    json = "json"
    yaml = "yaml"


@dataclass
class Vulnerability:
    """A single known vulnerability for a package."""
    vuln_id: str
    summary: str
    severity: Severity = Severity.UNKNOWN
    fixed_version: Optional[str] = None
    reference_url: Optional[str] = None
    aliases: List[str] = field(default_factory=list)


@dataclass
class DependencyInfo:
    """All information gathered for a single dependency."""
    name: str
    current_version: Optional[str] = None
    latest_version: Optional[str] = None
    installed_specifier: Optional[str] = None
    is_outdated: bool = False
    versions_behind: int = 0
    major_behind: int = 0
    minor_behind: int = 0
    patch_behind: int = 0
    vulnerabilities: List[Vulnerability] = field(default_factory=list)
    priority: Priority = Priority.UP_TO_DATE
    error: Optional[str] = None
    latest_release_date: Optional[str] = None
    current_release_date: Optional[str] = None
    python_requires: Optional[str] = None
    homepage: Optional[str] = None


@dataclass
class ScanReport:
    """The complete scan report."""
    scan_timestamp: str
    source_file: str
    total_dependencies: int = 0
    outdated_count: int = 0
    vulnerable_count: int = 0
    up_to_date_count: int = 0
    error_count: int = 0
    dependencies: List[DependencyInfo] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Parsing helpers – extract (name, version_specifier) from various file types
# ---------------------------------------------------------------------------

def parse_requirements_txt(path: Path) -> List[Tuple[str, Optional[str]]]:
    """
    Parse a requirements.txt file.
    Returns list of (package_name, version_specifier_string | None).
    Handles comments, blank lines, -r includes (ignored), and extras.
    """
    deps: List[Tuple[str, Optional[str]]] = []
    content = path.read_text(encoding="utf-8")

    for raw_line in content.splitlines():
        line = raw_line.strip()
        # Skip blanks, comments, options, and recursive includes
        if not line or line.startswith("#") or line.startswith("-") or line.startswith("http"):
            continue

        # Remove inline comments
        if " #" in line:
            line = line[: line.index(" #")].strip()

        # Remove environment markers after ';'
        if ";" in line:
            line = line[: line.index(";")].strip()

        try:
            req = Requirement(line)
            specifier_str = str(req.specifier) if req.specifier else None
            deps.append((req.name, specifier_str))
        except InvalidRequirement:
            # Attempt naive regex parse: package==1.2.3
            m = re.match(r"^([A-Za-z0-9_.-]+)\s*([=<>!~]+.+)?$", line)
            if m:
                deps.append((m.group(1), m.group(2)))
    return deps


def parse_pyproject_toml(path: Path) -> List[Tuple[str, Optional[str]]]:
    """Parse dependencies from a pyproject.toml file (PEP 621 + Poetry)."""
    if tomllib is None:
        raise RuntimeError(
            "tomli (or Python ≥3.11 tomllib) is required to parse pyproject.toml. "
            "Install it with: pip install tomli"
        )

    content = path.read_bytes()
    data = tomllib.loads(content.decode("utf-8"))
    deps: List[Tuple[str, Optional[str]]] = []

    # --- PEP 621: [project] dependencies ---
    project_deps = data.get("project", {}).get("dependencies", [])
    for dep_str in project_deps:
        try:
            req = Requirement(dep_str)
            specifier_str = str(req.specifier) if req.specifier else None
            deps.append((req.name, specifier_str))
        except InvalidRequirement:
            pass

    # --- PEP 621: [project.optional-dependencies] ---
    optional = data.get("project", {}).get("optional-dependencies", {})
    for group_deps in optional.values():
        for dep_str in group_deps:
            try:
                req = Requirement(dep_str)
                specifier_str = str(req.specifier) if req.specifier else None
                deps.append((req.name, specifier_str))
            except InvalidRequirement:
                pass

    # --- Poetry: [tool.poetry.dependencies] ---
    poetry_deps = data.get("tool", {}).get("poetry", {}).get("dependencies", {})
    for pkg_name, version_info in poetry_deps.items():
        if pkg_name.lower() == "python":
            continue
        if isinstance(version_info, str):
            # Poetry uses ^1.2, ~1.2, etc. – store raw string
            deps.append((pkg_name, version_info if version_info != "*" else None))
        elif isinstance(version_info, dict):
            ver = version_info.get("version")
            deps.append((pkg_name, ver if ver and ver != "*" else None))

    # --- Poetry: dev-dependencies ---
    poetry_dev = data.get("tool", {}).get("poetry", {}).get("dev-dependencies", {})
    for pkg_name, version_info in poetry_dev.items():
        if pkg_name.lower() == "python":
            continue
        if isinstance(version_info, str):
            deps.append((pkg_name, version_info if version_info != "*" else None))
        elif isinstance(version_info, dict):
            ver = version_info.get("version")
            deps.append((pkg_name, ver if ver and ver != "*" else None))

    return deps


def parse_setup_cfg(path: Path) -> List[Tuple[str, Optional[str]]]:
    """Minimal parser for setup.cfg [options] install_requires."""
    import configparser

    cfg = configparser.ConfigParser()
    cfg.read(str(path), encoding="utf-8")
    deps: List[Tuple[str, Optional[str]]] = []

    raw = cfg.get("options", "install_requires", fallback="")
    for line in raw.strip().splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            req = Requirement(line)
            specifier_str = str(req.specifier) if req.specifier else None
            deps.append((req.name, specifier_str))
        except InvalidRequirement:
            pass

    return deps


def detect_and_parse(filepath: str) -> List[Tuple[str, Optional[str]]]:
    """Auto-detect file type and parse dependencies."""
    path = Path(filepath)
    if not path.exists():
        raise FileNotFoundError(f"File not found: {filepath}")

    name_lower = path.name.lower()
    if name_lower == "pyproject.toml":
        return parse_pyproject_toml(path)
    elif name_lower == "setup.cfg":
        return parse_setup_cfg(path)
    else:
        # Default: treat as requirements.txt-style
        return parse_requirements_txt(path)


# ---------------------------------------------------------------------------
# Version helpers
# ---------------------------------------------------------------------------

def safe_version(version_str: str) -> Optional[Version]:
    """Try to parse a PEP 440 version; return None on failure."""
    try:
        return Version(version_str)
    except InvalidVersion:
        return None


def extract_pinned_version(specifier_str: Optional[str]) -> Optional[str]:
    """
    Best-effort extraction of a single pinned version from a specifier string.
    Handles ==1.2.3, >=1.2.3 (uses lower bound), ^1.2 (Poetry), ~=1.2, etc.
    Returns the version string or None.
    """
    if not specifier_str:
        return None

    spec = specifier_str.strip()

    # Exact pin: ==1.2.3
    m = re.match(r"^==\s*([^\s,]+)", spec)
    if m:
        return m.group(1)

    # Poetry caret ^1.2.3 or tilde ~1.2.3 – extract the base version
    m = re.match(r"^[\^~]=?\s*([^\s,]+)", spec)
    if m:
        return m.group(1)

    # >=1.2.3 – use as lower bound
    m = re.match(r"^>=\s*([^\s,]+)", spec)
    if m:
        return m.group(1)

    # Fallback: grab first version-like thing
    m = re.search(r"(\d+\.\d+[\.\d]*(?:[\w.]*))", spec)
    if m:
        return m.group(1)

    return None


def compute_version_distance(current: Version, latest: Version) -> Tuple[int, int, int]:
    """Return (major_diff, minor_diff, patch_diff) between two versions."""
    cur = list(current.release) + [0, 0, 0]
    lat = list(latest.release) + [0, 0, 0]
    major_diff = max(lat[0] - cur[0], 0)
    minor_diff = max(lat[1] - cur[1], 0) if major_diff == 0 else lat[1]
    patch_diff = max(lat[2] - cur[2], 0) if major_diff == 0 and minor_diff == 0 else lat[2]
    return major_diff, minor_diff, patch_diff


# ---------------------------------------------------------------------------
# PyPI client
# ---------------------------------------------------------------------------

def fetch_pypi_info(client: httpx.Client, package_name: str) -> Dict[str, Any]:
    """
    Fetch package metadata from PyPI JSON API.
    Returns a dict with keys: latest_version, releases, info, etc.
    Raises on HTTP error.
    """
    url = PYPI_JSON_URL.format(package=package_name)
    resp = client.get(url)
    resp.raise_for_status()
    return resp.json()


def get_stable_versions(pypi_data: Dict[str, Any]) -> List[Version]:
    """Extract sorted list of stable (non-pre-release) versions from PyPI data."""
    versions: List[Version] = []
    for ver_str in pypi_data.get("releases", {}).keys():
        v = safe_version(ver_str)
        if v and not v.is_prerelease and not v.is_devrelease:
            versions.append(v)
    versions.sort()
    return versions


def get_release_date(pypi_data: Dict[str, Any], version_str: str) -> Optional[str]:
    """Get the upload date for a specific release version."""
    releases = pypi_data.get("releases", {})
    files = releases.get(version_str, [])
    if files:
        upload_time = files[0].get("upload_time_iso_8601") or files[0].get("upload_time")
        if upload_time:
            return upload_time[:10]  # YYYY-MM-DD
    return None


# ---------------------------------------------------------------------------
# OSV vulnerability client
# ---------------------------------------------------------------------------

def query_osv_vulnerabilities(
    client: httpx.Client,
    package_name: str,
    version: str,
) -> List[Vulnerability]:
    """
    Query the OSV.dev API for known vulnerabilities affecting
    the given package at the specified version.
    """
    payload = {
        "version": version,
        "package": {
            "name": package_name,
            "ecosystem": "PyPI",
        },
    }

    try:
        resp = client.post(OSV_QUERY_URL, json=payload)
        resp.raise_for_status()
        data = resp.json()
    except (httpx.HTTPError, json.JSONDecodeError):
        return []

    vulns: List[Vulnerability] = []
    for entry in data.get("vulns", []):
        vuln_id = entry.get("id", "UNKNOWN")
        summary = entry.get("summary") or entry.get("details", "")[:200] or "No description"
        aliases = entry.get("aliases", [])

        # Determine severity
        severity = Severity.UNKNOWN
        severity_entries = entry.get("severity", [])
        if severity_entries:
            # CVSS score → severity
            for sev in severity_entries:
                score_str = sev.get("score", "")
                # Try to extract numeric CVSS