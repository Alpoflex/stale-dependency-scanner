```markdown
# 🧹 DepSweep – Python Dependency Health Scanner

<p align="center">
  <em>Stop guessing. Start sweeping. Know exactly which dependencies are outdated, vulnerable, and need your attention — in seconds.</em>
</p>

<p align="center">
  <a href="https://www.python.org/downloads/"><img src="https://img.shields.io/badge/python-3.9%2B-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.9+"></a>
  <a href="https://pypi.org/project/httpx/"><img src="https://img.shields.io/badge/httpx-latest-blue?style=for-the-badge" alt="httpx"></a>
  <a href="https://opensource.org/licenses/MIT"><img src="https://img.shields.io/badge/license-MIT-green?style=for-the-badge" alt="License: MIT"></a>
  <a href="#"><img src="https://img.shields.io/badge/status-active-brightgreen?style=for-the-badge" alt="Status: Active"></a>
  <a href="#"><img src="https://img.shields.io/badge/PRs-welcome-orange?style=for-the-badge" alt="PRs Welcome"></a>
  <a href="#"><img src="https://img.shields.io/badge/code%20style-black-000000?style=for-the-badge" alt="Code Style: Black"></a>
</p>

---

## 📋 Table of Contents

- [The Problem](#-the-problem)
- [The Solution](#-the-solution)
- [Features](#-features)
- [Architecture](#-architecture)
- [Installation](#-installation)
- [Usage](#-usage)
- [Output Example](#-output-example)
- [Configuration](#-configuration)
- [Requirements](#-requirementstxt)
- [Roadmap](#-roadmap)
- [Contributing](#-contributing)
- [License](#-license)

---

## 🔴 The Problem

Developers and agencies managing multiple Python projects **lose hours every week** manually checking which packages are outdated or carry known security vulnerabilities.

The consequences of ignoring dependency health are severe:

| Risk | Impact |
|---|---|
| 🔓 **Security Breaches** | Forgotten stale dependencies with known CVEs become open doors for attackers. |
| 💥 **Compatibility Nightmares** | Major version jumps pile up silently, turning a simple upgrade into a week-long refactor. |
| 🚫 **Failed Deployments** | CI/CD pipelines break when transitive dependencies conflict with outdated pinned versions. |
| ⏰ **Wasted Developer Time** | Manually cross-referencing PyPI, GitHub advisories, and changelogs is tedious and error-prone. |

Most teams discover these problems **only after something breaks in production**.

---

## 💡 The Solution

**DepSweep** is a CLI tool that scans your Python project's dependency files, cross-references **PyPI** and the **OSV vulnerability database**, and generates a **single, prioritized action report** — so you know exactly what to upgrade, why, and in what order.

```
requirements.txt ──┐
Pipfile.lock ──────┤
pyproject.toml ────┤──▶ DepSweep ──▶ 📊 Prioritized Upgrade Report
setup.cfg ─────────┘       │
                           ├── PyPI API (latest versions)
                           └── OSV Database (known vulnerabilities)
```

---

## ✨ Features

- **🔍 Multi-Format Scanning** — Parses `requirements.txt`, `pyproject.toml`, `setup.cfg`, and `Pipfile.lock` out of the box.
- **📦 PyPI Integration** — Fetches the latest stable version for every detected dependency in real time.
- **🛡️ Vulnerability Detection** — Queries the [OSV.dev](https://osv.dev/) vulnerability database to surface packages with known CVEs and advisories.
- **🎯 Priority Scoring** — Each dependency receives a composite priority score based on:
  - Severity of known vulnerabilities (Critical → Low)
  - Number of major/minor/patch versions behind
  - Days since the last update
- **📊 Rich Terminal Reports** — Beautiful, color-coded tables rendered with [Rich](https://github.com/Textualize/rich) directly in your terminal.
- **📁 Export Formats** — Export reports as `JSON`, `CSV`, or `Markdown` for integration with ticketing systems, CI pipelines, or documentation.
- **⚙️ Configurable Thresholds** — Define custom severity thresholds and ignore rules via a `.depsweep.yml` configuration file.
- **🚀 Async & Fast** — Built on `httpx` with async HTTP requests for parallel API calls — scans hundreds of dependencies in seconds.
- **🎨 Beautiful CLI** — Powered by [Typer](https://typer.tiangolo.com/) with full `--help` documentation, autocompletion, and intuitive subcommands.

---

## 🏗️ Architecture

```
depsweep.py
│
├── CLI Layer (Typer)
│   ├── scan         → Main scan command
│   ├── report       → Generate report from cached scan
│   └── config       → Manage configuration
│
├── Parsers
│   ├── requirements.txt parser
│   ├── pyproject.toml parser (tomli)
│   ├── setup.cfg parser
│   └── Pipfile.lock parser
│
├── Analyzers
│   ├── PyPI version checker (httpx async)
│   ├── OSV vulnerability scanner (httpx async)
│   └── Priority scoring engine
│
├── Reporters
│   ├── Rich terminal table
│   ├── JSON exporter
│   ├── CSV exporter
│   └── Markdown exporter
│
└── Config Loader (pyyaml)
```

---

## 📦 Installation

### Prerequisites

- **Python 3.9** or higher
- **pip** package manager

### Quick Install

```bash
# Clone the repository
git clone https://github.com/yourusername/depsweep.git
cd depsweep

# Create and activate a virtual environment (recommended)
python -m venv .venv
source .venv/bin/activate        # macOS / Linux
# .venv\Scripts\activate         # Windows

# Install dependencies
pip install -r requirements.txt
```

### Install as a Global Tool (via pipx)

```bash
pipx install git+https://github.com/yourusername/depsweep.git
```

### Verify Installation

```bash
python depsweep.py --version
```

```
DepSweep v1.0.0
```

---

## 🚀 Usage

### Basic Scan

Scan the current directory for dependency files and print a prioritized report:

```bash
python depsweep.py scan
```

### Scan a Specific File

```bash
python depsweep.py scan --file requirements.txt
```

### Scan a Specific Directory

```bash
python depsweep.py scan --path /projects/my-django-app
```

### Filter by Severity

Show only dependencies with **critical** or **high** severity vulnerabilities:

```bash
python depsweep.py scan --severity high
```

### Export to JSON

```bash
python depsweep.py scan --output report.json --format json
```

### Export to Markdown

```bash
python depsweep.py scan --output report.md --format markdown
```

### Export to CSV

```bash
python depsweep.py scan --output report.csv --format csv
```

### Scan Multiple Projects

```bash
python depsweep.py scan --path ./project-a --path ./project-b --output combined-report.json --format json
```

### Show Only Vulnerable Packages

```bash
python depsweep.py scan --vulnerable-only