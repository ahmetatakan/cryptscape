"""Render scan results as a terminal table or as JSON.

The JSON form is the machine-readable product (CI, dashboards). The table is
for a human running a one-off scan from the terminal. Rendering is
scanner-agnostic: the summary is a plain dict, so TLS and SSH both display
without special cases.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from typing import Any

from rich.console import Console
from rich.table import Table

from .models import ScanResult

# Rich styles per severity level.
_SEVERITY_STYLE = {
    "critical": "bold white on red",
    "high": "bold red",
    "medium": "yellow",
    "low": "cyan",
    "info": "dim",
}


def to_json(results: Iterable[ScanResult]) -> str:
    """Serialize results to a stable, indented JSON array."""
    return json.dumps([r.to_dict() for r in results], indent=2, ensure_ascii=False)


def _print_summary(summary: Mapping[str, Any], console: Console) -> None:
    """Print a summary dict as one 'label: value' line per field."""
    for key, value in summary.items():
        if isinstance(value, list):
            value = ", ".join(str(v) for v in value) if value else "-"
        label = key.replace("_", " ")
        if key == "fingerprint":
            console.print(f"[dim]{label}: {value}[/dim]")
        else:
            console.print(f"[dim]{label}:[/dim] {value}")


def _print_findings(findings, console: Console) -> None:
    """Print findings as a severity-sorted table."""
    table = Table(show_header=True, header_style="bold", pad_edge=False)
    table.add_column("SEV", no_wrap=True)
    table.add_column("CHECK", no_wrap=True)
    table.add_column("DETAIL")
    table.add_column("RECOMMENDATION")

    for finding in sorted(findings, key=lambda f: f.severity.rank):
        sev = finding.severity.value
        style = _SEVERITY_STYLE[sev]
        table.add_row(
            f"[{style}]{sev.upper()}[/{style}]",
            finding.check,
            finding.detail,
            finding.recommendation,
        )
    console.print(table)


def print_monitor(outcomes, console: Console | None = None) -> None:
    """Print monitor outcomes: a list of (target, changes) pairs."""
    console = console or Console()
    for label, changes in outcomes:
        console.rule(f"[bold]{label}[/bold]")
        if not changes:
            console.print("[green]no change[/green]")
            continue
        for change in changes:
            sev = change["severity"]
            style = _SEVERITY_STYLE.get(sev, "")
            console.print(f"[{style}]{sev.upper():8}[/{style}] {change['kind']}: {change['detail']}")


def print_results(results: Iterable[ScanResult], console: Console | None = None) -> None:
    """Print a human-readable report, one section per target."""
    console = console or Console()
    for result in results:
        console.rule(f"[bold]{result.target}[/bold]")

        if not result.ok:
            console.print(f"[bold red]ERROR[/bold red]  {result.error}")
            continue

        _print_summary(result.summary, console)

        if not result.findings:
            console.print("[green]No findings.[/green]")
            continue

        _print_findings(result.findings, console)
