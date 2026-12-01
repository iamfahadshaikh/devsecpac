"""Consolidated Reporting, Finding Drill-Down, and Quality Gate Enforcement."""

from pathlib import Path
from typing import List
import json
import os
import sys
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from .contracts import ToolResult, StatusEnum, FindingDetail


class Reporter:
    def __init__(self, console: Console = None):
        if console is not None:
            self.console = console
        elif not sys.stdout.isatty() or os.environ.get("CI") or os.environ.get("TF_BUILD"):
            # In CI/Docker non-TTY environments, Rich defaults to 80 cols which crushes Summary columns.
            self.console = Console(width=140)
        else:
            self.console = Console()

    def print_terminal_table(self, results: List[ToolResult]):
        """Prints a refined, responsive terminal table of active scanner results.
        Automatically adapts to terminal width to prevent header distortion or ugly truncation."""
        active_results = [
            r for r in results 
            if not (r.status == StatusEnum.NOT_APPLICABLE and r.findings.total == 0)
        ]

        term_width = self.console.width or 120
        is_compact = term_width < 105

        table = Table(
            title="DevSecOps Autonomous Pipeline Scan Results",
            show_lines=True,
            header_style="bold cyan",
            expand=True
        )

        status_styles = {
            StatusEnum.PASS: "[bold green]PASS[/bold green]",
            StatusEnum.FAIL: "[bold red]FAIL[/bold red]",
            StatusEnum.NOT_APPLICABLE: "[dim cyan]NOT_APPLICABLE[/dim cyan]",
            StatusEnum.SKIPPED: "[dim yellow]SKIPPED[/dim yellow]",
            StatusEnum.ERROR: "[bold white on red]ERROR[/bold white on red]",
        }

        if is_compact:
            # Compact mode for narrow terminals (e.g. 70-100 cols): combine findings into one column
            table.add_column("Scanner", style="bold white", min_width=14, no_wrap=True)
            table.add_column("Status", justify="center", width=8, no_wrap=True)
            table.add_column("Findings (C/H/M/L)", justify="center", width=18, no_wrap=True)
            table.add_column("Time", justify="right", style="dim", width=7, no_wrap=True)
            table.add_column("Summary", style="dim white", ratio=1)

            for r in active_results:
                styled_status = status_styles.get(r.status, r.status.value)
                crit_s = f"[bold red]{r.findings.critical}[/bold red]" if r.findings.critical else "0"
                high_s = f"[red]{r.findings.high}[/red]" if r.findings.high else "0"
                med_s = f"[yellow]{r.findings.medium}[/yellow]" if r.findings.medium else "0"
                low_s = f"[blue]{r.findings.low}[/blue]" if r.findings.low else "0"
                findings_str = f"{crit_s}/{high_s}/{med_s}/{low_s}"

                table.add_row(
                    r.tool_name,
                    styled_status,
                    findings_str,
                    f"{r.duration_seconds}s",
                    r.summary
                )
        else:
            # Full layout for normal / wide terminals (>= 105 cols)
            table.add_column("Scanner", style="bold white", min_width=18, no_wrap=True)
            table.add_column("Category", style="magenta", width=18)
            table.add_column("Status", justify="center", width=8, no_wrap=True)
            table.add_column("Findings (C/H/M/L)", justify="center", width=18, no_wrap=True)
            table.add_column("Time", justify="right", style="dim", width=7, no_wrap=True)
            table.add_column("Summary", style="dim white", min_width=35, ratio=1)

            for r in active_results:
                styled_status = status_styles.get(r.status, r.status.value)
                crit_s = f"[bold red]{r.findings.critical}[/bold red]" if r.findings.critical else "0"
                high_s = f"[red]{r.findings.high}[/red]" if r.findings.high else "0"
                med_s = f"[yellow]{r.findings.medium}[/yellow]" if r.findings.medium else "0"
                low_s = f"[blue]{r.findings.low}[/blue]" if r.findings.low else "0"
                findings_str = f"{crit_s}/{high_s}/{med_s}/{low_s}"

                table.add_row(
                    r.tool_name,
                    r.category,
                    styled_status,
                    findings_str,
                    f"{r.duration_seconds}s",
                    r.summary
                )

        self.console.print()
        self.console.print(table)
        self.console.print()

    def print_findings_drilldown(self, results: List[ToolResult]):
        """Prints detailed findings grouped by file and severity, with automatic cross-scanner deduplication."""
        from .correlator import FindingCorrelator
        all_items, stats = FindingCorrelator.deduplicate_findings(results)

        if not all_items:
            return

        # Separate items by severity
        crit_items = [i for i in all_items if i.severity.upper() == "CRITICAL"]
        high_items = [i for i in all_items if i.severity.upper() == "HIGH"]
        med_items = [i for i in all_items if i.severity.upper() == "MEDIUM"]
        low_items = [i for i in all_items if i.severity.upper() == "LOW"]

        total_crit = len(crit_items)
        total_high = len(high_items)
        total_med = len(med_items)
        total_low = len(low_items)

        dedup_info = f" (Deduplicated: {stats['duplicates_removed']} duplicate alerts collapsed)" if stats['duplicates_removed'] > 0 else ""
        summary_title = (
            f"Security Findings Breakdown: "
            f"[bold red]{total_crit} Critical[/bold red] | "
            f"[red]{total_high} High[/red] | "
            f"[yellow]{total_med} Medium[/yellow] | "
            f"[blue]{total_low} Low[/blue]{dedup_info}"
        )

        term_width = self.console.width or 120
        is_compact = term_width < 105

        table = Table(
            title=summary_title,
            show_lines=True,
            header_style="bold yellow",
            expand=True
        )

        sev_styles = {
            "CRITICAL": "[bold white on red] CRIT [/bold white on red]",
            "HIGH": "[bold red] HIGH [/bold red]",
            "MEDIUM": "[yellow] MED  [/yellow]",
            "LOW": "[blue] LOW  [/blue]",
            "INFO": "[dim] INFO [/dim]",
        }

        if is_compact:
            # Compact view for narrow / default 80-col terminals (e.g. Docker non-TTY or CI runners)
            table.add_column("Sev", justify="center", width=7, no_wrap=True)
            table.add_column("Scanner", style="cyan", width=12, no_wrap=True)
            table.add_column("Location & Rule", style="bold white", ratio=2)
            table.add_column("Description", style="dim white", ratio=3)

            for item in (crit_items + high_items + med_items + low_items):
                loc = f"{item.file}:{item.line}" if item.line else item.file
                loc_rule = f"{loc}\n[dim magenta]{item.rule or '-'}[/dim magenta]"
                table.add_row(
                    sev_styles.get(item.severity.upper(), item.severity),
                    item.tool,
                    loc_rule,
                    item.description
                )
        else:
            # Full view for normal / wide terminals
            table.add_column("Severity", justify="center", width=8, no_wrap=True)
            table.add_column("Scanner", style="cyan", width=14, no_wrap=True)
            table.add_column("Location (File:Line)", style="bold white", ratio=2)
            table.add_column("Rule / CVE", style="bold magenta", ratio=2)
            table.add_column("Description", style="dim white", ratio=3)

            # Show in priority order: CRITICAL -> HIGH -> MEDIUM -> LOW
            for item in (crit_items + high_items + med_items + low_items):
                loc = f"{item.file}:{item.line}" if item.line else item.file
                table.add_row(
                    sev_styles.get(item.severity.upper(), item.severity),
                    item.tool,
                    loc,
                    item.rule or "-",
                    item.description
                )

        self.console.print(table)
        self.console.print()

    def generate_markdown_summary(self, results: List[ToolResult], output_path: Path):
        """Generates an executive Markdown table with full findings drill-down."""
        md = []
        md.append("# Autonomous DevSecOps Pipeline Security Report\n")
        md.append("| Scanner / Tool | Category | Status | Crit | High | Med | Low | Time | Summary |")
        md.append("|:---|:---|:---:|:---:|:---:|:---:|:---:|:---:|:---|")

        status_labels = {
            StatusEnum.PASS: "[PASS]",
            StatusEnum.FAIL: "[FAIL]",
            StatusEnum.NOT_APPLICABLE: "[N/A]",
            StatusEnum.SKIPPED: "[SKIPPED]",
            StatusEnum.ERROR: "[ERROR]",
        }

        total_crit = sum(r.findings.critical for r in results)
        total_high = sum(r.findings.high for r in results)
        total_med = sum(r.findings.medium for r in results)
        total_low = sum(r.findings.low for r in results)

        active_results = [
            r for r in results 
            if not (r.status == StatusEnum.NOT_APPLICABLE and r.findings.total == 0)
        ]

        for r in active_results:
            tag = status_labels.get(r.status, r.status.value)
            md.append(
                f"| **{r.tool_name}** | {r.category} | {tag} | "
                f"{r.findings.critical} | {r.findings.high} | {r.findings.medium} | {r.findings.low} | "
                f"{r.duration_seconds}s | {r.summary} |"
            )

        md.append(
            f"| **TOTAL** | **ALL CATEGORIES** | - | **{total_crit}** | **{total_high}** | **{total_med}** | **{total_low}** | - | - |"
        )
        md.append("\n---\n")

        if (total_crit + total_high) > 0:
            md.append(f"> **GATE FAILED**: Found **{total_crit} Critical** and **{total_high} High** severity issue(s). Pipeline gate blocked.\n")
        else:
            md.append("> **GATE PASSED**: No Critical or High severity security issues detected.\n")

        # Detailed Findings Table in Markdown
        all_items: List[FindingDetail] = []
        for r in results:
            all_items.extend(r.items)

        if all_items:
            md.append("## Detailed Findings Drill-Down\n")
            md.append("| Severity | Scanner | Location (File:Line) | Rule / CVE | Description |")
            md.append("|:---:|:---|:---|:---|:---|")
            for item in all_items:
                loc = f"`{item.file}:{item.line}`" if item.line else f"`{item.file}`"
                md.append(f"| **{item.severity}** | {item.tool} | {loc} | `{item.rule}` | {item.description} |")
            md.append("\n")

        if output_path.parent:
            output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text("\n".join(md), encoding="utf-8")

    def export_json_report(self, results: List[ToolResult], output_path: Path, telemetry: dict = None):
        """Consolidates status.json outputs into one JSON report with scan telemetry."""
        if output_path.parent:
            output_path.parent.mkdir(parents=True, exist_ok=True)
        report = {
            "total_tools": len(results),
            "telemetry": telemetry or {},
            "summary": {
                "critical": sum(r.findings.critical for r in results),
                "high": sum(r.findings.high for r in results),
                "medium": sum(r.findings.medium for r in results),
                "low": sum(r.findings.low for r in results),
            },
            "gate_passed": (sum(r.findings.critical for r in results) + sum(r.findings.high for r in results)) == 0,
            "results": [r.to_dict() for r in results]
        }
        output_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
