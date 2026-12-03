"""Renderers: terminal table, markdown, json."""

from __future__ import annotations

import html
import json
import re
import textwrap
from collections.abc import Callable

from aws_audit.models import Finding, Severity
from aws_audit.runner import AuditResult

ACCOUNT_ID = re.compile(r"(?<!\d)\d{12}(?!\d)")
RESOURCE_WIDTH = 46
TITLE_WIDTH = 60
WRAP = 100


def redact_account_ids(text: str) -> str:
    return ACCOUNT_ID.sub("************", text)


def _cost(finding: Finding) -> str:
    return "" if finding.monthly_cost_usd is None else f"{finding.monthly_cost_usd:,.2f}"


def _cut(text: str, width: int, keep_end: bool = False) -> str:
    """Shorten to width. Resource ids keep their tail (the name), titles keep their head."""
    if len(text) <= width:
        return text
    return "..." + text[-(width - 3) :] if keep_end else text[: width - 3] + "..."


def total_cost(findings: list[Finding]) -> float:
    return sum(f.monthly_cost_usd or 0.0 for f in findings)


def _summary(findings: list[Finding]) -> str:
    counts = {s: sum(1 for f in findings if f.severity == s) for s in sorted(Severity, reverse=True)}
    parts = [f"{n} {s.label}" for s, n in counts.items() if n]
    return ", ".join(parts) if parts else "no findings"


def render_table(result: AuditResult, findings: list[Finding]) -> str:
    rows = [
        ("#", "SEVERITY", "CHECK", "REGION", "EST $/MO", "RESOURCE", "FINDING"),
        *(
            (
                str(i),
                f.severity.label,
                f.check,
                f.region or "global",
                _cost(f),
                _cut(f.resource, RESOURCE_WIDTH, keep_end=True),
                _cut(f.title, TITLE_WIDTH),
            )
            for i, f in enumerate(findings, 1)
        ),
    ]
    widths = [max(len(r[c]) for r in rows) for c in range(len(rows[0]))]
    lines = []
    for n, row in enumerate(rows):
        lines.append(
            "  ".join(
                cell.rjust(w) if c in (0, 4) else cell.ljust(w)
                for c, (cell, w) in enumerate(zip(row, widths, strict=True))
            ).rstrip()
        )
        if n == 0:
            lines.append("  ".join("-" * w for w in widths))
    out = [f"Regions: {', '.join(result.regions)}", f"Findings: {_summary(findings)}", ""]
    out += lines if findings else ["Nothing to report."]
    if findings:
        out += ["", "Details"]
        for i, f in enumerate(findings, 1):
            out.append(f"[{i}] {f.title}")
            out.append(textwrap.indent(textwrap.fill(f"Why: {f.why}", WRAP), "    "))
            if f.fix:
                out.append(textwrap.indent(textwrap.fill(f"Fix: {f.fix}", WRAP), "    "))
    out += ["", f"Estimated monthly cost across findings: {total_cost(findings):,.2f} USD (findings can overlap)."]
    if result.skipped:
        out += ["", "Skipped"]
        out += [f"  {s.check} ({s.region or 'global'}): {s.reason}" for s in result.skipped]
    return "\n".join(out) + "\n"


def _md(text: str) -> str:
    """Make AWS supplied text safe in a markdown table cell: GitHub drops raw <tags>."""
    return html.escape(text, quote=False).replace("|", "\\|").replace("\n", " ")


def _md_code(text: str) -> str:
    """Inside a code span entities are not decoded, so only the pipe and the backtick need care."""
    return text.replace("`", "'").replace("|", "\\|").replace("\n", " ")


def render_markdown(result: AuditResult, findings: list[Finding]) -> str:
    out = [
        "# AWS account audit",
        "",
        f"Regions: {', '.join(result.regions)}. Findings: {_summary(findings)}. "
        f"Estimated monthly cost across findings: **{total_cost(findings):,.2f} USD** (findings can overlap).",
        "",
    ]
    if findings:
        out += [
            "| # | Severity | Check | Region | Est. USD/mo | Finding | Why it matters | Suggested fix |",
            "|--:|---|---|---|--:|---|---|---|",
        ]
        for i, f in enumerate(findings, 1):
            out.append(
                f"| {i} | {f.severity.label} | {f.check} | {f.region or 'global'} | {_cost(f)} | "
                f"{_md(f.title)}<br>`{_md_code(f.resource)}` | {_md(f.why)} | {_md(f.fix)} |"
            )
    else:
        out.append("Nothing to report.")
    if result.skipped:
        out += ["", "## Skipped", ""]
        out += [f"- `{s.check}` ({s.region or 'global'}): {_md(s.reason)}" for s in result.skipped]
    return "\n".join(out) + "\n"


def render_json(result: AuditResult, findings: list[Finding]) -> str:
    payload = {
        "regions": result.regions,
        "summary": {
            "findings": len(findings),
            "estimated_monthly_cost_usd": round(total_cost(findings), 2),
            "by_severity": {
                s.label: sum(1 for f in findings if f.severity == s) for s in sorted(Severity, reverse=True)
            },
        },
        "findings": [f.to_dict() for f in findings],
        "skipped": [{"check": s.check, "region": s.region, "reason": s.reason} for s in result.skipped],
    }
    return json.dumps(payload, indent=2) + "\n"


RENDERERS: dict[str, Callable[[AuditResult, list[Finding]], str]] = {
    "table": render_table,
    "markdown": render_markdown,
    "json": render_json,
}
