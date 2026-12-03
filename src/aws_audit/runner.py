"""Runs checks over regions and collects findings. A failing check never aborts the audit."""

from __future__ import annotations

from dataclasses import dataclass, field

from botocore.exceptions import BotoCoreError, ClientError

from aws_audit.context import AuditContext
from aws_audit.models import Check, CheckSkipped, Finding, Severity, Skipped


@dataclass
class AuditResult:
    findings: list[Finding] = field(default_factory=list)
    skipped: list[Skipped] = field(default_factory=list)
    regions: list[str] = field(default_factory=list)
    attempted: int = 0  # check runs tried (one per check and region)

    @property
    def all_skipped(self) -> bool:
        """True when nothing ran to completion: the report would say nothing about the account."""
        return self.attempted > 0 and len(self.skipped) >= self.attempted

    def ranked(self, min_severity: Severity = Severity.INFO) -> list[Finding]:
        """Most severe first, then most expensive, then stable by name."""
        kept = [f for f in self.findings if f.severity >= min_severity]
        return sorted(kept, key=lambda f: (-f.severity, -(f.monthly_cost_usd or 0.0), f.check, f.resource))


def run_checks(ctx: AuditContext, checks: list[Check]) -> AuditResult:
    result = AuditResult(regions=list(ctx.regions))
    for check in checks:
        targets = ctx.regions if check.regional else [ctx.global_region]
        for region in targets:
            where = region if check.regional else None
            result.attempted += 1
            try:
                result.findings.extend(check.run(ctx, region))
            except CheckSkipped as exc:
                result.skipped.append(Skipped(check.name, where, str(exc)))
            except ClientError as exc:
                err = exc.response.get("Error", {})
                reason = f"{err.get('Code', 'ClientError')}: {err.get('Message', '')}".strip()
                result.skipped.append(Skipped(check.name, where, reason))
            except BotoCoreError as exc:
                result.skipped.append(Skipped(check.name, where, f"{type(exc).__name__}: {exc}"))
            except Exception as exc:  # an unexpected response must not kill the other checks
                result.skipped.append(Skipped(check.name, where, f"unexpected {type(exc).__name__}: {exc}"))
    return result
