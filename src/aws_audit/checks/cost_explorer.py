"""Cost Explorer: last full month grouped by the Project tag, with the untagged share."""

from __future__ import annotations

from datetime import date
from typing import Any

from botocore.exceptions import ClientError

from aws_audit.context import AuditContext
from aws_audit.models import Check, CheckSkipped, Finding, Severity

NOT_AVAILABLE_CODES = {
    "DataUnavailableException",
    "AccessDeniedException",
    "OptInRequired",
    "UnrecognizedClientException",
}
TOP_N = 5


def last_full_month(today: date) -> tuple[date, date]:
    """(first day of previous month, first day of this month). End is exclusive in Cost Explorer."""
    first_this = today.replace(day=1)
    if first_this.month == 1:
        return date(first_this.year - 1, 12, 1), first_this
    return date(first_this.year, first_this.month - 1, 1), first_this


def parse_groups(groups: list[dict[str, Any]], tag_key: str) -> tuple[dict[str, float], float]:
    """Return ({tag value: cost}, untagged cost). An empty value after 'Key$' means untagged."""
    tagged: dict[str, float] = {}
    untagged = 0.0
    prefix = f"{tag_key}$"
    for group in groups:
        key = group["Keys"][0]
        cost = float(group["Metrics"]["UnblendedCost"]["Amount"])
        value = key[len(prefix) :] if key.startswith(prefix) else key
        if value:
            tagged[value] = tagged.get(value, 0.0) + cost
        else:
            untagged += cost
    return tagged, untagged


class CostByProjectTag(Check):
    name = "costs"
    description = "Last full month cost by Project tag and the untagged share"
    regional = False

    def run(self, ctx: AuditContext, region: str) -> list[Finding]:
        settings = ctx.settings
        start, end = last_full_month(ctx.now().date())
        ce = ctx.client("ce", region)
        groups: list[dict[str, Any]] = []
        try:
            token: str | None = None
            while True:
                kwargs: dict[str, Any] = {
                    "TimePeriod": {"Start": start.isoformat(), "End": end.isoformat()},
                    "Granularity": "MONTHLY",
                    "Metrics": ["UnblendedCost"],
                    "GroupBy": [{"Type": "TAG", "Key": settings.tag_key}],
                }
                if token:
                    kwargs["NextPageToken"] = token
                resp = ce.get_cost_and_usage(**kwargs)
                for period in resp.get("ResultsByTime", []):
                    groups += period.get("Groups", [])
                token = resp.get("NextPageToken")
                if not token:
                    break
        except ClientError as exc:
            if exc.response["Error"]["Code"] in NOT_AVAILABLE_CODES:
                raise CheckSkipped("Cost Explorer is not enabled for this account or access is denied") from exc
            raise
        tagged, untagged = parse_groups(groups, settings.tag_key)
        total = untagged + sum(tagged.values())
        if total <= 0:
            return []
        share = untagged / total
        top = sorted(tagged.items(), key=lambda kv: kv[1], reverse=True)[:TOP_N]
        top_text = ", ".join(f"{name} {cost:,.0f}" for name, cost in top) or "none"
        if share > settings.untagged_share_high:
            severity = Severity.HIGH
        elif share > settings.untagged_share_threshold:
            severity = Severity.MEDIUM
        else:
            severity = Severity.INFO
        return [
            Finding(
                check=self.name,
                severity=severity,
                resource=f"cost-explorer/{start:%Y-%m}",
                title=(
                    f"{start:%Y-%m}: {share:.0%} of {total:,.0f} USD has no {settings.tag_key} tag "
                    f"({untagged:,.0f} USD)"
                ),
                why=f"Top tagged projects (USD): {top_text}. Untagged spend cannot be charged back or hunted down.",
                fix=(
                    f"Activate {settings.tag_key} as a cost allocation tag (Billing, Cost allocation tags), "
                    "set propagate_tags on ECS services, add default_tags in the Terraform provider, "
                    "then re-run: the numbers update about a day after tagging."
                ),
                monthly_cost_usd=round(untagged, 2),
            )
        ]
