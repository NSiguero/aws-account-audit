"""Budgets that are always over their limit (alert noise) and missing anomaly detection."""

from __future__ import annotations

import math
from datetime import UTC, date, datetime
from typing import Any

from botocore.exceptions import BotoCoreError, ClientError

from aws_audit.context import AuditContext
from aws_audit.models import Check, Finding, Severity

ROUND_TO_USD = 50


def _amount(block: dict[str, Any] | None) -> float | None:
    if not block or "Amount" not in block:
        return None
    return float(block["Amount"])


def _month_start(today: date, back: int) -> datetime:
    """First day (UTC midnight) of the month `back` months before today's month."""
    index = today.year * 12 + (today.month - 1) - back
    return datetime(index // 12, index % 12 + 1, 1, tzinfo=UTC)


def _history_rows(
    client: Any, account_id: str, budget_name: str, start: datetime, end: datetime
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    token: str | None = None
    while True:
        kwargs: dict[str, Any] = {
            "AccountId": account_id,
            "BudgetName": budget_name,
            "TimePeriod": {"Start": start, "End": end},
        }
        if token:
            kwargs["NextToken"] = token
        resp = client.describe_budget_performance_history(**kwargs)
        history = resp.get("BudgetPerformanceHistory", {})
        rows += history.get("BudgetedAndActualAmountsList", [])
        token = resp.get("NextToken")
        if not token:
            return rows


def months_over_limit(
    client: Any, account_id: str, budget_name: str, months: int, today: date
) -> tuple[int, int] | None:
    """(months over limit, months looked at) over the last `months` full months, or None if unavailable.

    The month in progress is excluded: the actual-vs-limit test already covers it.
    """
    this_month = _month_start(today, 0)
    try:
        rows = _history_rows(client, account_id, budget_name, _month_start(today, months), this_month)
    except (ClientError, BotoCoreError, NotImplementedError):
        return None
    rows = [r for r in rows if r["TimePeriod"]["Start"] < this_month]
    rows.sort(key=lambda r: r["TimePeriod"]["Start"])
    rows = rows[-months:]
    over = sum(
        1 for r in rows if (_amount(r.get("ActualAmount")) or 0) > (_amount(r.get("BudgetedAmount")) or math.inf)
    )
    return over, len(rows)


class BudgetNoise(Check):
    name = "budgets"
    description = "Budgets permanently over their limit, so their alerts are noise"
    regional = False

    def run(self, ctx: AuditContext, region: str) -> list[Finding]:
        client = ctx.client("budgets", region)
        account = ctx.account_id()
        findings: list[Finding] = []
        for page in client.get_paginator("describe_budgets").paginate(AccountId=account):
            for budget in page.get("Budgets", []):
                if budget.get("BudgetType") != "COST":
                    continue
                finding = self._budget(ctx, client, account, budget)
                if finding:
                    findings.append(finding)
        return findings

    def _budget(self, ctx: AuditContext, client: Any, account: str, budget: dict[str, Any]) -> Finding | None:
        name = budget["BudgetName"]
        limit = _amount(budget.get("BudgetLimit"))
        spend = budget.get("CalculatedSpend", {})
        actual = _amount(spend.get("ActualSpend"))
        forecast = _amount(spend.get("ForecastedSpend"))
        if not limit:
            return None
        over_now = actual is not None and actual > limit
        over_forecast = forecast is not None and forecast > limit
        history = months_over_limit(client, account, name, ctx.settings.budget_history_months, ctx.now().date())
        chronic = history is not None and history[0] >= ctx.settings.budget_noisy_months
        if not (over_now or over_forecast or chronic):
            return None

        baseline = max(v for v in (actual, forecast, limit) if v is not None)
        suggested = math.ceil(round(baseline * ctx.settings.budget_headroom, 6) / ROUND_TO_USD) * ROUND_TO_USD
        facts = [f"limit {limit:,.0f} USD"]
        if actual is not None:
            facts.append(f"actual {actual:,.0f}")
        if forecast is not None:
            facts.append(f"forecast {forecast:,.0f}")
        if history:
            facts.append(f"over limit in {history[0]} of the last {history[1]} months")
        severity = Severity.HIGH if (over_now or chronic) else Severity.MEDIUM
        if over_now:
            headline = f"Budget {name} is below real spend"
        elif over_forecast:
            headline = f"Budget {name} is below forecast spend"
        else:
            headline = f"Budget {name} was over its limit in most recent months"
        return Finding(
            check=self.name,
            severity=severity,
            resource=f"budget/{name}",
            title=f"{headline} ({', '.join(facts)})",
            why=(
                "Its actual, forecast and 100 percent alerts fire every period, so nobody can tell a real "
                "overrun from the usual one. Alert noise trains people to ignore the next real alert."
            ),
            fix=(
                f"Set the limit near {suggested:,} USD (spend plus {round((ctx.settings.budget_headroom - 1) * 100)} "
                "percent headroom): aws budgets update-budget with a new BudgetLimit, or Terraform "
                "aws_budgets_budget.limit_amount. Keep a separate stricter budget if the old number is a goal."
            ),
        )


class AnomalyDetection(Check):
    name = "anomaly"
    description = "Accounts with no Cost Anomaly Detection subscription"
    regional = False

    def run(self, ctx: AuditContext, region: str) -> list[Finding]:
        ce = ctx.client("ce", region)
        subs = ce.get_anomaly_subscriptions().get("AnomalySubscriptions", [])
        if subs:
            return []
        return [
            Finding(
                check=self.name,
                severity=Severity.MEDIUM,
                resource="cost-anomaly-detection",
                title="No Cost Anomaly Detection subscription",
                why=(
                    "A budget only tells you the month is going badly. Anomaly detection flags the "
                    "single service or tag whose spend jumped, within about a day."
                ),
                fix=(
                    "aws ce create-anomaly-monitor --anomaly-monitor "
                    "MonitorName=services,MonitorType=DIMENSIONAL,MonitorDimension=SERVICE ; then "
                    "aws ce create-anomaly-subscription with a confirmed SNS topic or email, "
                    "threshold around 50 USD. Terraform: aws_ce_anomaly_monitor + aws_ce_anomaly_subscription."
                ),
            )
        ]
