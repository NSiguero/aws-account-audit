from __future__ import annotations

from datetime import UTC, date, datetime
from typing import Any

import boto3

from aws_audit.checks.budgets import AnomalyDetection, BudgetNoise, months_over_limit
from aws_audit.models import Severity
from conftest import MakeCtx

ACCOUNT = "123456789012"  # moto's default fake account


def _budget(name: str, limit: str, actual: str, forecast: str | None = None) -> None:
    spend: dict[str, Any] = {"ActualSpend": {"Amount": actual, "Unit": "USD"}}
    if forecast:
        spend["ForecastedSpend"] = {"Amount": forecast, "Unit": "USD"}
    boto3.client("budgets", "us-east-1").create_budget(
        AccountId=ACCOUNT,
        Budget={
            "BudgetName": name,
            "BudgetType": "COST",
            "TimeUnit": "MONTHLY",
            "BudgetLimit": {"Amount": limit, "Unit": "USD"},
            "CalculatedSpend": spend,
        },
    )


class FakeBudgets:
    """Wraps a real moto client and adds the history call moto does not implement.

    Rows are (month start, limit, actual). Like the real API it honours TimePeriod and pages
    its answer two rows at a time, and it records every request.
    """

    PAGE = 2

    def __init__(self, real: Any, rows: list[tuple[date, str, str]]) -> None:
        self._real, self._rows = real, rows
        self.calls: list[dict[str, Any]] = []

    def __getattr__(self, name: str) -> Any:
        return getattr(self._real, name)

    def describe_budget_performance_history(self, **kwargs: Any) -> dict[str, Any]:
        self.calls.append(kwargs)
        period = kwargs["TimePeriod"]
        inside = [
            (m, b, a)
            for m, b, a in self._rows
            if period["Start"] <= datetime(m.year, m.month, m.day, tzinfo=UTC) < period["End"]
        ]
        offset = int(kwargs.get("NextToken", 0))
        chunk = inside[offset : offset + self.PAGE]
        listing = [
            {
                "TimePeriod": {"Start": datetime(m.year, m.month, 1, tzinfo=UTC)},
                "BudgetedAmount": {"Amount": b},
                "ActualAmount": {"Amount": a},
            }
            for m, b, a in chunk
        ]
        out: dict[str, Any] = {"BudgetPerformanceHistory": {"BudgetedAndActualAmountsList": listing}}
        if offset + self.PAGE < len(inside):
            out["NextToken"] = str(offset + self.PAGE)
        return out


def test_budget_below_real_spend_is_flagged(aws: None, make_ctx: MakeCtx) -> None:
    _budget("account-cap", "500", "900", forecast="1000")
    _budget("fine", "2000", "900", forecast="1000")

    (finding,) = BudgetNoise().run(make_ctx(), "us-east-1")

    assert finding.severity is Severity.HIGH
    assert finding.resource == "budget/account-cap"
    assert "limit 500 USD" in finding.title and "actual 900" in finding.title
    assert "1,100 USD" in finding.fix  # 1000 forecast * 1.10, rounded up to a multiple of 50


def test_only_forecast_over_limit_is_medium(aws: None, make_ctx: MakeCtx) -> None:
    _budget("forecast-only", "1000", "400", forecast="1200")
    (finding,) = BudgetNoise().run(make_ctx(), "us-east-1")
    assert finding.severity is Severity.MEDIUM


def test_chronic_overspend_from_history(aws: None, make_ctx: MakeCtx) -> None:
    _budget("chronic", "500", "100")  # this month looks fine, history does not
    real = boto3.client("budgets", "us-east-1")
    rows = [
        (date(2026, 2, 1), "500", "600"),
        (date(2026, 3, 1), "500", "700"),
        (date(2026, 4, 1), "500", "800"),
        (date(2026, 5, 1), "500", "300"),
    ]
    (finding,) = BudgetNoise().run(make_ctx(budgets=FakeBudgets(real, rows)), "us-east-1")
    assert "over limit in 3 of the last 4 months" in finding.title
    assert finding.title.startswith("Budget chronic was over its limit in most recent months")


def test_history_counts_the_newest_full_months_in_any_order() -> None:
    today = date(2026, 6, 15)
    # 9 months of rows served newest first: two too old, one in progress. Only Dec to May may count.
    over = {date(2025, 10, 1), date(2025, 11, 1), date(2026, 6, 1)}  # too old, or still in progress
    months = [date(2025, 10, 1), date(2025, 11, 1), date(2025, 12, 1)] + [date(2026, m, 1) for m in range(1, 7)]
    rows = [(m, "100", "500" if m in over else "50") for m in reversed(months)]
    fake = FakeBudgets(None, rows)

    assert months_over_limit(fake, ACCOUNT, "b", 6, today) == (0, 6)

    request = fake.calls[0]["TimePeriod"]
    assert request["Start"] == datetime(2025, 12, 1, tzinfo=UTC)
    assert request["End"] == datetime(2026, 6, 1, tzinfo=UTC)
    assert len(fake.calls) == 3  # six rows, two per page: NextToken is followed


def test_history_window_crosses_the_year_boundary() -> None:
    fake = FakeBudgets(None, [(date(2025, 12, 1), "100", "500"), (date(2026, 1, 1), "100", "500")])
    assert months_over_limit(fake, ACCOUNT, "b", 2, date(2026, 2, 3)) == (2, 2)
    assert fake.calls[0]["TimePeriod"]["Start"] == datetime(2025, 12, 1, tzinfo=UTC)


def test_history_unavailable_returns_none(aws: None) -> None:
    # moto does not implement the call, which is the same shape as an API error for us.
    client = boto3.client("budgets", "us-east-1")
    assert months_over_limit(client, ACCOUNT, "x", 6, date(2026, 6, 15)) is None


def test_missing_anomaly_subscription_is_flagged(make_ctx: MakeCtx) -> None:
    class Ce:
        def get_anomaly_subscriptions(self) -> dict[str, Any]:
            return {"AnomalySubscriptions": []}

    (finding,) = AnomalyDetection().run(make_ctx(ce=Ce()), "us-east-1")
    assert finding.severity is Severity.MEDIUM


def test_existing_anomaly_subscription_is_fine(make_ctx: MakeCtx) -> None:
    class Ce:
        def get_anomaly_subscriptions(self) -> dict[str, Any]:
            return {"AnomalySubscriptions": [{"SubscriptionArn": "arn"}]}

    assert AnomalyDetection().run(make_ctx(ce=Ce()), "us-east-1") == []
