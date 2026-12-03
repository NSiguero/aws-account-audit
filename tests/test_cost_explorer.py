"""moto has no useful Cost Explorer data, so the client is a hand-written stub."""

from __future__ import annotations

from datetime import UTC, date, datetime
from typing import Any

import pytest
from botocore.exceptions import ClientError

from aws_audit.checks.cost_explorer import CostByProjectTag, last_full_month, parse_groups
from aws_audit.models import CheckSkipped, Severity
from conftest import MakeCtx


def _group(key: str, amount: str) -> dict[str, Any]:
    return {"Keys": [key], "Metrics": {"UnblendedCost": {"Amount": amount, "Unit": "USD"}}}


class FakeCe:
    def __init__(self, groups: list[dict[str, Any]]) -> None:
        self.groups, self.calls = groups, []

    def get_cost_and_usage(self, **kwargs: Any) -> dict[str, Any]:
        self.calls.append(kwargs)
        return {"ResultsByTime": [{"Groups": self.groups}]}


def test_last_full_month_handles_year_boundary() -> None:
    assert last_full_month(date(2027, 1, 9)) == (date(2026, 12, 1), date(2027, 1, 1))
    assert last_full_month(date(2026, 6, 15)) == (date(2026, 5, 1), date(2026, 6, 1))


def test_parse_groups_treats_empty_value_as_untagged() -> None:
    tagged, untagged = parse_groups(
        [_group("Project$shop", "100"), _group("Project$", "40"), _group("Project$blog", "10")], "Project"
    )
    assert tagged == {"shop": 100.0, "blog": 10.0}
    assert untagged == 40.0


def test_large_untagged_share_is_high(make_ctx: MakeCtx) -> None:
    ce = FakeCe([_group("Project$shop", "600"), _group("Project$", "320")])
    (finding,) = CostByProjectTag().run(make_ctx(ce=ce), "us-east-1")
    assert finding.severity is Severity.HIGH
    assert finding.monthly_cost_usd == 320.0
    assert "35% of 920 USD" in finding.title
    assert "shop 600" in finding.why
    call = ce.calls[0]
    assert call["TimePeriod"] == {"Start": "2026-05-01", "End": "2026-06-01"}
    assert call["GroupBy"] == [{"Type": "TAG", "Key": "Project"}]


def test_small_untagged_share_is_info(make_ctx: MakeCtx) -> None:
    ce = FakeCe([_group("Project$shop", "950"), _group("Project$", "50")])
    (finding,) = CostByProjectTag().run(make_ctx(ce=ce), "us-east-1")
    assert finding.severity is Severity.INFO


def test_cost_explorer_not_enabled_is_skipped(make_ctx: MakeCtx) -> None:
    class Disabled:
        def get_cost_and_usage(self, **_: Any) -> dict[str, Any]:
            raise ClientError({"Error": {"Code": "DataUnavailableException", "Message": "off"}}, "GetCostAndUsage")

    with pytest.raises(CheckSkipped):
        CostByProjectTag().run(make_ctx(now=datetime(2026, 6, 15, tzinfo=UTC), ce=Disabled()), "us-east-1")


def test_every_cost_explorer_page_is_read(make_ctx: MakeCtx) -> None:
    class PagedCe:
        def __init__(self) -> None:
            self.calls: list[dict[str, Any]] = []

        def get_cost_and_usage(self, **kwargs: Any) -> dict[str, Any]:
            self.calls.append(kwargs)
            if "NextPageToken" not in kwargs:
                return {"ResultsByTime": [{"Groups": [_group("Project$shop", "600")]}], "NextPageToken": "p2"}
            return {"ResultsByTime": [{"Groups": [_group("Project$", "400")]}]}

    ce = PagedCe()
    (finding,) = CostByProjectTag().run(make_ctx(ce=ce), "us-east-1")
    assert len(ce.calls) == 2
    assert finding.monthly_cost_usd == 400.0
    assert "40% of 1,000 USD" in finding.title
