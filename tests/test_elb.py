from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import boto3

from aws_audit.checks.elb import LowTrafficLoadBalancers, observed_days
from aws_audit.models import Severity
from conftest import REGION, MakeCtx

NOW = datetime(2026, 6, 15, tzinfo=UTC)


def test_observed_days_shrinks_for_new_load_balancers() -> None:
    assert observed_days(None, NOW, 14) == 14
    assert observed_days(NOW - timedelta(days=90), NOW, 14) == 14
    assert observed_days(NOW - timedelta(days=4), NOW, 14) == 4
    assert observed_days(NOW - timedelta(hours=1), NOW, 14) == 1  # never divide by less than a day


class _AgedElb:
    """moto stamps load balancers with the real clock, so make them look old enough."""

    def __init__(self, real: Any, age_days: int) -> None:
        self._real, self._age = real, age_days

    def get_paginator(self, name: str) -> Any:
        real, age = self._real.get_paginator(name), self._age

        class Pages:
            def paginate(self) -> Any:
                for page in real.paginate():
                    for lb in page["LoadBalancers"]:
                        lb["CreatedTime"] = datetime.now(UTC) - timedelta(days=age)
                    yield page

        return Pages()


def _aged(age_days: int = 60) -> Any:
    return _AgedElb(boto3.client("elbv2", REGION), age_days)


def _alb(name: str) -> str:
    ec2 = boto3.client("ec2", REGION)
    elb = boto3.client("elbv2", REGION)
    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    subnets = [
        ec2.create_subnet(VpcId=vpc, CidrBlock=f"10.0.{i}.0/24", AvailabilityZone=f"{REGION}{az}")["Subnet"]["SubnetId"]
        for i, az in enumerate("ab")
    ]
    return elb.create_load_balancer(Name=name, Subnets=subnets, Type="application")["LoadBalancers"][0][
        "LoadBalancerArn"
    ]


def _requests(arn: str, per_day: int, days: int = 14) -> None:
    dimension = arn.split("loadbalancer/", 1)[1]
    cw = boto3.client("cloudwatch", REGION)
    now = datetime.now(UTC)
    for d in range(days):
        cw.put_metric_data(
            Namespace="AWS/ApplicationELB",
            MetricData=[
                {
                    "MetricName": "RequestCount",
                    "Value": per_day,
                    "Unit": "Count",
                    "Dimensions": [{"Name": "LoadBalancer", "Value": dimension}],
                    "Timestamp": now - timedelta(days=d, hours=1),
                }
            ],
        )


def test_low_traffic_lb_is_flagged_with_fixed_cost(aws: None, make_ctx: MakeCtx) -> None:
    quiet = _alb("quiet")
    _requests(quiet, per_day=18)
    ctx = make_ctx(now=datetime.now(UTC), elbv2=_aged())

    (finding,) = LowTrafficLoadBalancers().run(ctx, REGION)

    assert finding.severity is Severity.MEDIUM
    assert "18 requests/day over 14 days" in finding.title
    assert finding.monthly_cost_usd == round(ctx.prices.lb_per_month("application"), 2)
    assert quiet in finding.fix


def test_busy_lb_is_not_flagged(aws: None, make_ctx: MakeCtx) -> None:
    busy = _alb("busy")
    _requests(busy, per_day=50_000)
    assert LowTrafficLoadBalancers().run(make_ctx(now=datetime.now(UTC), elbv2=_aged()), REGION) == []


def test_lb_with_no_metrics_counts_as_zero_traffic(aws: None, make_ctx: MakeCtx) -> None:
    _alb("idle")
    (finding,) = LowTrafficLoadBalancers().run(make_ctx(now=datetime.now(UTC), elbv2=_aged()), REGION)
    assert "0 requests/day" in finding.title


def test_new_lb_is_judged_on_its_own_age(aws: None, make_ctx: MakeCtx) -> None:
    fresh = _alb("fresh")
    _requests(fresh, per_day=200, days=3)  # 600 requests in 3 days: 43/day over 14 days, 200/day over its life
    ctx = make_ctx(now=datetime.now(UTC), elbv2=_aged(age_days=3))
    assert LowTrafficLoadBalancers().run(ctx, REGION) == []
