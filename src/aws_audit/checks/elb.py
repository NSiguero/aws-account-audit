"""Load balancers that cost a fixed monthly fee and serve almost nothing."""

from __future__ import annotations

import math
from datetime import datetime, timedelta
from typing import Any

from aws_audit.context import AuditContext
from aws_audit.models import Check, Finding, Severity

# load balancer type -> (CloudWatch namespace, traffic metric)
TRAFFIC_METRICS = {
    "application": ("AWS/ApplicationELB", "RequestCount"),
    "network": ("AWS/NetworkELB", "NewFlowCount"),
}


def total_traffic(cw: Any, lb_arn: str, lb_type: str, days: int, now: Any) -> float:
    namespace, metric = TRAFFIC_METRICS[lb_type]
    dimension = lb_arn.split("loadbalancer/", 1)[1]
    resp = cw.get_metric_statistics(
        Namespace=namespace,
        MetricName=metric,
        Dimensions=[{"Name": "LoadBalancer", "Value": dimension}],
        StartTime=now - timedelta(days=days),
        EndTime=now,
        Period=86400,
        Statistics=["Sum"],
    )
    return float(sum(dp["Sum"] for dp in resp.get("Datapoints", [])))


def observed_days(created: datetime | None, now: datetime, lookback_days: int) -> float:
    """Days of traffic the load balancer could have had: a new LB is not compared with a full window."""
    if created is None:
        return float(lookback_days)
    return min(float(lookback_days), max((now - created).total_seconds() / 86400, 1.0))


class LowTrafficLoadBalancers(Check):
    name = "elb"
    description = "Load balancers with very low traffic over the lookback window"

    def run(self, ctx: AuditContext, region: str) -> list[Finding]:
        elb = ctx.client("elbv2", region)
        cw = ctx.client("cloudwatch", region)
        days = ctx.settings.lb_lookback_days
        findings: list[Finding] = []
        for page in elb.get_paginator("describe_load_balancers").paginate():
            for lb in page["LoadBalancers"]:
                lb_type = lb.get("Type", "application")
                if lb_type not in TRAFFIC_METRICS:
                    continue
                total = total_traffic(cw, lb["LoadBalancerArn"], lb_type, days, ctx.now())
                window = observed_days(lb.get("CreatedTime"), ctx.now(), days)
                per_day = total / window
                if per_day >= ctx.settings.lb_low_requests_per_day:
                    continue
                unit = "requests" if lb_type == "application" else "new flows"
                findings.append(
                    Finding(
                        check=self.name,
                        severity=Severity.MEDIUM,
                        resource=lb["LoadBalancerArn"],
                        region=region,
                        title=(
                            f"{lb_type.capitalize()} LB {lb['LoadBalancerName']}: "
                            f"about {per_day:,.0f} {unit}/day over {math.ceil(window)} days"
                        ),
                        why=(
                            "A load balancer bills hourly whether or not it serves traffic. This one "
                            "handles little enough that its listener rules could live on another LB."
                            " Estimate is the fixed hourly fee only, without traffic units."
                        ),
                        fix=(
                            "Move its target groups behind a shared LB (host-based listener rules), check "
                            "nothing else points at its DNS name, then "
                            f"aws elbv2 delete-load-balancer --load-balancer-arn {lb['LoadBalancerArn']} "
                            f"--region {region}. Terraform: remove the aws_lb resource."
                        ),
                        monthly_cost_usd=round(ctx.prices.lb_per_month(lb_type), 2),
                    )
                )
        return findings
