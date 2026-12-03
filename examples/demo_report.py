"""Builds a throwaway fake AWS account with moto, audits it and prints a redacted markdown report.

No credentials or network needed. Needs the dev extras (moto):

    python examples/demo_report.py > docs/sample-report.md
"""

from __future__ import annotations

import os
from datetime import UTC, datetime, timedelta

import boto3
from moto import mock_aws

from aws_audit.checks import ALL_CHECKS
from aws_audit.context import AuditContext
from aws_audit.report import redact_account_ids, render_markdown
from aws_audit.runner import run_checks

REGION = "eu-west-1"
SIMULATED_DAYS_LATER = 60  # moto stamps resources with today, so the audit "happens" later


def _seed(now: datetime) -> None:
    sns = boto3.client("sns", REGION)
    cw = boto3.client("cloudwatch", REGION)
    ec2 = boto3.client("ec2", REGION)
    rds = boto3.client("rds", REGION)
    elb = boto3.client("elbv2", REGION)

    alarms = sns.create_topic(Name="prod-alarms")["TopicArn"]  # nobody subscribed
    cw.put_metric_alarm(
        AlarmName="api-cpu-high",
        MetricName="CPUUtilization",
        Namespace="AWS/ECS",
        Statistic="Average",
        Period=60,
        EvaluationPeriods=1,
        Threshold=90,
        ComparisonOperator="GreaterThanThreshold",
        AlarmActions=[alarms],
    )
    healthy = sns.create_topic(Name="ops-alerts")["TopicArn"]
    sns.subscribe(TopicArn=healthy, Protocol="email", Endpoint="ops@example.com")

    for _ in range(3):
        ec2.allocate_address(Domain="vpc")  # allocated, attached to nothing

    rds.create_db_instance(
        DBInstanceIdentifier="shop-db",
        DBInstanceClass="db.t3.micro",
        Engine="postgres",
        MasterUsername="admin",
        MasterUserPassword="demo-not-a-secret",
        AllocatedStorage=100,
    )
    for i in range(24):
        rds.create_db_snapshot(DBInstanceIdentifier="shop-db", DBSnapshotIdentifier=f"manual-{i:03d}")

    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    subnets = [
        ec2.create_subnet(VpcId=vpc, CidrBlock=f"10.0.{i}.0/24", AvailabilityZone=f"{REGION}{az}")["Subnet"]["SubnetId"]
        for i, az in enumerate("ab")
    ]
    arn = elb.create_load_balancer(Name="legacy-shop", Subnets=subnets, Type="application")["LoadBalancers"][0][
        "LoadBalancerArn"
    ]
    dimension = arn.split("loadbalancer/", 1)[1]
    for day in range(14):
        cw.put_metric_data(
            Namespace="AWS/ApplicationELB",
            MetricData=[
                {
                    "MetricName": "RequestCount",
                    "Value": 18,
                    "Unit": "Count",
                    "Dimensions": [{"Name": "LoadBalancer", "Value": dimension}],
                    "Timestamp": now - timedelta(days=day, hours=1),
                }
            ],
        )

    boto3.client("budgets", "us-east-1").create_budget(
        AccountId="123456789012",
        Budget={
            "BudgetName": "account-cap",
            "BudgetType": "COST",
            "TimeUnit": "MONTHLY",
            "BudgetLimit": {"Amount": "500", "Unit": "USD"},
            "CalculatedSpend": {
                "ActualSpend": {"Amount": "900", "Unit": "USD"},
                "ForecastedSpend": {"Amount": "1000", "Unit": "USD"},
            },
        },
    )


def main() -> str:
    for key, value in {
        "AWS_ACCESS_KEY_ID": "testing",
        "AWS_SECRET_ACCESS_KEY": "testing",
        "AWS_DEFAULT_REGION": REGION,
    }.items():
        os.environ[key] = value
    now = datetime.now(UTC) + timedelta(days=SIMULATED_DAYS_LATER)
    with mock_aws():
        _seed(now)
        ctx = AuditContext(session=boto3.Session(region_name=REGION), regions=[REGION], now=lambda: now)
        result = run_checks(ctx, list(ALL_CHECKS))
    return redact_account_ids(render_markdown(result, result.ranked()))


if __name__ == "__main__":
    print(main(), end="")
