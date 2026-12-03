from __future__ import annotations

import boto3
from moto.sns.models import sns_backends

from aws_audit.checks.sns import SnsConfirmedSubscribers
from aws_audit.models import Severity
from conftest import REGION, MakeCtx


def _mark_pending(topic_arn: str) -> None:
    """moto confirms email subscriptions at once; real AWS leaves them pending."""
    backend = sns_backends["123456789012"][REGION]
    for sub in backend.subscriptions.values():
        if sub.topic.arn == topic_arn:
            sub.arn = "PendingConfirmation"


def test_flags_topics_without_confirmed_subscribers(aws: None, make_ctx: MakeCtx) -> None:
    sns = boto3.client("sns", REGION)
    cw = boto3.client("cloudwatch", REGION)
    healthy = sns.create_topic(Name="ok-alarms")["TopicArn"]
    sns.subscribe(TopicArn=healthy, Protocol="email", Endpoint="ops@example.com")
    empty = sns.create_topic(Name="empty-alarms")["TopicArn"]
    pending = sns.create_topic(Name="pending-alarms")["TopicArn"]
    sns.subscribe(TopicArn=pending, Protocol="email", Endpoint="late@example.com")
    _mark_pending(pending)
    for name, topic in (("cpu-empty", empty), ("cpu-pending", pending)):
        cw.put_metric_alarm(
            AlarmName=name,
            MetricName="CPUUtilization",
            Namespace="AWS/ECS",
            Statistic="Average",
            Period=60,
            EvaluationPeriods=1,
            Threshold=90,
            ComparisonOperator="GreaterThanThreshold",
            AlarmActions=[topic],
        )

    findings = SnsConfirmedSubscribers().run(make_ctx(), REGION)

    by_topic = {f.resource.rsplit(":", 1)[-1]: f for f in findings}
    assert set(by_topic) == {"empty-alarms", "pending-alarms"}
    assert by_topic["empty-alarms"].severity is Severity.CRITICAL
    assert "no subscriptions at all" in by_topic["empty-alarms"].why
    assert "pending confirmation" in by_topic["pending-alarms"].why
    assert "1 CloudWatch alarm" in by_topic["pending-alarms"].why


def test_unused_empty_topic_is_medium(aws: None, make_ctx: MakeCtx) -> None:
    boto3.client("sns", REGION).create_topic(Name="spare")
    (finding,) = SnsConfirmedSubscribers().run(make_ctx(), REGION)
    assert finding.severity is Severity.MEDIUM
    assert "No CloudWatch alarm references it" in finding.why


def test_ok_and_insufficient_data_actions_count_as_usage(aws: None, make_ctx: MakeCtx) -> None:
    topic = boto3.client("sns", REGION).create_topic(Name="recovery")["TopicArn"]
    boto3.client("cloudwatch", REGION).put_metric_alarm(
        AlarmName="cpu",
        MetricName="CPUUtilization",
        Namespace="AWS/ECS",
        Statistic="Average",
        Period=60,
        EvaluationPeriods=1,
        Threshold=90,
        ComparisonOperator="GreaterThanThreshold",
        OKActions=[topic],
        InsufficientDataActions=[topic],
    )
    (finding,) = SnsConfirmedSubscribers().run(make_ctx(), REGION)
    assert finding.severity is Severity.CRITICAL
    assert "1 CloudWatch alarm" in finding.why  # one alarm, counted once
