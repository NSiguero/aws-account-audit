"""SNS topics that cannot reach anybody."""

from __future__ import annotations

from collections import Counter

from aws_audit.context import AuditContext
from aws_audit.models import Check, Finding, Severity

PENDING = "PendingConfirmation"
DELETED = "Deleted"


def _alarm_topic_usage(ctx: AuditContext, region: str) -> Counter[str]:
    """How many CloudWatch alarms notify each SNS topic ARN."""
    usage: Counter[str] = Counter()
    cw = ctx.client("cloudwatch", region)
    for page in cw.get_paginator("describe_alarms").paginate():
        for alarm in (*page.get("MetricAlarms", []), *page.get("CompositeAlarms", [])):
            actions = (
                *alarm.get("AlarmActions", []),
                *alarm.get("OKActions", []),
                *alarm.get("InsufficientDataActions", []),
            )
            usage.update({arn for arn in actions if ":sns:" in arn})
    return usage


class SnsConfirmedSubscribers(Check):
    name = "sns"
    description = "SNS topics with no confirmed subscription (alarms reach nobody)"

    def run(self, ctx: AuditContext, region: str) -> list[Finding]:
        sns = ctx.client("sns", region)
        usage = _alarm_topic_usage(ctx, region)
        findings: list[Finding] = []
        for page in sns.get_paginator("list_topics").paginate():
            for topic in page["Topics"]:
                arn = topic["TopicArn"]
                subs: list[str] = []
                paginator = sns.get_paginator("list_subscriptions_by_topic")
                for sub_page in paginator.paginate(TopicArn=arn):
                    subs += [s["SubscriptionArn"] for s in sub_page["Subscriptions"]]
                confirmed = [s for s in subs if s not in (PENDING, DELETED)]
                if confirmed:
                    continue
                pending = sum(1 for s in subs if s == PENDING)
                findings.append(self._finding(arn, region, pending, usage[arn]))
        return findings

    def _finding(self, arn: str, region: str, pending: int, alarms: int) -> Finding:
        name = arn.rsplit(":", 1)[-1]
        if pending:
            state = f"{pending} subscription(s) still pending confirmation (email links expire after about 3 days)"
        else:
            state = "no subscriptions at all"
        if alarms:
            used = f"{alarms} CloudWatch alarm(s) publish here, so those alarms reach nobody."
        else:
            used = (
                "No CloudWatch alarm references it, but EventBridge rules or Budgets notifications may "
                "still publish here, and any alarm added later would go nowhere."
            )
        return Finding(
            check=self.name,
            severity=Severity.CRITICAL if alarms else Severity.MEDIUM,
            resource=arn,
            region=region,
            title=f"Topic {name}: zero confirmed subscribers",
            why=f"{state}. {used}",
            fix=(
                f"aws sns subscribe --topic-arn {arn} --protocol email "
                f"--notification-endpoint <address> --region {region}  # then click the confirmation link. "
                "Terraform: aws_sns_topic_subscription (email still needs a manual confirm; "
                "a chat webhook or Lambda endpoint is easier to keep confirmed)."
            ),
        )
