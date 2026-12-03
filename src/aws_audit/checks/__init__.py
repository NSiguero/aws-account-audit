"""Check registry. To add a check: write a Check subclass and append it here."""

from __future__ import annotations

from aws_audit.checks.budgets import AnomalyDetection, BudgetNoise
from aws_audit.checks.cost_explorer import CostByProjectTag
from aws_audit.checks.ecs import EcsTagPropagation
from aws_audit.checks.elb import LowTrafficLoadBalancers
from aws_audit.checks.ipv4 import PublicIpv4
from aws_audit.checks.rds import RdsOldManualSnapshots
from aws_audit.checks.sns import SnsConfirmedSubscribers
from aws_audit.models import Check

ALL_CHECKS: list[Check] = [
    SnsConfirmedSubscribers(),
    EcsTagPropagation(),
    RdsOldManualSnapshots(),
    BudgetNoise(),
    AnomalyDetection(),
    LowTrafficLoadBalancers(),
    PublicIpv4(),
    CostByProjectTag(),
]


def select_checks(names: list[str] | None) -> list[Check]:
    if not names:
        return list(ALL_CHECKS)
    by_name = {c.name: c for c in ALL_CHECKS}
    unknown = [n for n in names if n not in by_name]
    if unknown:
        raise ValueError(f"unknown check(s) {unknown}; available: {sorted(by_name)}")
    return [by_name[n] for n in names]
