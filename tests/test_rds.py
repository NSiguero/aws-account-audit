from __future__ import annotations

from datetime import UTC, datetime, timedelta

import boto3

from aws_audit.checks.rds import RdsOldManualSnapshots
from aws_audit.models import Severity
from conftest import REGION, MakeCtx


def _instance_with_snapshots(count: int, storage: int = 100) -> None:
    rds = boto3.client("rds", REGION)
    rds.create_db_instance(
        DBInstanceIdentifier="db1",
        DBInstanceClass="db.t3.micro",
        Engine="postgres",
        MasterUsername="admin",
        MasterUserPassword="not-a-real-password",
        AllocatedStorage=storage,
    )
    for i in range(count):
        rds.create_db_snapshot(DBInstanceIdentifier="db1", DBSnapshotIdentifier=f"manual-{i:03d}")


def test_recent_snapshots_are_not_flagged(aws: None, make_ctx: MakeCtx) -> None:
    _instance_with_snapshots(3)
    # moto stamps snapshots with the real clock, so "now" here is the real now.
    assert RdsOldManualSnapshots().run(make_ctx(now=datetime.now(UTC)), REGION) == []


def test_old_snapshots_are_counted_and_priced(aws: None, make_ctx: MakeCtx) -> None:
    _instance_with_snapshots(25)
    ctx = make_ctx(now=datetime.now(UTC) + timedelta(days=90))

    (finding,) = RdsOldManualSnapshots().run(ctx, REGION)

    assert finding.severity is Severity.MEDIUM
    assert "25 manual snapshots older than 30 days (2500 GB allocated)" in finding.title
    assert finding.monthly_cost_usd == round(2500 * ctx.prices.rds_snapshot_per_gb_month, 2)
    assert "Oldest: manual-" in finding.why


def test_few_old_snapshots_are_low(aws: None, make_ctx: MakeCtx) -> None:
    _instance_with_snapshots(2, storage=20)
    (finding,) = RdsOldManualSnapshots().run(make_ctx(now=datetime.now(UTC) + timedelta(days=60)), REGION)
    assert finding.severity is Severity.LOW


def test_aurora_cluster_snapshots_are_included(aws: None, make_ctx: MakeCtx) -> None:
    rds = boto3.client("rds", REGION)
    rds.create_db_cluster(
        DBClusterIdentifier="c1",
        Engine="aurora-postgresql",
        MasterUsername="admin",
        MasterUserPassword="not-a-real-password",
    )
    rds.create_db_cluster_snapshot(DBClusterIdentifier="c1", DBClusterSnapshotIdentifier="c1-manual")
    ctx = make_ctx(now=datetime.now(UTC) + timedelta(days=45))
    (finding,) = RdsOldManualSnapshots().run(ctx, REGION)
    assert "1 manual snapshots" in finding.title
    assert "1 Aurora cluster snapshot(s) not priced" in finding.title
    assert finding.monthly_cost_usd == 0
    assert "describe-db-cluster-snapshots" in finding.fix
