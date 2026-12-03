"""Old manual RDS snapshots: they never expire on their own."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from aws_audit.context import AuditContext
from aws_audit.models import Check, Finding, Severity

# (describe method, response key, identifier key)
KINDS = (
    ("describe_db_snapshots", "DBSnapshots", "DBSnapshotIdentifier"),
    ("describe_db_cluster_snapshots", "DBClusterSnapshots", "DBClusterSnapshotIdentifier"),
)
BULK_THRESHOLD = 20  # this many stale snapshots or more is MEDIUM, fewer is LOW.


class RdsOldManualSnapshots(Check):
    name = "rds"
    description = "Manual RDS snapshots older than N days (count, GB, estimated cost)"

    def run(self, ctx: AuditContext, region: str) -> list[Finding]:
        rds = ctx.client("rds", region)
        cutoff = ctx.now() - timedelta(days=ctx.settings.snapshot_age_days)
        old: list[dict[str, Any]] = []
        for method, key, id_key in KINDS:
            for page in rds.get_paginator(method).paginate(SnapshotType="manual"):
                for snap in page[key]:
                    created = snap.get("SnapshotCreateTime")
                    if created and created < cutoff:
                        # Aurora reports about 1 GB whatever it stores, so it is counted but not priced.
                        aurora = key == "DBClusterSnapshots"
                        gb = 0 if aurora else snap.get("AllocatedStorage", 0)
                        old.append({"id": snap[id_key], "gb": gb, "at": created, "aurora": aurora})
        if not old:
            return []
        gb = sum(s["gb"] for s in old)
        aurora_count = sum(1 for s in old if s["aurora"])
        aurora_note = f", {aurora_count} Aurora cluster snapshot(s) not priced" if aurora_count else ""
        cost = gb * ctx.prices.rds_snapshot_per_gb_month
        oldest = min(old, key=lambda s: s["at"])
        return [
            Finding(
                check=self.name,
                severity=Severity.MEDIUM if len(old) >= BULK_THRESHOLD else Severity.LOW,
                resource=f"{len(old)} manual snapshots in {region}",
                region=region,
                title=(
                    f"{len(old)} manual snapshots older than {ctx.settings.snapshot_age_days} days "
                    f"({gb} GB allocated{aurora_note})"
                ),
                why=(
                    "Manual snapshots are kept until someone deletes them. The estimate uses allocated GB, "
                    "an upper bound for instance snapshots because they are incremental. Aurora cluster snapshots "
                    "report no meaningful size and are left out of the cost. "
                    f"Oldest: {oldest['id']} from {oldest['at']:%Y-%m-%d}."
                ),
                fix=(
                    f"aws rds describe-db-snapshots --snapshot-type manual --region {region} "
                    f"--query \"DBSnapshots[?SnapshotCreateTime<'{cutoff:%Y-%m-%d}'].DBSnapshotIdentifier\" "
                    "--output text  # review, then aws rds delete-db-snapshot for each. "
                    f"Aurora: aws rds describe-db-cluster-snapshots --snapshot-type manual --region {region}, "
                    "then aws rds delete-db-cluster-snapshot. "
                    "Longer term: AWS Backup with a lifecycle rule instead of manual snapshots."
                ),
                monthly_cost_usd=round(cost, 2),
            )
        ]
