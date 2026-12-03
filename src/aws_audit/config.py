"""Prices and thresholds. Everything tunable lives here, nothing is hardcoded in the checks."""

from __future__ import annotations

import json
from dataclasses import dataclass, fields, replace
from pathlib import Path

HOURS_PER_MONTH = 730
GLOBAL_REGION = "us-east-1"  # Budgets and Cost Explorer endpoints live here.


@dataclass(frozen=True)
class Prices:
    """Approximate list prices in USD, us-east-1 / eu-west-1 level. Override with --prices."""

    public_ipv4_per_hour: float = 0.005
    alb_per_hour: float = 0.0225
    nlb_per_hour: float = 0.0225
    rds_snapshot_per_gb_month: float = 0.095

    @property
    def public_ipv4_per_month(self) -> float:
        return self.public_ipv4_per_hour * HOURS_PER_MONTH

    def lb_per_month(self, lb_type: str) -> float:
        hourly = self.nlb_per_hour if lb_type == "network" else self.alb_per_hour
        return hourly * HOURS_PER_MONTH

    @classmethod
    def from_file(cls, path: Path) -> Prices:
        data = json.loads(path.read_text(encoding="utf-8"))
        known = {f.name for f in fields(cls)}
        unknown = set(data) - known
        if unknown:
            raise ValueError(f"unknown price keys: {sorted(unknown)}")
        return replace(cls(), **{k: float(v) for k, v in data.items()})


@dataclass(frozen=True)
class Settings:
    snapshot_age_days: int = 30
    lb_lookback_days: int = 14
    lb_low_requests_per_day: float = 100.0
    tag_key: str = "Project"
    untagged_share_threshold: float = 0.10
    untagged_share_high: float = 0.25
    budget_headroom: float = 1.10  # suggested new limit = forecast * headroom
    budget_history_months: int = 6
    budget_noisy_months: int = 3  # over limit in this many recent months = permanent noise
