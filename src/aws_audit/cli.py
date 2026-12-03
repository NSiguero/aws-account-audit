"""Command line entry point: aws-audit."""

from __future__ import annotations

import argparse
import sys
from dataclasses import replace
from pathlib import Path

import boto3
from botocore.exceptions import BotoCoreError, ClientError, ProfileNotFound

from aws_audit import __version__
from aws_audit.checks import ALL_CHECKS, select_checks
from aws_audit.config import Prices, Settings
from aws_audit.context import AuditContext
from aws_audit.models import Severity
from aws_audit.report import RENDERERS, redact_account_ids
from aws_audit.runner import run_checks


def _positive_int(text: str) -> int:
    value = int(text)
    if value <= 0:
        raise argparse.ArgumentTypeError("must be greater than zero")
    return value


def _positive_float(text: str) -> float:
    value = float(text)
    if not value > 0:
        raise argparse.ArgumentTypeError("must be greater than zero")
    return value


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="aws-audit", description="Read-only AWS account audit.")
    p.add_argument(
        "--region",
        "-r",
        action="append",
        dest="regions",
        metavar="REGION",
        help="region to audit, repeatable (default: the profile's region)",
    )
    p.add_argument("--profile", help="AWS profile name")
    p.add_argument(
        "--check",
        "-c",
        action="append",
        dest="checks",
        metavar="NAME",
        help=f"run only this check, repeatable. Available: {', '.join(c.name for c in ALL_CHECKS)}",
    )
    p.add_argument("--format", "-f", choices=sorted(RENDERERS), default="table")
    p.add_argument("--output", "-o", type=Path, help="write the report to a file instead of stdout")
    p.add_argument("--min-severity", default="info", help="hide findings below this level (default: info)")
    p.add_argument("--fail-on", metavar="SEVERITY", help="exit 1 if any finding is at or above this level")
    p.add_argument("--redact", action="store_true", help="mask 12 digit account ids in the output")
    p.add_argument("--prices", type=Path, help="JSON file overriding the default price table")
    p.add_argument("--snapshot-age-days", type=_positive_int, help="RDS snapshots older than this are stale")
    p.add_argument("--lb-low-requests-per-day", type=_positive_float, help="LBs below this average are flagged")
    p.add_argument("--tag-key", help="cost allocation tag to group by (default: Project)")
    p.add_argument("--list-checks", action="store_true", help="list available checks and exit")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def _settings(args: argparse.Namespace) -> Settings:
    s = Settings()
    overrides = {
        "snapshot_age_days": args.snapshot_age_days,
        "lb_low_requests_per_day": args.lb_low_requests_per_day,
        "tag_key": args.tag_key,
    }
    return replace(s, **{k: v for k, v in overrides.items() if v is not None})


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.list_checks:
        for c in ALL_CHECKS:
            print(f"{c.name:8} {'regional' if c.regional else 'global':9} {c.description}")
        return 0
    try:
        min_sev = Severity.parse(args.min_severity)
        fail_on = Severity.parse(args.fail_on) if args.fail_on else None
        checks = select_checks(args.checks)
        prices = Prices.from_file(args.prices) if args.prices else Prices()
        session = boto3.Session(profile_name=args.profile)
    except (ValueError, ProfileNotFound, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    regions = args.regions or ([session.region_name] if session.region_name else [])
    if not regions:
        print("error: no region given and none configured; pass --region", file=sys.stderr)
        return 2

    ctx = AuditContext(session=session, regions=regions, prices=prices, settings=_settings(args))
    if args.output and not args.output.resolve().parent.is_dir():
        print(f"error: output folder does not exist: {args.output.resolve().parent}", file=sys.stderr)
        return 2
    # Fail fast on a broken login: otherwise every check would be skipped and the run would look clean.
    try:
        ctx.account_id()
    except (BotoCoreError, ClientError) as exc:
        print(f"error: cannot authenticate to AWS ({exc}). Check your credentials, profile or token.", file=sys.stderr)
        return 2
    result = run_checks(ctx, checks)
    findings = result.ranked(min_sev)
    text = RENDERERS[args.format](result, findings)
    if args.redact:
        text = redact_account_ids(text)
    try:
        if args.output:
            args.output.write_text(text, encoding="utf-8")
        else:
            sys.stdout.write(text)
    except OSError as exc:
        print(f"error: cannot write the report: {exc}", file=sys.stderr)
        return 2
    if result.all_skipped:
        print("error: every check was skipped, so nothing was audited (see Skipped in the report)", file=sys.stderr)
        return 2
    if fail_on is not None and any(f.severity >= fail_on for f in findings):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
