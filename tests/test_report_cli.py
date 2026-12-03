from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from aws_audit.checks import ALL_CHECKS, select_checks
from aws_audit.cli import main
from aws_audit.config import Prices
from aws_audit.models import Finding, Severity, Skipped
from aws_audit.report import redact_account_ids, render_json, render_markdown, render_table
from aws_audit.runner import AuditResult


def _result() -> AuditResult:
    return AuditResult(
        regions=["eu-west-1"],
        findings=[
            Finding("rds", Severity.LOW, "r1", "Old snapshots", "why r1", "fix r1", "eu-west-1", 20.0),
            Finding(
                "sns",
                Severity.CRITICAL,
                "arn:aws:sns:eu-west-1:123456789012:alarms",
                "Topic alarms: zero confirmed subscribers",
                "pipe | inside",
                "aws sns subscribe",
                "eu-west-1",
            ),
            Finding("elb", Severity.MEDIUM, "lb1", "Quiet LB", "why lb", "fix lb", "eu-west-1", 16.43),
            Finding("elb", Severity.MEDIUM, "lb2", "Pricier quiet LB", "why", "fix", "eu-west-1", 25.0),
        ],
        skipped=[Skipped("costs", None, "Cost Explorer is not enabled")],
    )


def test_ranking_is_severity_then_cost() -> None:
    order = [f.resource for f in _result().ranked()]
    assert order == ["arn:aws:sns:eu-west-1:123456789012:alarms", "lb2", "lb1", "r1"]
    assert [f.resource for f in _result().ranked(Severity.MEDIUM)][-1] == "lb1"


def test_table_has_ranked_rows_details_and_skips() -> None:
    result = _result()
    text = render_table(result, result.ranked())
    assert text.index("critical") < text.index("medium") < text.index("low")
    assert "Fix: aws sns subscribe" in text
    assert "costs (global): Cost Explorer is not enabled" in text
    assert "61.43 USD" in text


def test_markdown_escapes_pipes_and_lists_skips() -> None:
    result = _result()
    md = render_markdown(result, result.ranked())
    assert "pipe \\| inside" in md
    assert md.startswith("# AWS account audit")
    assert "## Skipped" in md and "Cost Explorer is not enabled" in md


def test_json_is_machine_readable() -> None:
    result = _result()
    data = json.loads(render_json(result, result.ranked()))
    assert data["summary"]["findings"] == 4
    assert data["summary"]["by_severity"]["critical"] == 1
    assert data["findings"][0]["severity"] == "critical"
    assert data["skipped"][0]["check"] == "costs"


def test_redaction_masks_only_twelve_digit_ids() -> None:
    assert redact_account_ids("arn:aws:sns:eu-west-1:123456789012:t and 1234567890123 and 42") == (
        "arn:aws:sns:eu-west-1:************:t and 1234567890123 and 42"
    )


def test_check_registry_names_are_unique_and_selectable() -> None:
    names = [c.name for c in ALL_CHECKS]
    assert len(names) == len(set(names)) == 8
    assert [c.name for c in select_checks(["ecs", "sns"])] == ["ecs", "sns"]
    with pytest.raises(ValueError):
        select_checks(["nope"])


def test_prices_file_overrides_and_rejects_unknown_keys(tmp_path: Path) -> None:
    good = tmp_path / "p.json"
    good.write_text('{"public_ipv4_per_hour": 0.01}', encoding="utf-8")
    assert Prices.from_file(good).public_ipv4_per_hour == 0.01
    bad = tmp_path / "bad.json"
    bad.write_text('{"nonsense": 1}', encoding="utf-8")
    with pytest.raises(ValueError):
        Prices.from_file(bad)


def test_cli_list_checks(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--list-checks"]) == 0
    out = capsys.readouterr().out
    assert "sns" in out and "costs" in out


def test_cli_end_to_end_with_moto(aws: None, capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    import boto3

    boto3.client("sns", "eu-west-1").create_topic(Name="alarms")
    out_file = tmp_path / "report.json"
    code = main(
        [
            "--region",
            "eu-west-1",
            "--check",
            "sns",
            "--format",
            "json",
            "--output",
            str(out_file),
            "--redact",
            "--fail-on",
            "medium",
        ]
    )
    data = json.loads(out_file.read_text(encoding="utf-8"))
    assert code == 1
    assert data["findings"][0]["check"] == "sns"
    assert "123456789012" not in out_file.read_text(encoding="utf-8")
    assert capsys.readouterr().out == ""


def test_cli_rejects_bad_severity(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--region", "eu-west-1", "--min-severity", "scary"]) == 2
    assert "unknown severity" in capsys.readouterr().err


@pytest.fixture
def no_credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("AWS_CONFIG_FILE", os.devnull)
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", os.devnull)
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")


def test_cli_no_credentials_exits_2_even_with_fail_on(no_credentials: None, capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["--region", "eu-west-1", "--check", "sns", "--fail-on", "low"])
    captured = capsys.readouterr()
    assert code == 2
    assert "cannot authenticate" in captured.err
    assert "Nothing to report" not in captured.out


def test_cli_missing_output_folder_exits_2(aws: None, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["--region", "eu-west-1", "--check", "sns", "-o", str(tmp_path / "missing" / "r.md")])
    assert code == 2
    assert "output folder does not exist" in capsys.readouterr().err


def test_cli_all_checks_skipped_exits_2(aws: None, capsys: pytest.CaptureFixture[str]) -> None:
    # moto does not implement Cost Anomaly Detection, so the only selected check is skipped.
    code = main(["--region", "eu-west-1", "--check", "anomaly", "--fail-on", "low"])
    assert code == 2
    assert "every check was skipped" in capsys.readouterr().err


@pytest.mark.parametrize("flag", ["--snapshot-age-days", "--lb-low-requests-per-day"])
@pytest.mark.parametrize("value", ["0", "-5"])
def test_cli_rejects_non_positive_thresholds(flag: str, value: str) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--region", "eu-west-1", flag, value])
    assert exc.value.code == 2


def test_markdown_escapes_html_from_aws_data() -> None:
    result = AuditResult(
        regions=["eu-west-1"],
        findings=[
            Finding(
                "sns", Severity.LOW, "arn:x`y|z", "Tag <script>&co", "why <b>", "--notification-endpoint <address>"
            ),
        ],
    )
    md = render_markdown(result, result.ranked())
    assert "<script>" not in md and "<b>" not in md and "<address>" not in md
    assert "&lt;address&gt;" in md and "&amp;co" in md
    assert r"`arn:x'y\|z`" in md


def test_table_cuts_titles_from_the_right_and_resources_from_the_left() -> None:
    title = "Service api-checkout: propagateTags is NONE " + "x" * 80
    resource = "arn:aws:ecs:eu-west-1:123456789012:service/cluster/" + "name" * 10
    result = AuditResult(regions=["r"], findings=[Finding("ecs", Severity.LOW, resource, title, "w")])
    text = render_table(result, result.ranked())
    assert "Service api-checkout: propagateTags" in text
    assert "..." in text and resource.rsplit("/", 1)[-1] in text.split("Details")[0]
