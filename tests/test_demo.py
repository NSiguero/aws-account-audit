from __future__ import annotations

import importlib.util
from pathlib import Path


def test_demo_report_runs_offline_and_is_redacted() -> None:
    path = Path(__file__).resolve().parents[1] / "examples" / "demo_report.py"
    spec = importlib.util.spec_from_file_location("demo_report", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    report = module.main()

    assert report.startswith("# AWS account audit")
    assert "zero confirmed subscribers" in report and "123456789012" not in report
    assert "## Skipped" in report  # moto has no Cost Explorer, which is how a real skip looks
