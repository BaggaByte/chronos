import csv
import json
import subprocess
import sys
from pathlib import Path

from src.reporting.export import export_csv_events

ROOT = Path(__file__).resolve().parents[1]


def run_case(output, *extra):
    return subprocess.run(
        [sys.executable, str(ROOT / "scripts/run_pipeline.py"), "--output-dir", str(output), *extra],
        cwd=ROOT, capture_output=True, encoding="utf-8", timeout=60,
    )


def test_separate_case_and_refuse_overwrite(tmp_path):
    case = tmp_path / "case"
    result = run_case(case)
    assert result.returncode == 0, result.stderr
    report = case / "forensic_report.json"
    original = report.read_bytes()
    summary = json.loads(original)
    assert summary["total_events"] > 0
    assert (case / "chronos_events.db").stat().st_size > 0
    assert len(json.loads((case / "exports/events_full.json").read_bytes())) == summary["total_events"]
    assert run_case(case).returncode != 0
    assert report.read_bytes() == original


def test_empty_case_is_not_a_success(tmp_path):
    src = tmp_path / "empty"
    src.mkdir()
    assert run_case(tmp_path / "out", "--data-dir", str(src)).returncode != 0


def test_csv_is_safe_without_modifying_evidence(tmp_path):
    event = {"host": "  =1+2", "user": "@operator", "action": "normal"}
    path = export_csv_events([event], tmp_path / "events.csv")
    with path.open(encoding="utf-8", newline="") as stream:
        row = next(csv.DictReader(stream))
    assert row["host"] == "'  =1+2" and row["user"] == "'@operator"
    assert row["action"] == "normal"
    assert event["host"] == "  =1+2"
