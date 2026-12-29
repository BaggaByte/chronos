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


def test_custom_year_and_watch_privacy(tmp_path):
    source = tmp_path / "private"
    source.mkdir()
    (source / "auth.log").write_text("Jan 12 12:34:56 workstation sshd[123]: Accepted password for demo from 192.0.2.10 port 22 ssh2\n")
    out = tmp_path / "case"
    assert "--year" in run_case(out, "--data-dir", str(source)).stderr
    result = run_case(out, "--data-dir", str(source), "--year", "2023")
    assert result.returncode == 0, result.stderr
    assert json.loads((out / "forensic_report.json").read_bytes())["year_for_yearless_logs"] == 2023
    assert run_case(source / "inside", "--watch", "--data-dir", str(source)).returncode != 0


def test_watcher_creates_independent_snapshots(tmp_path):
    import time
    source = tmp_path / "logs"
    source.mkdir()
    target = tmp_path / "watch"
    path = source / "access.log"
    row = '192.0.2.4 - - [12/Sep/2024:08:14:22 +0000] "GET / HTTP/1.1" 200 1234 "-" "Mozilla/5.0"\n'
    path.write_text(row)
    with subprocess.Popen([sys.executable, str(ROOT / "scripts/run_pipeline.py"),
                           "--watch", "--interval", "0.1", "--data-dir", str(source),
                           "--output-dir", str(target)], stdout=subprocess.DEVNULL) as proc:
        try:
            for count in (1, 2):
                deadline = time.monotonic() + 30
                while len(list(target.glob("*/COMPLETE"))) < count:
                    assert proc.poll() is None and time.monotonic() < deadline
                    time.sleep(.1)
                if count == 1:
                    path.write_text(row * 2)
            assert sorted(json.loads(p.read_bytes())["total_events"]
                          for p in target.glob("*/forensic_report.json")) == [1, 2]
        finally:
            proc.terminate()
