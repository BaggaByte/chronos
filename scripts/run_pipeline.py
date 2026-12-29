#!/usr/bin/env python3
"""
End-to-end Chronos pipeline runner.

Ingests the synthetic dataset, normalizes timestamps, tags ATT&CK techniques,
correlates across hosts, detects anomalies, stores results, exports
forensic summary (CSV/JSON/PDF|TXT), and prints the attacker narrative.
"""

from __future__ import annotations

import json
import math
import uuid
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

# Ensure UTF-8 output on Windows consoles
if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.parsers.auth_log import AuthLogParser
from src.parsers.apache import ApacheParser
from src.parsers.cisco import CiscoSyslogParser
from src.parsers.cloudtrail import CloudTrailParser
from src.parsers.evtx_parser import EvtxParser
from src.ingestion.manifest import build_manifest_entry, write_manifest, verify_manifest
from src.normalization.utc import UTCNormalizer
from src.correlation.engine import CorrelationEngine
from src.anomaly.tagger import AttackTagger
from src.anomaly.detector import AnomalyDetector
from src.storage.sqlite_store import SQLiteStore
from src.reporting.export import export_all, export_ui_data
from src.schema import ChronosEvent, SourceType


DATA_DIR = ROOT / "data" / "synthetic"
ASSET_INVENTORY_PATH = ROOT / "config" / "asset_inventory.yaml"


def load_ground_truth(data_dir: Path = DATA_DIR):
    """Read the incident year for yearless logs and optional grading metadata."""
    gt_path = data_dir / "ground_truth.json"
    if gt_path.exists():
        with open(gt_path) as f:
            return json.load(f)
    return {}


def load_asset_inventory(path=ASSET_INVENTORY_PATH):
    """Legitimate analyst-supplied prior (see config/asset_inventory.yaml) —
    distinct from ground truth. Used as a correlation fallback only."""
    if not path or not path.exists():
        return {}, {}
    with open(path, encoding='utf-8') as f:
        inv = yaml.safe_load(f) or {}
    hosts = inv.get("hosts", {})
    prior_map = {h: v.get("timezone") for h, v in hosts.items() if v.get("timezone")}
    ip_map = {h: v.get("internal_ip") for h, v in hosts.items() if v.get("internal_ip")}
    return prior_map, ip_map


def run_pipeline(data_dir: Path = DATA_DIR, output_dir: Path | None = None, *,
                 year: int | None = None, inventory: Path | None = None, web_host: str | None = None) -> bool:
    isolated = output_dir is not None
    case_dir = output_dir if isolated else ROOT / "data"
    db_path = case_dir / "chronos_events.db"
    report_path = case_dir / "forensic_report.json"
    manifest_path = case_dir / "ingest_manifest.json"
    export_dir = case_dir / "exports"
    t0 = time.perf_counter()
    print("=" * 70)
    print(f"  CHRONOS Forensics Engine – Pipeline Run [{data_dir.name}]")
    print("=" * 70)

    demo = data_dir.resolve() == DATA_DIR.resolve()
    if not demo and not isolated:
        raise ValueError("Custom logs require a private output directory")
    prior_map, asset_ip_map = load_asset_inventory(inventory or (ASSET_INVENTORY_PATH if demo else None))
    default_year = datetime.now(timezone.utc).year
    gt = load_ground_truth(data_dir) if demo else {}
    if gt and "stages" in gt and gt["stages"]:
        try:
            default_year = int(gt["stages"][0]["start_utc"][:4])
        except Exception:
            pass

    # ------------------------------------------------------------------
    if year is not None:
        default_year = year
    elif not demo and any((data_dir / name).exists() for name in ("auth.log", "cisco.log")):
        raise ValueError("Yearless logs require --year")

    # 1. Ingestion & Integrity (explicit manifest module)
    # ------------------------------------------------------------------
    print("\n[1] Ingestion & Integrity")
    parser_map = {
        data_dir / "auth.log": (AuthLogParser(), SourceType.AUTH_LOG),
        data_dir / "access.log": (ApacheParser(), SourceType.APACHE),
        data_dir / "cisco.log": (CiscoSyslogParser(), SourceType.CISCO_SYSLOG),
        data_dir / "windows_events.json": (EvtxParser(), SourceType.EVTX),
        data_dir / "cloudtrail.jsonl": (CloudTrailParser(), SourceType.AWS_CLOUDTRAIL),
    }

    all_events: list[ChronosEvent] = []
    manifest_entries = []
    manifest_for_report = []

    for path, (parser, stype) in parser_map.items():
        if not path.exists():
            print(f"  ! Missing {path.name}, skipping")
            continue
        entry = build_manifest_entry(path, stype)
        events = list(parser.parse(path))
        entry.event_count = len(events)
        if path.name == "access.log":
            for e in events:
                e.host = web_host or ("web-portal-01" if demo else "unknown-web")
        all_events.extend(events)
        manifest_entries.append(entry)
        manifest_for_report.append({
            "source": path.name,
            "sha256": entry.sha256,
            "events": entry.event_count,
            "parser": entry.parser_version,
        })
        print(f"  ✓ {path.name:25s}  SHA-256={entry.sha256[:16]}…  events={entry.event_count}")

    if not all_events:
        print("No supported events found", file=sys.stderr)
        return False
    if isolated:
        case_dir.mkdir(parents=True, exist_ok=False, mode=0o700)
    write_manifest(manifest_entries, manifest_path)
    print(f"  Manifest written → {manifest_path.name}")
    print(f"  Total raw events: {len(all_events)}")

    # ------------------------------------------------------------------
    # 2. UTC Normalization
    # ------------------------------------------------------------------
    print("\n[2] UTC Normalization  (year provided for yearless logs)")
    normalizer = UTCNormalizer(default_year=default_year)
    host_results = normalizer.normalize_batch(
        all_events, prior_map=prior_map, asset_ip_map=asset_ip_map
    )

    normalized = [e for e in all_events if e.utc_timestamp is not None]
    # Critical: Chronological sort across all hosts for streaming correlation & anomaly detection
    normalized.sort(key=lambda e: e.utc_timestamp)

    inferred = sum(1 for e in normalized if e.offset_inferred)
    print(f"  Normalized: {len(normalized)} / {len(all_events)}")
    print(f"  Offset-inferred (naive-timestamp hosts): {inferred}")
    print("  Per-host offset resolution:")
    for host, r in sorted(host_results.items()):
        skew_note = f"  [clock skew ≈{r.residual_seconds:.0f}s]" if r.skew_flag else ""
        print(f"    {host:15s} offset={r.offset_minutes:+5d}min  confidence={r.confidence:10s}  {r.basis}{skew_note}")

    for e in normalized[:3]:
        flag = f" [{e.offset_confidence}]" if e.offset_inferred else ""
        print(f"    {e.utc_timestamp.isoformat()}  {e.host:15s}  {e.action}{flag}")

    # ------------------------------------------------------------------
    # 3. ATT&CK Tagging (data-driven rules)
    # ------------------------------------------------------------------
    print("\n[3] ATT&CK Technique Tagging")
    tagger = AttackTagger()
    tagger.tag(normalized)
    tagged = [e for e in normalized if e.attack_techniques]
    print(f"  Events with technique tags: {len(tagged)}")
    tech_counts: dict[str, int] = {}
    for e in tagged:
        for t in e.attack_techniques:
            tech_counts[t] = tech_counts.get(t, 0) + 1
    for t, c in sorted(tech_counts.items()):
        print(f"    {t}: {c}")

    # ------------------------------------------------------------------
    # 4. Cross-host Correlation
    # ------------------------------------------------------------------
    print("\n[4] Cross-Host Correlation")
    correlator = CorrelationEngine(time_window_seconds=3600 * 8)
    groups = list(correlator.correlate(normalized))
    print(f"  Correlation groups: {len(groups)}")
    for g in groups:
        print(f"    {g.group_id}  keys={g.keys}  events={len(g.event_ids)}  techniques={g.techniques}")

    # ------------------------------------------------------------------
    # 5. Anomaly Detection
    # ------------------------------------------------------------------
    print("\n[5] Anomaly & Gap Detection")
    detector = AnomalyDetector(spike_window_minutes=5, z_threshold=2.0)
    spikes = detector.detect_spikes(normalized)
    gaps = detector.detect_gaps(normalized, groups)
    print(f"  Spikes: {len(spikes)}")
    for s in spikes[:5]:
        print(f"    host={s.get('host')}  count={s.get('count')}  z={s.get('z_score')}  sev={s.get('severity')}")
    print(f"  Gaps:   {len(gaps)}")
    for g in gaps[:5]:
        print(f"    gap={g['gap_seconds']}s  hosts={g['hosts']}  severity={g['severity']}")

    # ------------------------------------------------------------------
    # 6. Storage
    # ------------------------------------------------------------------
    print("\n[6] Storage (SQLite via StorageBackend)")
    if not isolated and db_path.exists():
        db_path.unlink()
    store = SQLiteStore(db_path)
    n = store.write_events(normalized)
    print(f"  Inserted {n} events → {db_path.name}")

    # ------------------------------------------------------------------
    # 7. Forensic Narrative
    # ------------------------------------------------------------------
    print("\n[7] Attacker Narrative (primary correlation group)")
    print("-" * 70)
    if groups:
        primary = max(groups, key=lambda g: len(g.event_ids))
        print(primary.narrative)
        print("-" * 70)
        print(f"  Group span: {primary.start_utc} → {primary.end_utc}")
        print(f"  Techniques: {primary.techniques}")
        benign = len(normalized) - len(primary.event_ids)
        print(f"  Attacker-thread events: {len(primary.event_ids)}  |  Benign excluded: {benign}")
    else:
        print("  (no groups formed)")

    # ------------------------------------------------------------------
    # 8. Export + Report
    # ------------------------------------------------------------------
    report = {
        "year_for_yearless_logs": default_year,
        "manifest": manifest_for_report,
        "total_events": len(normalized),
        "offset_inferred_count": inferred,
        "technique_counts": tech_counts,
        "correlation_groups": [
            {
                "group_id": g.group_id,
                "keys": g.keys,
                "event_count": len(g.event_ids),
                "techniques": g.techniques,
                "start": g.start_utc.isoformat() if g.start_utc else None,
                "end": g.end_utc.isoformat() if g.end_utc else None,
                "narrative": g.narrative,
            }
            for g in sorted(groups, key=lambda g: len(g.event_ids), reverse=True)
        ],
        "spikes": spikes,
        "gaps": gaps,
        "host_offset_resolution": {
            host: {
                "offset_minutes": r.offset_minutes,
                "confidence": r.confidence,
                "basis": r.basis,
                "skew_seconds": r.residual_seconds if r.skew_flag else None,
            }
            for host, r in host_results.items()
        },
    }
    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, default=str)

    event_dicts = [e.to_dict() for e in normalized]
    export_paths = export_all(report, event_dicts, export_dir)
    print(f"\n[8] Exports → {export_dir}")
    for k, p in export_paths.items():
        print(f"    {k}: {p.name}")

    # Full event list for the interactive UI (separate from the summary
    # report above, which only carries correlation-group narratives).
    events_full_path = export_dir / "events_full.json"
    with open(events_full_path, "w", encoding="utf-8") as f:
        json.dump(
            sorted(event_dicts, key=lambda d: d["utc_timestamp"] or ""),
            f, indent=2, default=str,
        )
    print(f"    ui_events: {events_full_path.name}")

    ui_data_dir = ROOT / "ui" / "src" / "data"
    if not isolated and ui_data_dir.exists():
        export_ui_data(report, event_dicts, ui_data_dir)
        print(f"    ui_data: synchronized → {ui_data_dir.relative_to(ROOT)}")

    v = verify_manifest(manifest_path, base_dir=data_dir)
    print(f"\n[9] Manifest verification: ok={v['ok']}  checked={v['checked']}  mismatches={len(v['mismatches'])}")

    # ------------------------------------------------------------------
    # 10. Grading uses the full metadata after correlation.
    # ------------------------------------------------------------------
    gt = load_ground_truth(data_dir) if demo else {}
    if gt:
        print("\n[10] Grading against ground truth (only the incident year is supplied to yearless logs)")
        actual_tz = gt.get("host_timezones", {})
        actual_skew = gt.get("clock_skew_seconds", {})
        for host, r in sorted(host_results.items()):
            try:
                from zoneinfo import ZoneInfo
                actual_offset = int(
                    datetime.fromisoformat(gt["stages"][0]["start_utc"]).astimezone(ZoneInfo(actual_tz[host])).utcoffset().total_seconds() // 60
                ) if host in actual_tz else None
            except Exception:
                actual_offset = None
            match = "✓" if actual_offset == r.offset_minutes else "?"
            skew_actual = actual_skew.get(host)
            detected_str = f"{r.residual_seconds:.0f}s" if r.residual_seconds is not None else "n/a"
            skew_note = f"  actual_skew={skew_actual}s  detected≈{detected_str}" if skew_actual else ""
            print(f"    {host:15s} recovered={r.offset_minutes:+5d}min  actual≈{actual_offset}min  {match}{skew_note}")

    store.close()
    elapsed = time.perf_counter() - t0
    print(f"\nDone in {elapsed:.2f}s.")
    print(f"Case output: {case_dir}")
    return bool(normalized) and v["ok"] and v["checked"] > 0


def main() -> None:
    import argparse
    parser = argparse.ArgumentParser(description="Chronos Forensics Engine - Pipeline Runner")
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=DATA_DIR,
        help=f"Directory containing raw log files to ingest (default: {DATA_DIR})",
    )
    parser.add_argument(
        "--watch",
        action="store_true",
        help="Continuously monitor data directory for changes and live-ingest telemetry in real time",
    )
    parser.add_argument(
        "--interval",
        type=float,
        default=2.0,
        help="Polling interval in seconds for --watch mode (default: 2.0s)",
    )
    parser.add_argument("--output-dir", type=Path, help="New private case or watch directory")
    parser.add_argument("--year", type=int, help="Incident year for yearless timestamps")
    parser.add_argument("--inventory", type=Path, help="Case-specific asset inventory YAML")
    parser.add_argument("--web-host", help="Hostname for access.log")
    args = parser.parse_args()
    if args.year is not None and not 1 <= args.year <= 9999:
        parser.error("Year must be between 1 and 9999")
    if not math.isfinite(args.interval) or args.interval <= 0:
        parser.error("Polling interval must be positive and finite")
    if args.inventory and not args.inventory.is_file():
        parser.error("Inventory file not found")
    options = dict(year=args.year, inventory=args.inventory, web_host=args.web_host)

    data_dir = args.data_dir.resolve()
    if not data_dir.is_dir():
        print(f"Error: Data directory does not exist: {data_dir}", file=sys.stderr)
        sys.exit(1)

    if args.output_dir and args.output_dir.resolve().is_relative_to(data_dir):
        parser.error("Keep output outside the input directory")
    if data_dir != DATA_DIR.resolve() and not args.output_dir:
        parser.error("Custom logs require --output-dir pointing to a new case directory")
    if not args.watch:
        try:
            ok = run_pipeline(data_dir, args.output_dir, **options)
        except ValueError as exc:
            parser.error(str(exc))
        except FileExistsError:
            parser.error("Output directory already exists. Choose a new case directory.")
        if not ok:
            raise SystemExit(1)
        return

    # Continuous Live-Ingestion Watcher Mode
    print("=" * 70)
    print("  CHRONOS Live Ingestion Watcher")
    print("=" * 70)
    print(f"[*] Target log directory : {data_dir}")
    print(f"[*] Polling interval     : {args.interval}s")
    if not args.output_dir:
        parser.error("--watch requires --output-dir for private snapshots")
    try:
        args.output_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
    except FileExistsError:
        parser.error("Choose a new watch directory")

    def snapshot():
        label = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        output = args.output_dir / f"{label}-{uuid.uuid4().hex}"
        if not run_pipeline(data_dir, output, **options):
            print("Snapshot failed integrity or event checks", file=sys.stderr)
        else:
            (output / "COMPLETE").touch(exist_ok=False)
            print(f"Saved snapshot {output}", flush=True)

    print(f"[*] Status               : Active. Press Ctrl+C to stop.\n")

    def get_dir_state(d: Path) -> dict[str, tuple[float, int]]:
        state = {}
        for p in d.glob("*"):
            if p.is_file() and not p.name.startswith("."):
                try:
                    stat = p.stat()
                    state[p.name] = (stat.st_mtime, stat.st_size)
                except OSError:
                    pass
        return state

    last_state = get_dir_state(data_dir)
    snapshot()

    try:
        while True:
            time.sleep(args.interval)
            current_state = get_dir_state(data_dir)
            if current_state != last_state:
                changed = [
                    k for k in current_state
                    if k not in last_state or current_state[k] != last_state[k]
                ]
                print(f"\n⚡ [LIVE INGESTION] Change detected in {', '.join(changed)} at {datetime.now().strftime('%H:%M:%S')}")
                last_state = current_state
                snapshot()
    except KeyboardInterrupt:
        print("\n[*] Chronos live ingestion watcher stopped.")


if __name__ == "__main__":
    main()
