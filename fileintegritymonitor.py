#!/usr/bin/env python3
"""File Integrity Monitor (FIM) - hash baseline + change detection (Cyberjay).

Offline, stdlib-only. Builds a SHA-256 baseline of a file or directory
tree, later reports added / modified / deleted files against it, and
exports a DFIR-friendly timeline (CSV or JSON) of what changed and when
the baseline was taken. Exit codes suit cron/CI: 0 clean, 1 changes, 2 error.

Original interface preserved: calculate_sha256(path) and monitor_file(path)
still exist and behave as before for a single file.

Usage:
  python3 fileintegritymonitor.py --demo
  python3 fileintegritymonitor.py baseline ./watched --out baseline.json
  python3 fileintegritymonitor.py check ./watched --baseline baseline.json
  python3 fileintegritymonitor.py check ./watched --baseline baseline.json --timeline timeline.csv
"""
from __future__ import annotations

import argparse
import csv
import fnmatch
import hashlib
import io
import json
import os
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_IGNORE = ["*.pyc", "__pycache__", ".git", "*.tmp", ".DS_Store"]


def calculate_sha256(file_path) -> str:
    """Original function, kept: streaming SHA-256 of one file."""
    sha256_hash = hashlib.sha256()
    with open(file_path, "rb") as f:
        for byte_block in iter(lambda: f.read(65536), b""):
            sha256_hash.update(byte_block)
    return sha256_hash.hexdigest()


def monitor_file(file_to_watch) -> bool:
    """Original single-file check, kept. Returns True if unchanged."""
    if not os.path.exists(file_to_watch):
        with open(file_to_watch, "w") as f:
            f.write("Initial Secure Content")
    original_hash = calculate_sha256(file_to_watch)
    print(f"Monitoring: {file_to_watch}")
    print(f"Original Hash: {original_hash}")
    current_hash = calculate_sha256(file_to_watch)
    if current_hash == original_hash:
        print("Integrity Check: PASSED (No changes detected)")
        return True
    print("ALARM: File has been modified!")
    return False


def _ignored(rel: str, patterns: list[str]) -> bool:
    parts = rel.split(os.sep)
    return any(fnmatch.fnmatch(rel, p) or fnmatch.fnmatch(part, p)
               for p in patterns for part in parts)


def scan(root: str | Path, ignore: list[str] | None = None) -> dict:
    root = Path(root)
    patterns = DEFAULT_IGNORE + (ignore or [])
    files = {}
    if root.is_file():
        targets = [root]
        base = root.parent
    else:
        targets = sorted(p for p in root.rglob("*") if p.is_file())
        base = root
    for path in targets:
        rel = str(path.relative_to(base))
        if _ignored(rel, patterns):
            continue
        stat = path.stat()
        files[rel] = {"sha256": calculate_sha256(path), "size": stat.st_size,
                      "mode": oct(stat.st_mode & 0o7777),
                      "mtime_utc": datetime.fromtimestamp(stat.st_mtime, timezone.utc).isoformat()}
    return files


def make_baseline(root: str | Path, ignore: list[str] | None = None) -> dict:
    return {"tool": "FileIntegrityMonitor", "version": 3, "root": str(root),
            "created_utc": datetime.now(timezone.utc).isoformat(),
            "files": scan(root, ignore)}


def compare(baseline: dict, root: str | Path, ignore: list[str] | None = None) -> dict:
    current = scan(root, ignore)
    old = baseline["files"]
    added = sorted(set(current) - set(old))
    deleted = sorted(set(old) - set(current))
    modified = sorted(p for p in set(old) & set(current)
                      if old[p]["sha256"] != current[p]["sha256"])
    # Metadata-only changes: content hash identical but permissions changed,
    # or mtime moved backwards (timestomp indicator, MITRE T1070.006).
    # Old baselines without mode/mtime fields never false-positive here.
    metadata_modified = []
    for p in sorted(set(old) & set(current)):
        if p in modified:
            continue
        mode_changed = ("mode" in old[p] and "mode" in current[p]
                        and old[p]["mode"] != current[p]["mode"])
        timestomp = (old[p].get("mtime_utc") and current[p].get("mtime_utc")
                     and current[p]["mtime_utc"] < old[p]["mtime_utc"])
        if mode_changed or timestomp:
            metadata_modified.append(p)
    unchanged = sorted(p for p in set(old) & set(current)
                       if p not in modified and p not in metadata_modified)
    return {"root": str(root), "baseline_created_utc": baseline.get("created_utc"),
            "checked_utc": datetime.now(timezone.utc).isoformat(),
            "added": added, "modified": modified, "deleted": deleted,
            "metadata_modified": metadata_modified,
            "unchanged_count": len(unchanged),
            "details": {p: {"old_sha256": old.get(p, {}).get("sha256"),
                            "new_sha256": current.get(p, {}).get("sha256"),
                            "old_size": old.get(p, {}).get("size"),
                            "new_size": current.get(p, {}).get("size"),
                            "old_mode": old.get(p, {}).get("mode"),
                            "new_mode": current.get(p, {}).get("mode"),
                            "old_mtime_utc": old.get(p, {}).get("mtime_utc"),
                            "mtime_utc": current.get(p, {}).get("mtime_utc")}
                        for p in added + modified + deleted + metadata_modified},
            "clean": not (added or modified or deleted or metadata_modified)}


def timeline_rows(result: dict) -> list[dict]:
    rows = []
    for change in ("added", "modified", "deleted", "metadata_modified"):
        for path in result[change]:
            d = result["details"][path]
            rows.append({"checked_utc": result["checked_utc"], "change": change,
                         "path": path, "old_sha256": d["old_sha256"] or "",
                         "new_sha256": d["new_sha256"] or "",
                         "old_size": d["old_size"] if d["old_size"] is not None else "",
                         "new_size": d["new_size"] if d["new_size"] is not None else "",
                         "file_mtime_utc": d["mtime_utc"] or ""})
    return sorted(rows, key=lambda r: (r["file_mtime_utc"], r["path"]))


def timeline_csv(result: dict) -> str:
    rows = timeline_rows(result)
    buf = io.StringIO()
    fields = ["checked_utc", "change", "path", "old_sha256", "new_sha256",
              "old_size", "new_size", "file_mtime_utc"]
    writer = csv.DictWriter(buf, fieldnames=fields)
    writer.writeheader()
    writer.writerows(rows)
    return buf.getvalue()


def render(result: dict) -> str:
    lines = [f"FIM check of {result['root']} vs baseline {result['baseline_created_utc']}",
             f"  unchanged: {result['unchanged_count']}  added: {len(result['added'])}  "
             f"modified: {len(result['modified'])}  deleted: {len(result['deleted'])}  "
             f"metadata: {len(result.get('metadata_modified', []))}"]
    for change, mark in (("added", "+"), ("modified", "~"), ("deleted", "-"), ("metadata_modified", "!")):
        for path in result[change]:
            lines.append(f"  [{mark}] {change.upper():<8} {path}")
    lines.append("Integrity Check: PASSED (No changes detected)" if result["clean"]
                 else "ALARM: changes detected - review against change records before trusting.")
    return "\n".join(lines)


def demo() -> str:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "secure_config.txt").write_text("Initial Secure Content")
        (root / "app.conf").write_text("debug=false\n")
        baseline = make_baseline(root)
        clean = render(compare(baseline, root))
        (root / "app.conf").write_text("debug=true\n")          # modified
        (root / "new_tool.sh").write_text("#!/bin/sh\necho hi\n")  # added
        (root / "secure_config.txt").unlink()                    # deleted
        result = compare(baseline, root)
        changed = render(result)
        csv_text = timeline_csv(result)
    return ("== baseline taken, immediate check ==\n" + clean +
            "\n\n== after 1 modified + 1 added + 1 deleted ==\n" + changed +
            "\n\n== DFIR timeline (CSV) ==\n" + csv_text.strip())


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="File Integrity Monitor (offline)")
    sub = ap.add_subparsers(dest="cmd")
    b = sub.add_parser("baseline"); b.add_argument("root"); b.add_argument("--out", required=True)
    b.add_argument("--ignore", action="append", default=[])
    c = sub.add_parser("check"); c.add_argument("root")
    c.add_argument("--baseline", required=True); c.add_argument("--ignore", action="append", default=[])
    c.add_argument("--timeline", help="write DFIR timeline CSV to this path")
    c.add_argument("--json", action="store_true")
    ap.add_argument("--demo", action="store_true")
    args = ap.parse_args(argv)
    if args.demo:
        print(demo())
        return 0
    if args.cmd == "baseline":
        baseline = make_baseline(args.root, args.ignore)
        Path(args.out).write_text(json.dumps(baseline, indent=2), encoding="utf-8")
        print(f"Baseline: {len(baseline['files'])} file(s) from {args.root} -> {args.out}")
        return 0
    if args.cmd == "check":
        baseline = json.loads(Path(args.baseline).read_text(encoding="utf-8"))
        result = compare(baseline, args.root, args.ignore)
        if args.timeline:
            Path(args.timeline).write_text(timeline_csv(result), encoding="utf-8")
            print(f"Timeline written to {args.timeline}")
        print(json.dumps(result, indent=2) if args.json else render(result))
        return 0 if result["clean"] else 1
    ap.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
