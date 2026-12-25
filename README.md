# File Integrity Monitor (FIM)

By **Cyberjay**. SHA-256 baseline of a file or directory tree, later change detection (added / modified / deleted / metadata-only: permission changes and mtime moved backwards, a timestomp indicator), and a DFIR timeline export (CSV) with old/new hashes and sizes. Exit codes suit cron/CI (0 clean, 1 changes, 2 error). The original `calculate_sha256()` and `monitor_file()` interface is preserved.

Stdlib-only Python 3.11+, fully offline, synthetic sample data only.
No UI by design - FIM is a CLI/cron tool; the CSV timeline is the analyst-facing artefact.

## Quick start

```bash
python3 fileintegritymonitor.py --demo
python3 fileintegritymonitor.py baseline ./watched --out baseline.json
python3 fileintegritymonitor.py check ./watched --baseline baseline.json --timeline timeline.csv
```

## Demo (real output)

```text
$ python3 fileintegritymonitor.py --demo
== baseline taken, immediate check ==
FIM check of <tempdir> vs baseline <timestamp>
  unchanged: 2  added: 0  modified: 0  deleted: 0  metadata: 0  metadata: 0
Integrity Check: PASSED (No changes detected)

== after 1 modified + 1 added + 1 deleted ==
FIM check of <tempdir> vs baseline <timestamp>
  unchanged: 0  added: 1  modified: 1  deleted: 1  metadata: 0  metadata: 0
  [+] ADDED    new_tool.sh
  [~] MODIFIED app.conf
  [-] DELETED  secure_config.txt
ALARM: changes detected - review against change records before trusting.

== DFIR timeline (CSV) ==
checked_utc,change,path,old_sha256,new_sha256,old_size,new_size,file_mtime_utc
<timestamp>,deleted,secure_config.txt,32e8ad47e58126c2818d9571b2766bf57eefcd3118f166d4e8ec2068bb0e570e,,22,,
<timestamp>,modified,app.conf,9844f3630c1726c745398bf5d97af53a07bf00624e24f0877a2e9871a0e34364,6be7613f826ad3544db39cd6aa26998a6019623a3ed54a417081bff81d2c9b3d,12,11,<timestamp>
<timestamp>,added,new_tool.sh,,299001868fb8c02fd431c336c6d058f5558c5dff5b5af5e6fe04b870a6a9cbba,,18,<timestamp>
```

## MITRE ATT&CK mapping

| Technique | Where it applies |
|---|---|
| Indicator Removal: File Deletion (T1070.004) | Deleted baseline files |
| Indicator Removal: Timestomp (T1070.006) | mtime moved backwards vs baseline, content unchanged |
| Data Manipulation (T1565) | Modified configs/binaries vs baseline |
| File and Directory Permissions Modification (T1222) | Permission (mode) change vs baseline, content unchanged |
| Persistence (TA0003) | Added files in watched paths (review, don't assume) |
| Defense Evasion (TA0005) | Modified configs/binaries vs baseline |

## Tests

```bash
pip install pytest
python -m pytest tests -q   # 14 tests
```

CI runs the suite on Python 3.11 and 3.12 (`.github/workflows/tests.yml`).

## Limitations

- Point-in-time comparison, not real-time monitoring; schedule `check` or pair with auditd/EDR.
- Baseline is only as trustworthy as the moment it was taken - baseline a known-good state and store it off-host.
- Hash changes show *that* a file changed, not *who* changed it; correlate with auth/audit logs.

## Roadmap

- Signed baselines (HMAC) and baseline diff between two snapshots.
- JSON timeline alongside CSV; syslog/CEF output for SIEM ingestion.
- Owner (uid/gid) change detection alongside permission-mode hashes.

## Safety

Defensive use on systems/data you own or are authorised to analyse.
No network calls, no active scanning, no automated containment.
See `SECURITY.md`.
