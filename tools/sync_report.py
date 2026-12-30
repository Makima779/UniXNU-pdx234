#!/usr/bin/env python3
"""Sync a handoff/update block to BOTH:
  1. New topic live report:   ${PDX_HOME}\\docs\\live\\<topic>.md  (overwrites LIVE_LATEST section, stays <= 4 KB)
  2. Old full archive report: <Archive path declared in live report> (appends verbatim history)

Usage:
  python ${PDX_HOME}\\bin\\sync_report.py --check
  python ${PDX_HOME}\\bin\\sync_report.py <topic> --file <block.md> [--status "..."] [--archive <path>] [--dry-run] [--force]
  type block.md | python ${PDX_HOME}\\bin\\sync_report.py <topic> --stdin [--status "..."]
"""
import argparse
import re
import sys
import time
from pathlib import Path

LIVE_DIR = Path(r"${PDX_HOME}\docs\live")
START_MARK = "<!-- LIVE_LATEST_START -->"
END_MARK = "<!-- LIVE_LATEST_END -->"
WARN_BYTES = 4500


def parse_meta(text: str):
    arch = re.search(r"^- \*\*Archive\*\*:\s*`([^`]+)`", text, re.M)
    upd = re.search(r"^- \*\*Updated\*\*:\s*`([^`]+)`", text, re.M)
    st = re.search(r"^- \*\*Status\*\*:\s*(.+)$", text, re.M)
    return {
        "archive": Path(arch.group(1)) if arch else None,
        "updated": upd.group(1) if upd else "",
        "status": st.group(1).strip() if st else "",
        "has_marks": START_MARK in text and END_MARK in text,
    }


def cmd_check() -> int:
    if not LIVE_DIR.exists():
        print(f"ERROR: {LIVE_DIR} not found")
        return 1
    bad = 0
    print(f"{'TOPIC':<15} {'BYTES':>6} {'~TOK':>6} {'MARKS':<5} {'ARCHIVE_OK':<10} ARCHIVE")
    for p in sorted(LIVE_DIR.glob("*.md")):
        if p.name.upper() == "README.MD":
            continue
        txt = p.read_text(encoding="utf-8")
        meta = parse_meta(txt)
        sz = len(txt.encode("utf-8"))
        tok = int(sz * 0.45)  # conservative UTF-8 CN+EN estimate
        arch = meta["archive"]
        arch_ok = bool(arch and arch.exists())
        marks_ok = meta["has_marks"]
        if not arch_ok or not marks_ok or sz > WARN_BYTES:
            bad += 1
        flag = "OK" if arch_ok else "MISSING"
        warn = " [>4.5KB!]" if sz > WARN_BYTES else ""
        print(f"{p.stem:<15} {sz:>6} {tok:>6} {str(marks_ok):<5} {flag:<10} {arch}{warn}")
    return 1 if bad else 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Dual-write topic live report + full archive report.")
    ap.add_argument("topic", nargs="?", help="Topic stem under ${PDX_HOME}\\docs\\live\\ (e.g. modem, audio, esim)")
    ap.add_argument("--check", action="store_true", help="Verify all live reports and archive bindings")
    ap.add_argument("--file", type=Path, help="Markdown file containing the new handoff/update block")
    ap.add_argument("--stdin", action="store_true", help="Read update block from stdin")
    ap.add_argument("--status", help="Optional replacement for '- **Status**: ...' line in live report")
    ap.add_argument("--archive", type=Path, help="Override archive report path (also updates Archive field if changed)")
    ap.add_argument("--dry-run", action="store_true", help="Show planned changes without writing")
    ap.add_argument("--force", action="store_true", help="Append to archive even if first heading already exists")
    args = ap.parse_args()

    if args.check:
        return cmd_check()

    if not args.topic:
        ap.error("topic is required unless --check is used")

    live_path = LIVE_DIR / f"{args.topic}.md"
    if not live_path.exists():
        sys.exit(f"ERROR: live report not found: {live_path}")

    if args.file:
        block = args.file.read_text(encoding="utf-8").strip()
    elif args.stdin:
        raw = sys.stdin.buffer.read()
        try:
            block = raw.decode("utf-8").strip()
        except UnicodeDecodeError:
            block = raw.decode("gbk", errors="replace").strip()
    else:
        ap.error("specify --file <path> or --stdin")

    if not block:
        sys.exit("ERROR: update block is empty")

    live_text = live_path.read_text(encoding="utf-8")
    meta = parse_meta(live_text)
    if not meta["has_marks"]:
        sys.exit(f"ERROR: {live_path} missing {START_MARK} / {END_MARK} anchors")

    archive_path = args.archive or meta["archive"]
    if not archive_path:
        sys.exit(f"ERROR: no Archive path declared in {live_path} and --archive not provided")

    now = time.strftime("%Y-%m-%d %H:%M")

    # 1) Build updated live report
    s_idx = live_text.index(START_MARK) + len(START_MARK)
    e_idx = live_text.index(END_MARK)
    new_live = live_text[:s_idx] + "\n" + block + "\n" + live_text[e_idx:]
    new_live = re.sub(r"^(- \*\*Updated\*\*:\s*)`[^`]*`", lambda m: m.group(1)+f"`{now}`", new_live, count=1, flags=re.M)
    if args.status:
        new_live = re.sub(r"^(- \*\*Status\*\*:\s*).+$", lambda m: m.group(1)+args.status, new_live, count=1, flags=re.M)
    if args.archive:
        new_live = re.sub(r"^(- \*\*Archive\*\*:\s*)`[^`]*`", lambda m: m.group(1)+f"`{archive_path}`", new_live, count=1, flags=re.M)

    # 2) Prepare archive append (with duplicate-heading guard)
    first_line = block.splitlines()[0].strip()
    archive_exists = archive_path.exists()
    archive_text = archive_path.read_text(encoding="utf-8", errors="replace") if archive_exists else ""
    already_in_archive = bool(first_line.startswith("## ") and first_line in archive_text)

    live_bytes = len(new_live.encode("utf-8"))
    print(f"LIVE   : {live_path} ({len(live_text.encode('utf-8'))} -> {live_bytes} B)")
    if live_bytes > WARN_BYTES:
        print(f"WARN   : live report exceeds {WARN_BYTES} B! Trim old bullets to keep new-window context small.")
    if already_in_archive and not args.force:
        print(f"ARCHIVE: {archive_path} (SKIP append: heading already present -> {first_line[:80]})")
    else:
        print(f"ARCHIVE: {archive_path} (APPEND +{len(block.encode('utf-8'))} B)")

    if args.dry_run:
        print("DRY-RUN: no files written.")
        return 0

    live_path.write_text(new_live, encoding="utf-8")
    if not already_in_archive or args.force:
        archive_path.parent.mkdir(parents=True, exist_ok=True)
        sep = "" if not archive_text else ("\n\n" if not archive_text.endswith("\n") else ("\n" if not archive_text.endswith("\n\n") else ""))
        with archive_path.open("a", encoding="utf-8") as f:
            f.write(sep + block + "\n")
    print("SYNC OK: both live report and archive report updated.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
