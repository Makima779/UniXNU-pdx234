#!/usr/bin/env python3
"""Automated open-source release hygiene scanner for UniXNU-pdx234-16k.

Strictly checks for:
  1. Forbidden proprietary/binary/firmware/artifact file extensions & backup files
  2. Unapproved .plist files
  3. Large files (> 512 KiB)
  4. Binary blobs (NUL bytes in initial 4 KiB)
  5. Strict PII/secret/host-path/device-identifier violations
  6. Advisory notices (carrier names, absolute host paths, IPs, usernames, mobile numbers)
     - Fails build by default unless --allow-advisory is explicitly passed.
"""
from __future__ import annotations

import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

FORBIDDEN_EXTS = {
    ".img", ".bin", ".mbn", ".dylib", ".so", ".a", ".o", ".d", ".elf", ".macho",
    ".bundle", ".nmir3", ".nmpack", ".metallib", ".air", ".png", ".jpg", ".jpeg",
    ".gif", ".bmp", ".mp4", ".mov", ".wav", ".pcap", ".pcapng", ".log",
    ".pem", ".key", ".p12", ".pfx", ".cer", ".crt", ".mobileprovision",
    ".tar", ".gz", ".xz", ".bz2", ".zip", ".7z", ".zst", ".vhdx", ".ipsw",
    ".dmg", ".im4p", ".dtb", ".fd", ".efi", ".pyc", ".pyo", ".raw", ".pkl",
    ".npy", ".tracev3", ".su", ".map", ".ips",
}

FORBIDDEN_FILENAMES = {
    "ModemTaData.inc",
    "TA.img",
    "wlan.conf",
    "abp-policy.conf",
    "id_rsa",
    "id_ed25519",
}

# Allowed .plist files authored by this project (zero Apple proprietary plists)
ALLOWED_PLISTS = {
    "drivers/adreno740/Info.plist",
    "userspace/UniXNUFP/com.apple.biometrickitd.plist",
}

# RFC 5737 / loopback / link-local / unspecified / mask / placeholder IPs allowed in code/docs
_SAFE_IP_PREFIXES = (
    "0.", "127.", "10.", "192.0.2.", "198.51.100.", "203.0.113.",
    "169.254.", "255.", "224.", "239.", "172.16.", "192.168.",
)
_IP_RX = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")

# Strict patterns that must have ZERO matches anywhere in the repo (outside this scanner)
STRICT_PATTERNS = [
    ("fastboot_serial", re.compile(r"QV7700YDJD", re.I)),
    ("personal_device_name", re.compile(r"\bShiki\b", re.I)),
    ("imei_prefix", re.compile(r"35004648")),
    ("full_imei_15", re.compile(r"\b35\d{13}\b")),
    ("windows_admin_path", re.compile(r"C:[\\/]+Users[\\/]+Administrator", re.I)),
    ("private_key_pem", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("github_token", re.compile(r"\b(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("api_key_sk", re.compile(r"\bsk-[A-Za-z0-9]{20,}\b")),
    ("real_iccid", re.compile(r"\b89\d{17,19}\b")),
    ("real_imsi_cn", re.compile(r"\b4600[0-9]\d{10}\b")),
    ("home_wifi_ssid", re.compile(r"OpenWrt(5|2\.4)(-Open)?", re.I)),
    ("personal_host_dir", re.compile(r"D:[\\/]+codex[\\/]+(baselines|efs-backup)", re.I)),
    ("wsl_host_dir", re.compile(r"/mnt/d/codex/(baselines|efs-backup)", re.I)),
    ("asn1_der_cert_blob", re.compile(r"0x30\s*,\s*0x82\s*,")),
    ("sony_ta_cert_marker", re.compile(r"(x_root_conf|x_conf_hwconfig|kTa07d3\s*\[)", re.I)),
    ("personal_username_home", re.compile(r"(/Users/|/home/)(?!user\b|runner\b|builder\b)[A-Za-z][A-Za-z0-9_-]*")),
    ("china_mobile_num", re.compile(r"(?<![0-9A-Fa-f])(?:\+?86[- ]?)?1[3-9]\d{2}(?!0{7})(?:\d{7})(?![0-9A-Fa-f]|[uU][lL]{0,2}\b)")),
]

# Advisory patterns (must also be resolved to 0 before release)
ADVISORY_PATTERNS = [
    ("d_codex_ref", re.compile(r"(D:[\\/]+codex|/mnt/d/codex)", re.I)),
    ("root_workspace_ref", re.compile(r"/root/(codex-workspace|unixnu-clean|unixnu-build|pdx234-unixnu|wt/)")),
    ("carrier_test_name", re.compile(r"\b(yallo|yesss!|Red Bull MOBILE|Sunrise)\b", re.I)),
    ("local_win_drive_path", re.compile(r"\b[CDEF]:[\\/]+(codex|Users|Temp|Windows)[\\/]", re.I)),
    ("win_admin_user", re.compile(r"\badministrator\b", re.I)),
]


def is_binary_file(p: Path) -> bool:
    try:
        with p.open("rb") as f:
            return b"\x00" in f.read(4096)
    except OSError:
        return True


def is_suspicious_ipv4(ip: str, line: str) -> bool:
    # Skip version-like strings (e.g. "1.2.3.4", "27.0.1.0") or struct/macro contexts
    if ip.startswith(_SAFE_IP_PREFIXES):
        return False
    # Common version strings / OIDs / hardware tuples
    low = line.lower()
    if any(tok in low for tok in ("version", "ver=", "oid", "tuple", "schema", "spdx", "ios ", "macos", "ipados", "sdk", "clang", "llvm", "gcc", "darwin", "xnu", "python", "ieee", "rfc", "1.0.0.0", "2.0.0.0")):
        return False
    parts = [int(x) for x in ip.split(".")]
    # Filter obvious sequential/synthetic test values like 1.2.3.4 or 0.0.0.0
    if parts in ([1, 2, 3, 4], [4, 3, 2, 1], [1, 1, 1, 1], [8, 8, 8, 8], [8, 8, 4, 4]):
        return False
    # Require non-trivial first octet typical of routable unicast (avoid version quads like 27.0.1.x)
    if parts[0] < 11 or parts[0] >= 224:
        return False
    return True


def main() -> int:
    strict_hits: list[tuple[str, str, int, str]] = []
    advisory_hits: list[tuple[str, str, int, str]] = []
    bad_files: list[tuple[str, str]] = []
    large_files: list[tuple[str, int]] = []
    binary_files: list[tuple[str, int]] = []

    self_rel = Path(__file__).resolve().relative_to(ROOT).as_posix()
    allow_advisory = "--allow-advisory" in sys.argv
    verbose = "--verbose" in sys.argv

    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = sorted(d for d in dirnames if d != ".git")
        for fn in sorted(filenames):
            p = Path(dirpath) / fn
            rel = p.relative_to(ROOT).as_posix()
            ext = p.suffix.lower()
            low = fn.lower()

            if (
                fn in FORBIDDEN_FILENAMES
                or fn.startswith("ModemTaData") and not fn.endswith(".example")
                or ext in FORBIDDEN_EXTS
                or ".bak" in low
                or ".orig" in low
                or low.endswith(".tmp")
                or low.endswith(".swp")
            ):
                bad_files.append((rel, f"forbidden file/ext ({fn})"))
                continue
            if ext == ".plist" and rel not in ALLOWED_PLISTS:
                bad_files.append((rel, "unapproved .plist"))
                continue

            sz = p.stat().st_size
            if sz > 512 * 1024:
                large_files.append((rel, sz))

            if is_binary_file(p):
                binary_files.append((rel, sz))
                continue

            if rel == self_rel:
                continue

            try:
                text = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue

            for lineno, line in enumerate(text.splitlines(), 1):
                for name, rx in STRICT_PATTERNS:
                    if rx.search(line):
                        strict_hits.append((name, rel, lineno, line.strip()[:140]))
                for name, rx in ADVISORY_PATTERNS:
                    if rx.search(line):
                        advisory_hits.append((name, rel, lineno, line.strip()[:140]))
                for m in _IP_RX.finditer(line):
                    ip = m.group(0)
                    if is_suspicious_ipv4(ip, line):
                        advisory_hits.append(("ipv4_non_rfc", rel, lineno, f"{ip} in: {line.strip()[:110]}"))

    print(f"=== UniXNU-pdx234-16k Release Hygiene Scan: {ROOT} ===")
    print(f"  Forbidden/backup files : {len(bad_files)}")
    for rel, why in bad_files[:40]:
        print(f"    [BAD_FILE] {rel} ({why})")

    print(f"  Binary files (NUL)     : {len(binary_files)}")
    for rel, sz in binary_files[:40]:
        print(f"    [BINARY]   {rel} ({sz} B)")

    print(f"  Large files (>512 KiB) : {len(large_files)}")
    for rel, sz in large_files[:40]:
        print(f"    [LARGE]    {rel} ({sz // 1024} KiB)")

    print(f"  STRICT violations      : {len(strict_hits)}")
    for name, rel, ln, snippet in strict_hits[:80]:
        print(f"    [STRICT:{name}] {rel}:{ln}: {snippet}")

    print(f"  Advisory notices       : {len(advisory_hits)}")
    by_kind: dict[str, int] = {}
    for name, rel, ln, _ in advisory_hits:
        by_kind[name] = by_kind.get(name, 0) + 1
    for k, v in sorted(by_kind.items()):
        print(f"    [ADV:{k}] {v} hits")
    if verbose:
        for name, rel, ln, snippet in advisory_hits[:200]:
            print(f"      {name} {rel}:{ln}: {snippet}")

    failed = bool(
        bad_files
        or binary_files
        or large_files
        or strict_hits
        or (advisory_hits and not allow_advisory)
    )
    print(
        "\nRESULT:",
        "FAIL"
        if failed
        else "PASS (0 forbidden, 0 binary, 0 large, 0 strict, 0 unresolved advisory)",
    )
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
