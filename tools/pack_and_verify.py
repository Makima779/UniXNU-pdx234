#!/usr/bin/env python3
"""Reusable gate-check, repack (--vroot, never --kernel-args), and FAT readback verifier.
Caches nm-r6-v2 baseline FAT / prefix / tree hashes in workspace/stage/ to cut pack time.
"""
import argparse
import hashlib
import json
import lzma
import os
import re
import shlex
import shutil
import struct
import subprocess
import zlib
from pathlib import Path

WS = Path(os.environ.get("PDX_WORK_ROOT", "work"))
# No default tree: the old default (WS/kernel) silently packed a stale kernel. --verify-img does not need it.
KDIR = Path(os.environ["PDX_KDIR"]) if os.environ.get("PDX_KDIR") else None
STAGE = WS / "stage"
DUAL = Path(os.environ.get("PDX_DUAL", str(WS / "dual-package")))
BASELINE_IMG = Path(os.environ.get("PDX_FAT_TEMPLATE_IMG", "baselines/nm-r6-v2/boot-nm-r6-v2-baseline.img"))
BASELINE_IMG_SHA = "1035e36e4985f9e07057c60df7efdba50378d751259a27a510f850018ddce224"
DISPLAY069_SHA = "e0d9d74f7bbd60488ba79c4d86b50974c165e48281c438c7a22b9b4485564ac1"
STOCK_SEED = "${PDX_CLEAN_ROOT}/out/d27-data-seed/scratch-data-skip-setup-zh.img"
# NM-R32 c9: stock seed + com.apple.assistant.support "Offline Dictation Status" = {} (fixes dictation/mic spin)
R32_SEED = "${PDX_WORK_ROOT}/data-seed-r32/scratch-data-skip-setup-zh.img"
R32_SEED_SHA = "6c810402f4216d836090d93d332f8d2ede9e6db8b1b32ff6d9ff856fb7af3d56"
# 只接受这两份 unixnu.toml（2026-12-26 用户批准增加日用配置）。日用版 = 开发版去掉 native-ufs-diagnostics=1 和 log=1。
UNIXNU_TOML_PROFILES = {
    "2f664e4224a7f20a5c9c4b0ac4149ffebf3675b8c337a899abd76f0492d02ac3": "dev",
    "c11a8997606d7c3a4f05f05d7c09d99ccfd6a30296b42c7cb23e21510d140c6c": "daily",
    "21464515a69c97d8f03368f50197ec1ab8437b270a3e2aac4982beb0438b8981": "daily-16k-no-cslazy",
}

PROTECTED = {
    Path("${PDX_BASELINES_DIR}/nm-fp-f3-c6r2/boot-nm-fp-f3-c6r2-stable.img"): "5517591892841b2150d62273a84c40a23f501c668ef563cd972e9c08caa5af55",
    Path("${PDX_BASELINES_DIR}/nm-r81-b1/boot-nm-r81-b1-stable.img"): "074ac5b370d27f1f05764d2ede7734a59bf48688f0f32a6c5bd46acae6db940f",
    Path("${PDX_TEMP_DIR}/boot-r125b-te-baseline.img"): "b79fa0ace4d829d4aabd158eca0b4cf1f855ce15fb723e572ed659a6091b603a",
    Path("${PDX_TEMP_DIR}/boot-r117-bgra.img"): "10fc3ceb929cbb566be6d2923f76db4faabb3f6c57108b008e7a197362d53ae7",
    Path("${PDX_TEMP_DIR}/boot-r114-touch-te.img"): "cbc7ed3046cda6fecf3f292d5e7f3da400b641116db75bf1667a4e0ffdb0d635",
    BASELINE_IMG: BASELINE_IMG_SHA,
}

sha = lambda b: hashlib.sha256(b).hexdigest()

def check(ok, msg):
    if not ok:
        raise SystemExit(f"GATE FAILED: {msg}")

def toml_profile(digest: str) -> str:
    """Name of the approved unixnu.toml with this SHA-256; any other file fails the gate."""
    check(digest in UNIXNU_TOML_PROFILES, f"unixnu.toml hash mismatch: {digest}")
    return UNIXNU_TOML_PROFILES[digest]

def cdhash_superblob(blob: bytes, label: str) -> bytes:
    """CDHash (20 bytes) from a CSMAGIC_EMBEDDED_SIGNATURE (0xFADE0CC0) SuperBlob."""
    check(len(blob) >= 12 and struct.unpack_from(">I", blob, 0)[0] == 0xFADE0CC0,
          f"expected embedded signature SuperBlob: {label}")
    count = struct.unpack_from(">I", blob, 8)[0]
    for i in range(count):
        slot, offset = struct.unpack_from(">II", blob, 12 + 8 * i)
        if slot == 0:
            magic, length = struct.unpack_from(">II", blob, offset)
            cd = blob[offset : offset + length]
            check(magic == 0xFADE0C02 and len(cd) > 37 and cd[37] == 2,
                  f"expected a SHA-256 CodeDirectory: {label}")
            return hashlib.sha256(cd).digest()[:20]
    raise SystemExit(f"GATE FAILED: no CodeDirectory slot 0 in signature: {label}")

def cdhash_bytes(d: bytes, label: str) -> bytes:
    """CDHash (20 bytes) of a signed thin 64-bit Mach-O from raw bytes."""
    check(d[:4] == b"\xcf\xfa\xed\xfe", f"not a thin Mach-O: {label}")
    at = 32
    for _ in range(struct.unpack_from("<I", d, 16)[0]):
        cmd, size = struct.unpack_from("<II", d, at)
        if cmd == 0x1D:  # LC_CODE_SIGNATURE
            sig, sig_size = struct.unpack_from("<II", d, at + 8)
            return cdhash_superblob(d[sig : sig + sig_size], label)
        at += size
    raise SystemExit(f"GATE FAILED: no code signature: {label}")

def cdhash(path: Path) -> bytes:
    """CDHash (20 bytes) of a signed thin 64-bit Mach-O, from its primary CodeDirectory."""
    return cdhash_bytes(path.read_bytes(), str(path))

def trust_hashes_bytes(d: bytes, label: str) -> set:
    """All CDHashes of an owner trust bundle (u32 count, u32 offsets, trust cache modules)."""
    check(len(d) >= 8, f"trust bundle too short: {label}")
    n = struct.unpack_from("<I", d)[0]
    check(n > 0 and 4 + 4 * n <= len(d), f"trust bundle module count invalid ({n}): {label}")
    off = list(struct.unpack_from(f"<{n}I", d, 4)) + [len(d)]
    found = set()
    for i in range(n):
        m = d[off[i] : off[i + 1]]
        check(len(m) >= 24, f"trust module {i} truncated: {label}")
        count = struct.unpack_from("<I", m, 20)[0]
        check(len(m) == 24 + 24 * count, f"trust module {i} length: {label}")
        found |= {m[24 + 24 * k : 44 + 24 * k] for k in range(count)}
    return found

def trust_hashes(path: Path) -> set:
    return trust_hashes_bytes(path.read_bytes(), str(path))

def ngpuadd2_macho_cdhashes(d: bytes, label: str, expected_entries: int | None = None, require_metal: bool = True):
    """Parse NGPUADD2 archive, verify zlib entries, and return (count, {rel_path: cdhash_bytes}) for every Mach-O."""
    check(len(d) >= 24 and d[:8] == b"NGPUADD2", f"not an NGPUADD2 archive: {label}")
    count, flags, total_size = struct.unpack_from("<IIQ", d, 8)
    check(total_size == len(d), f"NGPUADD2 total_size mismatch ({total_size} != {len(d)}): {label}")
    if expected_entries is not None:
        check(count == expected_entries, f"NGPUADD2 entry count {count} != expected {expected_entries}: {label}")
    off = 24
    machos = {}
    for i in range(count):
        check(off + 24 <= len(d), f"NGPUADD2 entry {i} header truncated: {label}")
        path_len, mode, raw_size, comp_size = struct.unpack_from("<IIQQ", d, off)
        off += 24
        rel = d[off : off + path_len].decode("utf-8", "replace").rstrip("\x00")
        off = (off + path_len + 7) & ~7
        check(off + comp_size <= len(d), f"NGPUADD2 entry {rel} payload truncated: {label}")
        raw = zlib.decompress(d[off : off + comp_size])
        off = (off + comp_size + 7) & ~7
        check(len(raw) == raw_size, f"NGPUADD2 entry {rel} raw_size mismatch ({len(raw)} != {raw_size}): {label}")
        if raw[:4] == b"\xcf\xfa\xed\xfe":
            machos[rel] = cdhash_bytes(raw, f"{label}:{rel}")
    check(off == len(d), f"NGPUADD2 trailing bytes ({off} != {len(d)}): {label}")
    if require_metal:
        check("addons/NativeAdrenoMetal.bundle/NativeAdrenoMetal" in machos,
              f"NativeAdrenoMetal Mach-O missing from NGPUADD2: {label}")
    return count, machos

def verify_addon_trust_consistency(addon_bytes: bytes, trust_bytes: bytes, addon_label: str, trust_label: str,
                                   expected_entries: int | None = None, require_metal: bool = True):
    """Ensure EVERY Mach-O inside NGPUADD2 (NativeAdrenoMetal, ShengAudio, adrenoprobed, wpa_supplicant, ...) is trusted."""
    count, machos = ngpuadd2_macho_cdhashes(addon_bytes, addon_label, expected_entries, require_metal=require_metal)
    trusted = trust_hashes_bytes(trust_bytes, trust_label)
    missing = [(rel, cd.hex()) for rel, cd in machos.items() if cd not in trusted]
    check(
        not missing,
        "addon <-> trust CDHash mismatch! Untrusted NGPUADD2 Mach-O(s): "
        + ", ".join(f"{rel} ({h})" for rel, h in missing)
        + f" | addon={addon_label} trust={trust_label} "
        "(pair matching --addon and --trust so AMFI will not reject NativeAdrenoMetal / addon binaries!)",
    )
    return count, {rel: cd.hex() for rel, cd in machos.items()}, trusted

def verify_stage3_embedded_trusted(kernel_bytes: bytes, stage3_dir: Path, trusted: set, trust_label: str) -> dict:
    """Verify UniXNUBacklight.dylib plus EVERY embedded stage3/*.dylib and launchd.orig.plist.sig are in trust cache."""
    verified = {}
    bl = stage3_dir / "UniXNUBacklight.dylib"
    check(bl.is_file(), f"missing required {bl}")
    bl_raw = bl.read_bytes()
    check(zlib.compress(bl_raw, 9) in kernel_bytes,
          f"kernel.macho does not embed the current {bl}; rebuild (drop --skip-build)")
    bl_cd = cdhash_bytes(bl_raw, str(bl))
    check(bl_cd in trusted,
          f"backlight dylib CDHash {bl_cd.hex()} is not in trust cache {trust_label}. "
          "Pass the matching --trust (e.g. stage3/owner-trust.bundle) and repack.")
    verified[bl.name] = bl_cd.hex()

    for p in sorted(stage3_dir.glob("*.dylib")):
        if p.name == bl.name:
            continue
        raw = p.read_bytes()
        if raw in kernel_bytes or zlib.compress(raw, 9) in kernel_bytes:
            cd = cdhash_bytes(raw, str(p))
            check(cd in trusted,
                  f"embedded stage3 dylib {p.name} CDHash {cd.hex()} is NOT in trust cache {trust_label}! "
                  "Use the freshly built stage3/owner-trust.bundle (or pass matching --trust / PDX_PACK_TRUST).")
            verified[p.name] = cd.hex()

    sig_p = stage3_dir / "launchd.orig.plist.sig"
    if sig_p.is_file():
        sig_raw = sig_p.read_bytes()
        if sig_raw in kernel_bytes or zlib.compress(sig_raw, 9) in kernel_bytes:
            sig_cd = cdhash_superblob(sig_raw, str(sig_p))
            check(sig_cd in trusted,
                  f"embedded {sig_p.name} CDHash {sig_cd.hex()} is NOT in trust cache {trust_label}!")
            verified[sig_p.name] = sig_cd.hex()
    return verified

def verify_combo(combo, block, fd: Path):
    """Relink independently with the read-back bundle, including handoff and padding."""
    import tempfile
    clean = Path("${PDX_CLEAN_ROOT}")
    kernel = KDIR or Path(__file__).resolve().parents[1] / "kernel"
    check(fd.stat().st_size == 0x300000, "unexpected FD size")
    with tempfile.TemporaryDirectory(prefix="combo-check-") as tmp:
        d = Path(tmp)
        (d / "payload.bundle").write_bytes(block)
        hdr = (kernel / "dual-package/Pdx234ComboInputs.h").read_text()
        for name, src in (("ANDROID", clean / "inputs/handset/Android.original.Image"),
                          ("UEFI_FD", fd.resolve()), ("XNU_BUNDLE", d / "payload.bundle")):
            hdr, count = re.subn(rf'^#define {name}_INPUT_PATH ".*"$',
                                 f'#define {name}_INPUT_PATH "{src}"', hdr, flags=re.M)
            check(count == 1, f"combo input {name}")
        (d / "Pdx234ComboInputs.h").write_text(hdr)
        run_cmd("clang", "--target=aarch64-none-elf", "-I", d, "-c",
                clean / "src/uefi-pdx234/BootShim/Pdx234Combo.S", "-o", d / "shim.o")
        run_cmd("ld.lld", "--image-base=0", "-Ttext=0", "-e", "_Head", d / "shim.o", "-o", d / "shim.elf")
        run_cmd("llvm-objcopy", "-O", "binary", d / "shim.elf", d / "combo")
        check(combo == (d / "combo").read_bytes(), "custom FD combo mismatch")


def extract_fat(path: Path, fat: Path, pinned: str | None = None, uefi_fd: Path | None = None) -> str:
    data = path.read_bytes()
    if pinned:
        check(sha(data) == pinned, f"pinned sha mismatch: {path}")
    check(data[:8] == b"ANDROID!", "Android header")
    size = struct.unpack_from("<I", data, 8)[0]
    combo = memoryview(data)[4096 : 4096 + size]
    tail = struct.unpack("<8sIIQQQIIQQQQ", combo[-80:])
    start, length = tail[-2:]
    check(tail[:3] == (b"PXCBHOF1", 2, 80) and start + length <= size - 80, "combo handoff")
    block = combo[start : start + length]
    if uefi_fd is not None:
        verify_combo(combo, block, uefi_fd)
    magic, offset, packed, raw_size, crc, reserved = struct.unpack_from("<8s4IQ", block)
    check((magic, offset, packed, reserved) == (b"PDXFAT02", 32, len(block) - 32, 0), "FAT header")
    raw = lzma.decompress(block[offset:], format=lzma.FORMAT_ALONE)
    check(len(raw) == raw_size and zlib.crc32(raw) == crc, "FAT length/CRC")
    fat.write_bytes(raw)
    prefix = bytearray(combo[:start])
    for at in (0x10, 0x1B0):
        check(struct.unpack_from("<Q", prefix, at)[0] == size, "combo size literal")
        struct.pack_into("<Q", prefix, at, 0)
    handoff = size - 80
    pages = handoff >> 12
    adrp = 0x90000001 | ((pages & 3) << 29) | ((pages >> 2) << 5)
    add = 0x91000021 | ((handoff & 4095) << 10)
    check(struct.unpack_from("<II", prefix, 0x160) == (adrp, add), "handoff address")
    prefix[0x160:0x168] = bytes(8)
    return sha(prefix)

def run_cmd(*args):
    return subprocess.check_output([str(x) for x in args], cwd=WS)

def tree_hashes(d: Path):
    return {str(p.relative_to(d)): sha(p.read_bytes()) for p in d.rglob("*") if p.is_file()}

def load_or_build_baseline_cache():
    cache_meta = STAGE / "baseline.cache.json"
    baseline_fat = STAGE / "baseline.fat"
    vroot = STAGE / "kernel.macho.vroot"
    adt = STAGE / "kernel.macho.adt"
    payload = Path("EFI/UniXNU/Payloads")

    if cache_meta.is_file() and baseline_fat.is_file() and vroot.is_file() and adt.is_file():
        meta = json.loads(cache_meta.read_text())
        if meta.get("baseline_img_sha") == BASELINE_IMG_SHA and meta.get("adt_bytes") == 14492:
            return meta["prefix"], meta["original_tree"], vroot, adt.read_bytes()

    prefix = extract_fat(BASELINE_IMG, baseline_fat, BASELINE_IMG_SHA)
    baseline_vroot = run_cmd("mtype", "-i", baseline_fat, "::/" + str(payload / "kernel.macho.vroot"))
    baseline_adt = run_cmd("mtype", "-i", baseline_fat, "::/" + str(payload / "kernel.macho.adt"))
    check(len(baseline_adt) == 14492, "baseline ADT 14492 bytes")
    vroot.write_bytes(baseline_vroot)
    adt.write_bytes(baseline_adt)

    dual_stage = DUAL / "stage"
    if dual_stage.exists():
        shutil.rmtree(dual_stage)
    dual_stage.mkdir(parents=True)
    run_cmd("mcopy", "-s", "-i", baseline_fat, "::/EFI", dual_stage)
    original = tree_hashes(dual_stage)
    shutil.rmtree(dual_stage, ignore_errors=True)

    meta = {
        "baseline_img_sha": BASELINE_IMG_SHA,
        "prefix": prefix,
        "adt_bytes": len(baseline_adt),
        "original_tree": original,
    }
    cache_meta.write_text(json.dumps(meta, indent=2) + "\n")
    return prefix, original, vroot, baseline_adt

def verify_boot_image(img_path: Path, expected_entries: int | None = None, require_metal: bool = True, stage3_dir: Path | None = None, uefi_fd: Path | None = None):
    """Standalone FAT readback & addon<->trust cross-check on any existing PDX234 boot.img."""
    import tempfile
    check(img_path.is_file(), f"image not found: {img_path}")
    size = img_path.stat().st_size
    check(size <= 98304 * 1024, f"boot image too large: {size // 1024} KiB")
    with tempfile.TemporaryDirectory(prefix="pdx-verify-") as td:
        fat = Path(td) / "verify.fat"
        extract_fat(img_path, fat, uefi_fd=uefi_fd)
        payload = "EFI/UniXNU/Payloads"
        toml_bytes = run_cmd("mtype", "-i", fat, "::/EFI/UniXNU/unixnu.toml")
        profile = toml_profile(sha(toml_bytes))
        adt_bytes = run_cmd("mtype", "-i", fat, f"::/{payload}/kernel.macho.adt")
        check(len(adt_bytes) == 14492, f"ADT size {len(adt_bytes)} != 14492")
        fat_addon = run_cmd("mtype", "-i", fat, f"::/{payload}/kernel.macho.gpuaddon")
        fat_trust = run_cmd("mtype", "-i", fat, f"::/{payload}/kernel.macho.trustcache")
        entry_count, addon_machos, trusted = verify_addon_trust_consistency(
            fat_addon, fat_trust, f"{img_path.name}:kernel.macho.gpuaddon", f"{img_path.name}:kernel.macho.trustcache",
            expected_entries=expected_entries, require_metal=require_metal,
        )
        embedded_trusted = {}
        if stage3_dir is not None:
            fat_kernel = run_cmd("mtype", "-i", fat, f"::/{payload}/kernel.macho")
            embedded_trusted = verify_stage3_embedded_trusted(
                fat_kernel, stage3_dir, trusted, f"{img_path.name}:kernel.macho.trustcache"
            )
    summary = {
        "verify_img": str(img_path),
        "image_sha256": sha(img_path.read_bytes()),
        "image_kib": size // 1024,
        "unixnu_toml_profile": profile,
        "unixnu_toml_sha256": sha(toml_bytes),
        "adt_bytes": len(adt_bytes),
        "addon_entries": entry_count,
        "addon_macho_cdhashes_trusted": addon_machos,
        "embedded_dylib_cdhashes_trusted": embedded_trusted,
    }
    print(f"VERIFY-IMG GATES PASSED: {img_path} ({summary['image_kib']} KiB, toml={summary['unixnu_toml_profile']}, sha256={summary['image_sha256']})")
    print(json.dumps(summary, indent=2))

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", help="Run name, e.g. nm-r12")
    ap.add_argument("--cand", help="Candidate tag, e.g. c1 or c2")
    ap.add_argument("--addon", help="NGPUADD2 addon to pack (required unless --verify-img)")
    ap.add_argument("--trust", help="owner-trust bundle to pack (required unless --verify-img)")
    ap.add_argument("--addon-entries", type=int, help="expected NGPUADD2 entry count, e.g. 18 for the kernel-mega-G base addon (required unless --verify-img)")
    ap.add_argument("--data-seed", default=R32_SEED, help="packed Data seed (default: NM-R32 fixed seed; pass STOCK path to revert); must be named scratch-data-skip-setup-zh.img")
    ap.add_argument("--allow-no-metal", action="store_true", help="skip requiring NativeAdrenoMetal inside NGPUADD2 (emergency non-GPU images only)")
    ap.add_argument("--uefi-fd", type=Path, help="embed and independently verify this UEFI FD")
    ap.add_argument("--verify-img", default=None, help="standalone read-only FAT + addon<->trust verification on an existing boot.img")
    ap.add_argument("--stage3", default=None, help="optional stage3 directory for --verify-img embedded dylib checks")
    args = ap.parse_args()

    if args.verify_img:
        verify_boot_image(
            Path(args.verify_img),
            expected_entries=args.addon_entries,
            require_metal=not args.allow_no_metal,
            uefi_fd=args.uefi_fd,
            stage3_dir=Path(args.stage3) if args.stage3 else None,
        )
        return

    check(bool(args.run and args.cand), "--run and --cand are required unless --verify-img is used")
    check(KDIR is not None, "PDX_KDIR is not set: name the kernel tree to pack, e.g. PDX_KDIR=${PDX_WORK_ROOT}/kernel-mega-G")
    check((KDIR / "stage3/kernel.macho").is_file(), f"no built kernel in PDX_KDIR: {KDIR}/stage3/kernel.macho")
    check(bool(args.addon and args.trust and args.addon_entries is not None),
          "--addon, --trust and --addon-entries are required unless --verify-img is used")
    if args.data_seed == R32_SEED:
        check(sha(Path(R32_SEED).read_bytes()) == R32_SEED_SHA, "R32 data seed hash drifted")

    run_dir = Path("${PDX_RUNS_DIR}") / args.run
    logs = run_dir / "logs"
    logs.mkdir(parents=True, exist_ok=True)

    kernel = KDIR / "stage3/kernel.macho"
    addon_path = Path(args.addon)
    trust_path = Path(args.trust)
    image = run_dir / f"boot-pdx234-{args.run}-{args.cand}.img"

    # 1. Source & baseline gates
    platform = KDIR / "source/drivers/SonyOledBacklight/platform069"
    selected = KDIR / "source/package/selected071/oled"
    left = {p.name: p for p in platform.iterdir() if p.is_file()}
    right = {p.name: p for p in selected.iterdir() if p.is_file()}
    names = sorted(left.keys() & right.keys())
    check(len(names) == 8 and all(left[n].read_bytes() == right[n].read_bytes() for n in names), "8 OLED files mismatch")
    disp_sha = sha((platform / "Display069.c").read_bytes())
    check(disp_sha == DISPLAY069_SHA, f"Display069.c hash {disp_sha}")
    check(addon_path.is_file() and trust_path.is_file(), "addon or trustcache missing")
    for path, expected in PROTECTED.items():
        check(path.is_file() and sha(path.read_bytes()) == expected, f"protected baseline changed: {path}")
    prelink = json.loads((KDIR / "stage3/prelink/kernel.json").read_text())
    check(prelink.get("missing") == {} and prelink.get("stubbed") == {}, "strict prelink 0/0 failed")
    kernel_bytes = kernel.read_bytes()
    kernel_sha = sha(kernel_bytes)
    addon_bytes = addon_path.read_bytes()
    trust_bytes = trust_path.read_bytes()

    # Cross-check ALL NGPUADD2 Mach-Os (NativeAdrenoMetal, ShengAudio, adrenoprobed, wpa_supplicant)
    # AND ALL embedded stage3/*.dylib (+ launchd.orig.plist.sig) against the packed trust cache BEFORE repack.
    _, addon_machos_pre, trusted_pre = verify_addon_trust_consistency(
        addon_bytes, trust_bytes, str(addon_path), str(trust_path),
        expected_entries=args.addon_entries, require_metal=not args.allow_no_metal,
    )
    embedded_pre = verify_stage3_embedded_trusted(kernel_bytes, KDIR / "stage3", trusted_pre, str(trust_path))
    dylib_cdhash_hex = embedded_pre["UniXNUBacklight.dylib"]

    # 2. Cached baseline FAT metadata
    prefix, original, vroot, baseline_adt = load_or_build_baseline_cache()
    payload = Path("EFI/UniXNU/Payloads")
    toml = str(Path("EFI/UniXNU/unixnu.toml"))

    DUAL.mkdir(parents=True, exist_ok=True)
    hdr = (KDIR / "dual-package/Pdx234ComboInputs.h").read_text()
    hdr, cnt = re.subn(
        r'^#define XNU_BUNDLE_INPUT_PATH ".*"$',
        f'#define XNU_BUNDLE_INPUT_PATH "{DUAL}/payload.bundle"',
        hdr,
        flags=re.M,
    )
    check(cnt == 1, "combo header substitution")
    (DUAL / "Pdx234ComboInputs.h").write_text(hdr)

    # 3. Repack with --vroot (never --kernel-args) into WSL-local ext4 first, then single-copy to /mnt/d after all gates pass
    local_image = DUAL / f".pack-{args.run}-{args.cand}.img"
    local_image.unlink(missing_ok=True)
    argv = [
        "python3", "-B",
        str(KDIR / "repack-clean-boot-image.py"),
        "--kernel", str(kernel),
        "--vroot", str(vroot),
        "--trustcache", str(trust_path),
        "--gpuaddon", str(addon_path),
        "--data-seed", args.data_seed,
        "--ephemeral-storage",
        "--dram-base", "0x980000000",
        "--dram-size", "0x180000000",
        "--memory-size", "0x130000000",
        "--smp",
        "--dual-dir", str(DUAL),
        "--out-img", str(local_image),
    ]
    if args.uefi_fd:
        argv.extend(["--uefi-fd", str(args.uefi_fd.resolve())])
    check("--kernel-args" not in argv and argv[argv.index("--vroot") + 1] == str(vroot), "pack arguments")
    (logs / f"pack-command-{args.cand}.txt").write_text(shlex.join(argv) + "\n")
    try:
        with (logs / f"package-{args.cand}.log").open("wb") as stream:
            subprocess.run(argv, cwd=WS, stdout=stream, stderr=subprocess.STDOUT, check=True)

        # 4. Readback & FAT gates (all verified on WSL-local ext4 before copying to /mnt/d)
        size = local_image.stat().st_size
        check(size <= 98304 * 1024, f"boot image too large: {size // 1024} KiB")
        final_fat = DUAL / "final.fat"
        actual = extract_fat(local_image, final_fat, uefi_fd=args.uefi_fd)
        if args.uefi_fd is None:
            check(actual == prefix, "combo prefix mismatch")
        readback = DUAL / "readback"
        if readback.exists():
            shutil.rmtree(readback)
        readback.mkdir()
        run_cmd("mcopy", "-s", "-i", final_fat, "::/EFI", readback)
        actual = tree_hashes(readback)
        permitted = {
            str(payload / "kernel.macho"),
            str(payload / "kernel.macho.gpuaddon"),
            str(payload / "kernel.macho.trustcache"),
            toml,  # content is held to UNIXNU_TOML_PROFILES below
        }
        seed_changed = args.data_seed != STOCK_SEED
        if seed_changed:
            permitted.add(str(payload / "scratch-data.img"))
        check(
            actual.keys() == original.keys() and all(actual[k] == original[k] for k in actual.keys() - permitted),
            "unexpected FAT diff outside kernel/addon/trust",
        )
        if seed_changed:
            check(actual[str(payload / "scratch-data.img")] == sha(Path(args.data_seed).read_bytes()), "FAT data seed mismatch")
        profile = toml_profile(actual[toml])
        check(actual[str(payload / "kernel.macho")] == kernel_sha, "FAT kernel mismatch")
        check(actual[str(payload / "kernel.macho.gpuaddon")] == sha(addon_path.read_bytes()), "FAT addon mismatch")
        check(actual[str(payload / "kernel.macho.trustcache")] == sha(trust_path.read_bytes()), "FAT trust mismatch")
        adt_bytes = (readback / payload / "kernel.macho.adt").read_bytes()
        check(len(adt_bytes) == 14492 and adt_bytes == baseline_adt, "ADT mismatch")
        check((readback / payload / "kernel.macho.vroot").read_bytes() == vroot.read_bytes(), "vroot mismatch")
        ngpu = (readback / payload / "kernel.macho.gpuaddon").read_bytes()
        fat_trust = (readback / payload / "kernel.macho.trustcache").read_bytes()
        fat_kernel = (readback / payload / "kernel.macho").read_bytes()
        _, addon_machos_fat, trusted_fat = verify_addon_trust_consistency(
            ngpu, fat_trust, "FAT:kernel.macho.gpuaddon", "FAT:kernel.macho.trustcache",
            expected_entries=args.addon_entries, require_metal=not args.allow_no_metal,
        )
        embedded_fat = verify_stage3_embedded_trusted(fat_kernel, KDIR / "stage3", trusted_fat, "FAT:kernel.macho.trustcache")
        check(addon_machos_fat == addon_machos_pre and embedded_fat == embedded_pre, "FAT readback CDHash set diverged from pre-pack")

        shutil.rmtree(readback, ignore_errors=True)
        final_fat.unlink(missing_ok=True)

        img_sha = sha(local_image.read_bytes())
        shutil.copyfile(local_image, image)
        check(image.stat().st_size == size, "copied image size mismatch")
    finally:
        local_image.unlink(missing_ok=True)

    summary = {
        "image_path": str(image),
        "image_sha256": img_sha,
        "image_kib": size // 1024,
        "kernel_sha256": kernel_sha,
        "data_seed_sha256": sha(Path(args.data_seed).read_bytes()),
        "addon_sha256": sha(addon_bytes),
        "trust_sha256": sha(trust_bytes),
        "unixnu_toml_profile": profile,
        "unixnu_toml_sha256": actual[toml],
        "adt_bytes": len(adt_bytes),
        "vroot_matches_baseline": True,
        "addon_entries": args.addon_entries,
        "strict_unresolved": 0,
        "strict_stubs": 0,
        "oled_8_files_equal": True,
        "Display069_sha256": disp_sha,
        "backlight_dylib_cdhash_trusted": dylib_cdhash_hex,
        "addon_macho_cdhashes_trusted": addon_machos_fat,
        "embedded_dylib_cdhashes_trusted": embedded_fat,
    }
    (logs / f"final-gates-{args.cand}.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(f"ALL GATES PASSED: {image} ({summary['image_kib']} KiB, toml={summary['unixnu_toml_profile']}, sha256={summary['image_sha256']})")
    print(json.dumps(summary, indent=2))

if __name__ == "__main__":
    main()
