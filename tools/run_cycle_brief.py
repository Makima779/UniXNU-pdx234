#!/usr/bin/env python3
r"""PDX234 省 Token 一键包装器：把构建/封包/刷机/真机查询压缩成 <=20 行关键摘要，全量日志自动落盘。

用法示例:
  python tools\run_cycle_brief.py build nm-r50 c29 --kdir ${PDX_WORK_ROOT}/kernel-mega-G --cam-dylib ${PDX_RUNS_DIR}/nm-cam-audio-batch1-offline/userland/UniXNUCam.dylib --addon ${PDX_RUNS_DIR}/nm-mega-all5/base/kernel.macho.gpuaddon --trust ${PDX_RUNS_DIR}/nm-mega-all5/base/owner-trust.bundle --addon-entries 18
  python tools\run_cycle_brief.py flash-check nm-r50 c29 --rollback f3c6r2 --cmd STATUS --cmd AUDIO
  python tools\run_cycle_brief.py all nm-r50 c29 --kdir ... --cam-dylib ... --addon ... --trust ... --addon-entries 18 --rollback f3c6r2 --cmd STATUS --cmd AUDIO
  python tools\run_cycle_brief.py query "IMAGES audiomxd" --grep "Sheng|Audio" --max-lines 20 --out ${PDX_RUNS_DIR}\nm-r50\logs\c29-img.txt
"""
import argparse
import os
import re
import subprocess
import sys
import time
from pathlib import Path

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(errors="replace")
    except Exception:
        pass

BIN_DIR = Path(__file__).resolve().parent
RUNS_DIR = Path(r"${PDX_RUNS_DIR}")

BUILD_KEEP_RE = re.compile(
    r"(ALL GATES|FAILED|image_sha256|strict_|addon_entries|kernel_sha256|BUILD FAILED| error:|fatal error:|NativeAdrenoMetal|cdhash|embedded_dylib|addon_macho)",
    re.IGNORECASE,
)
FLASH_KEEP_RE = re.compile(
    r"(OKAY|FAILED|回滚|rollback|健康|te=|hz=|gpu_jobs|fault|error|开机|超时|SHA|boot_a|PDX234|低电量|battery-voltage|batt\()",
    re.IGNORECASE,
)


def _ensure_logs(run: str) -> Path:
    d = RUNS_DIR / run / "logs"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _run_build(args) -> int:
    logs = _ensure_logs(args.run)
    log_path = logs / f"brief-build-{args.cand}.log"

    cmd_parts = [
        "bash",
        "tools/build_and_pack.sh",
        args.run,
        args.cand,
    ]
    if args.skip_build:
        cmd_parts.append("--skip-build")
    if args.addon:
        cmd_parts.extend(["--addon", args.addon])
    if args.trust:
        cmd_parts.extend(["--trust", args.trust])
    if args.addon_entries is not None:
        cmd_parts.extend(["--addon-entries", str(args.addon_entries)])
    if getattr(args, "data_seed", None):
        cmd_parts.extend(["--data-seed", args.data_seed])

    wsl_cmd = " ".join(cmd_parts)
    envp = []
    if getattr(args, "kdir", None):
        envp.append(f"PDX_KDIR={args.kdir}")
    if getattr(args, "cam_dylib", "none") != "none":
        envp.append(f"PDX_CAM_DYLIB={args.cam_dylib}")
    if getattr(args, "dual", None):
        envp.append(f"PDX_DUAL={args.dual}")
    if getattr(args, "pack_trust", None):
        envp.append(f"PDX_PACK_TRUST={args.pack_trust}")
    if envp:
        wsl_cmd = "env " + " ".join(envp) + " " + wsl_cmd
    t0 = time.time()
    p = subprocess.run(
        # 各内核树都由 root 编译，部分产物只有 root 能读；用默认用户跑 --skip-build 会报权限错误
        ["wsl", "-u", "root", "-e", "bash", "-c", wsl_cmd],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    elapsed = time.time() - t0
    output = p.stdout or ""
    log_path.write_text(output, encoding="utf-8", errors="replace")

    lines = output.splitlines()
    hits = [ln.strip() for ln in lines if BUILD_KEEP_RE.search(ln)]
    status = "OK" if p.returncode == 0 else f"FAIL(rc={p.returncode})"
    print(f"[BUILD {args.run}/{args.cand}] {status} {elapsed:.1f}s | full_log={log_path}")
    if p.returncode == 0:
        for ln in hits[-10:]:
            print("  " + ln[:180])
    else:
        err_lines = [ln.strip() for ln in lines if re.search(r"error:|FAILED|Traceback", ln, re.I)]
        for ln in (err_lines[:8] if err_lines else lines[-10:]):
            print("  " + ln[:180])
    return p.returncode


def _send_query(cmd_str: str, timeout: float) -> str:
    sys.path.insert(0, str(BIN_DIR))
    import bench  # noqa: E402

    return bench.send(cmd_str, timeout)


def _print_filtered(label: str, text: str, grep_pat: str | None, max_lines: int, out_path: Path | None):
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(text, encoding="utf-8", errors="replace")
    lines = text.splitlines()
    total = len(lines)
    if grep_pat:
        rx = re.compile(grep_pat, re.IGNORECASE)
        lines = [ln for ln in lines if rx.search(ln)]
    shown = lines[:max_lines]
    meta = f"lines={total}"
    if grep_pat:
        meta += f" matched={len(lines)}"
    if out_path is not None:
        meta += f" log={out_path}"
    print(f"[{label}] {meta}")
    for ln in shown:
        print("  " + ln[:200])
    if len(lines) > max_lines:
        print(f"  ... ({len(lines) - max_lines} more lines omitted; see full log)")


def _run_flash_check(args) -> int:
    logs = _ensure_logs(args.run)
    img = Path(args.img) if args.img else (RUNS_DIR / args.run / f"boot-pdx234-{args.run}-{args.cand}.img")
    if not img.exists():
        print(f"[FLASH {args.run}/{args.cand}] FAIL: image not found: {img}")
        return 2

    env = os.environ.copy()
    if args.rollback:
        env["PDX_ROLLBACK"] = args.rollback

    flash_log = logs / f"brief-flash-{args.cand}.log"
    t0 = time.time()
    p = subprocess.run(
        [sys.executable, str(BIN_DIR / "cycle.py"), "flash", str(img)],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
    )
    elapsed = time.time() - t0
    output = p.stdout or ""
    flash_log.write_text(output, encoding="utf-8", errors="replace")

    lines = output.splitlines()
    hits = [ln.strip() for ln in lines if FLASH_KEEP_RE.search(ln)]
    status = "OK" if p.returncode == 0 else f"FAIL(rc={p.returncode})"
    print(f"[FLASH {args.run}/{args.cand}] {status} {elapsed:.1f}s | full_log={flash_log}")
    for ln in (hits[-8:] if hits else lines[-8:]):
        print("  " + ln[:180])
    if p.returncode != 0:
        return p.returncode

    if args.wait > 0:
        time.sleep(args.wait)

    cmds = args.cmd or ["STATUS"]
    for idx, c in enumerate(cmds, 1):
        safe_name = re.sub(r"[^A-Za-z0-9_-]+", "_", c).strip("_")[:32] or f"cmd{idx}"
        out_file = logs / f"brief-{args.cand}-{safe_name}.txt"
        try:
            resp = _send_query(c, args.timeout)
            _print_filtered(f"CMD {c}", resp, args.grep, args.max_lines, out_file)
        except Exception as e:
            print(f"[CMD {c}] ERROR: {e}")
            return 1
    return 0


def _run_query(args) -> int:
    out_path = Path(args.out) if args.out else None
    try:
        resp = _send_query(args.usb_cmd, args.timeout)
    except Exception as e:
        print(f"[QUERY {args.usb_cmd}] ERROR: {e}")
        return 1
    _print_filtered(f"QUERY {args.usb_cmd}", resp, args.grep, args.max_lines, out_path)
    return 0


def _add_build_flags(sp):
    sp.add_argument("run", help="轮次名，如 nm-r50")
    sp.add_argument("cand", help="候选名，如 c29")
    sp.add_argument("--skip-build", action="store_true")
    sp.add_argument("--addon", required=True, help="WSL 路径，如 ${PDX_HOME}/...")
    sp.add_argument("--trust", required=True, help="WSL 路径，如 ${PDX_HOME}/...")
    sp.add_argument("--addon-entries", type=int, required=True)
    sp.add_argument("--kdir", required=True, help="WSL 内核树（PDX_KDIR），现行底座 ${PDX_WORK_ROOT}/kernel-mega-G；没有默认值")
    sp.add_argument("--cam-dylib", required=True, help="WSL 相机注入库（PDX_CAM_DYLIB）；确实不要相机就写 none")
    sp.add_argument("--dual", default=None, help="WSL dual-package 覆盖（PDX_DUAL）")
    sp.add_argument("--data-seed", default=None, help="WSL 数据种子路径，如 48 GiB 种子 ${PDX_RUNS_DIR}/nm-persist-dpu4-g/seed48/scratch-data-skip-setup-zh.img；默认用 pack_and_verify.py 的 R32 种子")
    sp.add_argument("--pack-trust", default=None, help="封包用 trust（PDX_PACK_TRUST），默认同 --trust")


def _add_flash_flags(sp):
    sp.add_argument("--img", default=None, help="覆盖默认镜像路径")
    sp.add_argument("--rollback", default=None, help="设置 PDX_ROLLBACK：f3c6r2（默认）、r81b1、r72c135、r72c134 或 r125b")
    sp.add_argument("--wait", type=float, default=0.0, help="开机后再额外等待秒数")
    sp.add_argument("--cmd", action="append", help="开机后执行的 USB 命令，可重复传入")
    sp.add_argument("--grep", default=None, help="过滤 USB 命令输出的正则")
    sp.add_argument("--max-lines", type=int, default=20)
    sp.add_argument("--timeout", type=float, default=6.0)


def main() -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(errors="replace")
            except Exception:
                pass
    ap = argparse.ArgumentParser(description="PDX234 省 Token 构建/刷机/查询摘要包装器")
    sub = ap.add_subparsers(dest="sub", required=True)

    sp_b = sub.add_parser("build", help="仅增量编译与封包，输出 <=12 行摘要")
    _add_build_flags(sp_b)

    sp_f = sub.add_parser("flash-check", help="刷机 + 开机健康检查 + 采集 USB 命令摘要")
    sp_f.add_argument("run")
    sp_f.add_argument("cand")
    _add_flash_flags(sp_f)

    sp_a = sub.add_parser("all", help="build -> 门禁通过 -> flash-check 一条龙")
    _add_build_flags(sp_a)
    _add_flash_flags(sp_a)

    sp_q = sub.add_parser("query", help="发单条 USB 命令，全文落盘并截断/过滤输出")
    sp_q.add_argument("usb_cmd", help="如 'AUDIO' 或 'IMAGES audiomxd'")
    sp_q.add_argument("--out", default=None, help="完整输出落盘路径")
    sp_q.add_argument("--grep", default=None, help="正则过滤")
    sp_q.add_argument("--max-lines", type=int, default=25)
    sp_q.add_argument("--timeout", type=float, default=6.0)

    args = ap.parse_args()
    if getattr(args, "rollback", None):  # 编译和刷机之前就拦下写错的回滚参数
        from cycle import rollback_error
        why = rollback_error(args.rollback)
        if why:
            ap.error(why)
    if args.sub == "build":
        return _run_build(args)
    if args.sub == "flash-check":
        return _run_flash_check(args)
    if args.sub == "all":
        rc = _run_build(args)
        if rc != 0:
            return rc
        return _run_flash_check(args)
    if args.sub == "query":
        return _run_query(args)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
