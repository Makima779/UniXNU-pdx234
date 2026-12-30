#!/usr/bin/env python3
"""PDX234 全自动刷测（2026-12-08 起用户授权命令行重启）。

  python cycle.py flash <img> [--measure --tag c6 --out <dir>]   刷 boot_a → fastboot reboot → 等开机 → 健康门禁 →（可选）测量
  python cycle.py measure --tag c6 --out <dir> [--tour 6 --pages 10 --bench 3]
  python cycle.py home                                           唤醒（仅在息屏时按电源）+ 上划回主页
  python cycle.py reboot                                         经 Fastboot 重启一次（重启前检查电量与 A 槽剩余启动次数）
  python cycle.py batt [--protect]                               检查当前电量（Fastboot 电压 / 27027 BATT）；--protect 低电自动切 Fastboot
  python cycle.py rollback                                       刷回 nm-fp-f3-c6r2（SHA 不符依次退 nm-r81-b1 → nm-r72-c135 → nm-r72-c134 → r125b）
      环境变量 PDX_ROLLBACK 可指定首选：f3c6r2（默认）/ r81b1 / r72c135 / r72c134 / r125b
      低电量保护阈值（可通过 PDX_FORCE_LOW_BATT=1 临时放行，严禁用于无人值守长测）：
        PDX_MIN_FB_MV=3700（Fastboot 空载最低电压 mV）、PDX_MIN_LIVE_PCT=15（开机最低 %）、PDX_MIN_LIVE_MV=3500（带载最低 mV）
真故障（开机超时 / gpu_faults / gpu_jobs<=0 / panel_err / 非 120 Hz）自动回滚 nm-fp-f3-c6r2。
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bench  # noqa: E402
import jank  # noqa: E402

SER = os.environ.get("PDX_SERIAL", "YOUR_DEVICE_SERIAL")
FB = "fastboot"
BIN = Path(__file__).resolve().parent
STABLE = Path(os.path.join(os.environ.get("PDX_BASELINES_DIR", "baselines"), "nm-fp-f3-c6r2", "boot-nm-fp-f3-c6r2-stable.img"))
# 2026-12-22 起默认回滚 nm-fp-f3-c6r2（十三合一稳定基线：NM-R83 c3 满血 GPU + 508 着色器种子 + NM-R84-BB b5/b6 内核修复 + F3a c6r2 原生侧边 Touch ID 息屏一触直接进桌面 + nm-r81-b1 全部能力）；SHA 不符依次退 nm-r81-b1 → nm-r72-c135 → nm-r72-c134 → 冷备 r125b。
# 顺序即回退优先级，与 AGENTS.md 第 2 节、check_baselines.py 保持一致。
DEFAULT_ROLLBACK = "f3c6r2"
DEFAULT_MIN_FB_MV = 3700     # Fastboot 空载电压门槛（11% 实测 ~3663 mV；<3700 mV 禁止刷机/开机进 iOS）
DEFAULT_MIN_LIVE_PCT = 15    # 开机态最低电量百分比（<=15% 停止压测并切回 Fastboot 护盘）
DEFAULT_MIN_LIVE_MV = 3500   # 开机带载最低电压（11% 带载实测 ~3450 mV）
LOW_BATT_EXIT = 10
ROLLBACKS = {
    "f3c6r2": ("nm-fp-f3-c6r2", STABLE,
               "5517591892841b2150d62273a84c40a23f501c668ef563cd972e9c08caa5af55"),
    "r81b1": ("nm-r81-b1", Path(os.path.join(os.environ.get("PDX_BASELINES_DIR", "baselines"), "nm-r81-b1", "boot-nm-r81-b1-stable.img")),
              "074ac5b370d27f1f05764d2ede7734a59bf48688f0f32a6c5bd46acae6db940f"),
    "r72c135": ("nm-r72-c135", Path(os.path.join(os.environ.get("PDX_BASELINES_DIR", "baselines"), "nm-r72-c135", "boot-nm-r72-c135-stable.img")),
                "1f9d2fd6d3c38059482b160d5eb83f6857ffd4e83adbd79e6c5a238742287e76"),
    "r72c134": ("nm-r72-c134", Path(os.path.join(os.environ.get("PDX_BASELINES_DIR", "baselines"), "nm-r72-c134", "boot-nm-r72-c134-stable.img")),
                "af8c33f4bec347bda32246877c6a0c5165b54967b75a44ffa81f104b8a46804e"),
    # 冷备：不含 NativeMetal，gpu_jobs 恒为 0 属正常。
    "r125b": ("r125b", Path(os.path.join(os.environ.get("PDX_BASELINES_DIR", "baselines"), "boot-r125b-te-baseline.img")),
              "b79fa0ace4d829d4aabd158eca0b4cf1f855ce15fb723e572ed659a6091b603a"),
}


def log(msg):
    print(time.strftime("%H:%M:%S"), msg, flush=True)


def sha256(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def baselines():
    r = subprocess.run([sys.executable, str(BIN / "check_baselines.py")], capture_output=True, text=True,
                       encoding="utf-8", errors="replace")
    if r.returncode != 0:
        raise SystemExit("基线校验失败:\n" + (r.stdout + r.stderr)[-800:])
    return True


def fb(*args, timeout=120):
    r = subprocess.run([FB, "-s", SER, *args], capture_output=True, text=True, timeout=timeout,
                       encoding="utf-8", errors="replace")
    return r.returncode, r.stdout + r.stderr


def in_fastboot():
    try:
        r = subprocess.run([FB, "devices"], capture_output=True, text=True, timeout=10)
        return SER in r.stdout
    except Exception:
        return False


def usb_up():
    try:
        return bench.send("STATUS", 2.0).startswith("PDX234")
    except Exception:
        return False


def perf():
    return bench.parse_perf(bench.send("PERF", 2.5))


def wait(pred, limit, step=2.0):
    end = time.time() + limit
    while time.time() < end:
        if pred():
            return True
        time.sleep(step)
    return False


def to_fastboot():
    if in_fastboot():
        return
    if not usb_up():
        raise SystemExit("既不在 fastboot 也连不上 27027，需要人工")
    log("USB FASTBOOT → " + bench.send("FASTBOOT", 3.0).strip())
    if not wait(in_fastboot, 90):
        raise SystemExit("90 s 内未进入 fastboot")


def flash_and_boot(img):
    to_fastboot()
    ensure_fb_battery("刷机")
    rc, out = fb("flash", "boot_a", str(img), timeout=300)
    if rc != 0 or "OKAY" not in out:
        raise SystemExit("flash boot_a 失败:\n" + out[-600:])
    log("flash boot_a OKAY")
    baselines()
    return boot_and_trust()


def boot_and_trust():
    """fastboot reboot 后：等 27027 → 静置 → 解锁 → 配对并点信任（设备 ephemeral，每次开机都要）。"""
    ensure_fb_battery("开机")
    if not ensure_slot_a():
        raise SystemExit("A 槽无法激活，未重启，手机留在 Fastboot，需要人工")
    rc, out = fb("reboot", timeout=30)
    log(f"fastboot reboot rc={rc}")
    t0 = time.time()
    if not wait(usb_up, 300, 3.0):
        return {"boot_ok": False, "why": "300 s 内 27027 未起来"}
    log(f"27027 起来，用时 {time.time() - t0:.0f} s；静置 40 s")
    time.sleep(40)
    import pair
    r = "未尝试"
    for _ in range(3):
        home()
        r = pair.ensure()
        log(f"信任: {r}")
        if r == "ok":
            break
    return {"boot_ok": True, "boot_s": round(time.time() - t0), "trust": r}


def reboot():
    to_fastboot()
    return boot_and_trust()


def check_health_dict(p, allow_no_gpu=False):
    bad = []
    if p.get("gpu_faults", 0):
        bad.append(f"gpu_faults={p['gpu_faults']}")
    if p.get("panel_err", 0):
        bad.append(f"panel_err={p['panel_err']}")
    if p.get("hz") != 120:
        bad.append(f"hz={p.get('hz')}")
    if not allow_no_gpu and os.environ.get("PDX_ALLOW_NO_GPU") != "1":
        jobs = p.get("gpu_jobs")
        if jobs is None or jobs <= 0:
            bad.append(f"gpu_jobs={jobs} (NativeAdrenoMetal not active / AMFI trust mismatch?)")
    return bad


def health(allow_no_gpu=False):
    p = perf()
    return check_health_dict(p, allow_no_gpu=allow_no_gpu), p


def home():
    p = perf()
    if p.get("sleeping"):
        log("息屏 → " + bench.send("PWR", 2.0).strip())
        time.sleep(1.5)
        if perf().get("sleeping"):
            raise RuntimeError("电源键后仍息屏")
    jank.wait_idle()
    bench.send("GESTURE 822 3820 822 1500 250", 2.0)
    time.sleep(2.0)


def rollback_error(key):
    """回滚参数无效时返回说明，有效返回 None。刷机前调用，避免真要回滚时才发现。"""
    if not key or key in ROLLBACKS:
        return None
    return f"回滚参数 {key} 不存在，可用: {' '.join(ROLLBACKS)}"


def pick_rollback():
    """选出 SHA 校验通过的回滚镜像；每一级都校验，全部不合格就不刷。"""
    req = os.environ.get("PDX_ROLLBACK") or DEFAULT_ROLLBACK
    why = rollback_error(req)
    if why:
        # 已经在回滚途中，不能因为参数写错而把坏镜像留在手机上。
        log(f"{why}；改用 {DEFAULT_ROLLBACK}")
        req = DEFAULT_ROLLBACK
    for key in [req] + [k for k in ROLLBACKS if k != req]:
        name, img, sha = ROLLBACKS[key]
        if img.is_file() and sha256(img) == sha:
            return name, img
        log(f"回滚镜像 {name} SHA 不符或缺失，试下一个")
    raise SystemExit("回滚失败: 所有回滚镜像都缺失或 SHA 不符，未刷写，需要人工")


def fb_var(key):
    m = re.search(re.escape(key) + r": *(\S+)", fb("getvar", key, timeout=10)[1])
    return m.group(1) if m else ""


def _env_int(name, default):
    val = os.environ.get(name, "").strip()
    try:
        return int(val) if val else default
    except ValueError:
        return default


def parse_fb_mv(raw):
    """解析 fastboot getvar battery-voltage 返回值，仅认可合理的锂电电压（2500..5000 mV）。"""
    if not raw:
        return None
    s = raw.strip()
    m = re.fullmatch(r"(\d+(?:\.\d+)?)\s*(m?[vV])?", s)
    if not m:
        return None
    val = float(m.group(1))
    unit = (m.group(2) or "").lower()
    if unit == "v" or (not unit and "." in m.group(1) and 2.5 <= val <= 5.0):
        mv = int(round(val * 1000))
    else:
        mv = int(round(val))
    return mv if 2500 <= mv <= 5000 else None


def parse_live_batt(text):
    """解析 27027 BATT 返回的 `batt st=4 pct=65 mv=3796 ...`。"""
    if not text:
        return None
    m = re.search(r"\bbatt\s+st=(\d+)\s+pct=(-?\d+)\s+mv=(\d+)", text)
    if not m:
        return None
    st, pct, mv = int(m.group(1)), int(m.group(2)), int(m.group(3))
    return {"st": st, "pct": pct, "mv": mv}


def fb_battery_mv():
    return parse_fb_mv(fb_var("battery-voltage"))


def live_battery():
    try:
        return parse_live_batt(bench.send("BATT", 2.0))
    except Exception:
        return None


def ensure_fb_battery(action="刷机/开机"):
    """Fastboot 低电量硬拦截：电压低于门槛时阻止刷机或开机进 iOS，防止挂载持久化盘后带载断电。"""
    min_mv = _env_int("PDX_MIN_FB_MV", DEFAULT_MIN_FB_MV)
    mv = fb_battery_mv()
    if mv is None:
        return None
    log(f"Fastboot battery-voltage={mv} mV (最低要求 {min_mv} mV)")
    if mv < min_mv:
        if os.environ.get("PDX_FORCE_LOW_BATT") == "1":
            log(f"警告: 低电量 {mv} mV < {min_mv} mV，因 PDX_FORCE_LOW_BATT=1 强制放行{action}")
            return mv
        log(f"低电量保护拦截: {action}已中止（Fastboot {mv} mV < {min_mv} mV），手机留在 Fastboot 充电")
        raise SystemExit(LOW_BATT_EXIT)
    return mv


def check_live_battery(stage="运行", auto_fastboot=False):
    """开机态低电量检查：ADSP 电池已发布(st>=4)且 pct<=门槛 或 带载 mv<门槛 时报警，必要时自动切 Fastboot 护盘。"""
    min_pct = _env_int("PDX_MIN_LIVE_PCT", DEFAULT_MIN_LIVE_PCT)
    min_mv = _env_int("PDX_MIN_LIVE_MV", DEFAULT_MIN_LIVE_MV)
    info = live_battery()
    if not info:
        return True, None
    st, pct, mv = info["st"], info["pct"], info["mv"]
    if st < 4 or mv < 2500:
        log(f"batt({stage}) st={st} pct={pct}% mv={mv} mV (ADSP 电池未就绪，暂不拦截)")
        return True, info
    log(f"batt({stage}) pct={pct}% mv={mv} mV (门槛 >{min_pct}% 且 >={min_mv} mV)")
    low = (pct <= min_pct) or (mv < min_mv)
    if not low:
        return True, info
    if os.environ.get("PDX_FORCE_LOW_BATT") == "1":
        log(f"警告: 低电量 pct={pct}% mv={mv} mV，因 PDX_FORCE_LOW_BATT=1 继续{stage}")
        return True, info
    log(f"低电量保护触发({stage}): pct={pct}% mv={mv} mV（门槛 >{min_pct}% 且 >={min_mv} mV）")
    if auto_fastboot:
        log("低电量保护: 自动切回 Fastboot 充电以保护 48 GiB 持久化盘")
        to_fastboot()
    return False, info


def cmd_batt(protect=False):
    if in_fastboot():
        min_mv = _env_int("PDX_MIN_FB_MV", DEFAULT_MIN_FB_MV)
        mv = fb_battery_mv()
        if mv is None:
            log("Fastboot 模式: battery-voltage 不可读")
            return 0
        ok = mv >= min_mv
        log(f"Fastboot battery-voltage={mv} mV (门槛 {min_mv} mV) → {'OK' if ok else 'LOW'}")
        if not ok:
            raise SystemExit(LOW_BATT_EXIT)
        return 0
    if usb_up():
        ok, info = check_live_battery("batt", auto_fastboot=protect)
        if not info:
            log("27027 BATT 不可读")
            return 0
        if not ok:
            raise SystemExit(LOW_BATT_EXIT)
        return 0
    raise SystemExit("既不在 fastboot 也连不上 27027，无法读取电量")


def ensure_slot_a():
    """boot_a 每刷一次只有 7 次启动，用完会掉到 B 槽原厂安卓；不足时重置。返回能否放心重启。"""
    slot, left = fb_var("current-slot"), fb_var("slot-retry-count:a")
    log(f"槽 {slot or '?'} 剩余启动 {left or '?'}")
    if slot == "a" and left.isdigit() and int(left) > 2:
        return True
    rc, _ = fb("set_active", "a", timeout=20)
    slot, left = fb_var("current-slot"), fb_var("slot-retry-count:a")
    log(f"set_active a rc={rc} 槽 {slot or '?'} 剩余启动 {left or '?'}")
    return rc == 0 and slot == "a"


def rollback():
    name, img = pick_rollback()
    log(f"回滚 {name}")
    to_fastboot()
    mv = fb_battery_mv()
    if mv is not None and mv < _env_int("PDX_MIN_FB_MV", DEFAULT_MIN_FB_MV):
        log(f"警告: 低电量 {mv} mV，仍继续紧急回滚 {name}")
    rc, out = fb("flash", "boot_a", str(img), timeout=300)
    log(f"flash 回滚镜像 rc={rc} {'OKAY' if 'OKAY' in out else '无 OKAY'}")
    if rc != 0 or "OKAY" not in out:
        raise SystemExit("回滚失败: 刷写未成功，未重启，手机留在 Fastboot:\n" + out[-600:])
    if not ensure_slot_a():
        raise SystemExit(f"回滚 {name} 已刷入，但 A 槽无法激活，未重启，手机留在 Fastboot，需要人工")
    rc, out = fb("reboot", timeout=30)
    log(f"回滚后 fastboot reboot rc={rc}")
    if rc != 0:
        raise SystemExit("回滚镜像已刷入，但重启命令失败:\n" + out[-600:])
    baselines()


def run_jank(preset, rounds, tag, out):
    home()
    a = argparse.Namespace(preset=preset, rounds=rounds, warmup=1, tail=0.8, gap=1.2, tap="", open_s=1.5,
                           tag=tag, out=str(out))
    jank.cmd_run(a)


def measure(tag, out, tour=6, pages=10, nbench=3, allow_no_gpu=False):
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    ok, _ = check_live_battery("压测前", auto_fastboot=True)
    if not ok:
        raise SystemExit(LOW_BATT_EXIT)
    if tour:
        run_jank("tour", tour, tag, out)
        ok, _ = check_live_battery("tour 后", auto_fastboot=True)
        if not ok:
            raise SystemExit(LOW_BATT_EXIT)
    if pages:
        run_jank("pages", pages, tag, out)
        ok, _ = check_live_battery("pages 后", auto_fastboot=True)
        if not ok:
            raise SystemExit(LOW_BATT_EXIT)
    if nbench:
        home()
        r = subprocess.run([sys.executable, str(BIN / "bench.py"), "--runs", str(nbench), "--out", str(out)],
                           capture_output=True, text=True, encoding="utf-8", errors="replace")
        print("\n".join(r.stdout.strip().splitlines()[-4:]))
    bad, p = health(allow_no_gpu=allow_no_gpu)
    log(f"测后健康: {'OK' if not bad else bad} te={p.get('te')} flips={p.get('flips')} gpu_jobs={p.get('gpu_jobs')}")
    ok, _ = check_live_battery("测后", auto_fastboot=True)
    if not ok:
        raise SystemExit(LOW_BATT_EXIT)
    return bad


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    f = sub.add_parser("flash")
    f.add_argument("img")
    f.add_argument("--measure", action="store_true")
    for p in (f, sub.add_parser("measure")):
        p.add_argument("--tag", default="cur")
        p.add_argument("--out", default=None)
        p.add_argument("--tour", type=int, default=6)
        p.add_argument("--pages", type=int, default=10)
        p.add_argument("--bench", type=int, default=3)
        p.add_argument("--allow-no-gpu", action="store_true", help="允许 gpu_jobs==0（仅冷备无 Metal 镜像使用）")
    sub.add_parser("home")
    sub.add_parser("reboot")
    bp = sub.add_parser("batt")
    bp.add_argument("--protect", action="store_true", help="开机态低于安全电量时自动切回 Fastboot 充电")
    sub.add_parser("rollback")
    a = ap.parse_args()

    if a.cmd == "home":
        return home()
    if a.cmd == "reboot":
        return print(reboot())
    if a.cmd == "batt":
        return cmd_batt(protect=a.protect)
    if a.cmd == "rollback":
        return rollback()
    if a.cmd == "measure":
        return measure(a.tag, a.out, a.tour, a.pages, a.bench, allow_no_gpu=a.allow_no_gpu)

    why = rollback_error(os.environ.get("PDX_ROLLBACK"))
    if why:
        raise SystemExit(why + "；未刷机")
    img = Path(a.img)
    baselines()
    log(f"镜像 {img.name} sha256={sha256(img)}")
    st = flash_and_boot(img)
    if not st["boot_ok"]:
        log("开机失败: " + st["why"])
        if in_fastboot():
            rollback()
        raise SystemExit(2)
    bad, p = health(allow_no_gpu=a.allow_no_gpu)
    log(f"开机健康: {'OK' if not bad else bad} te={p.get('te')} hz={p.get('hz')} gpu_jobs={p.get('gpu_jobs')}")
    if bad:
        rollback()
        raise SystemExit(3)
    ok_batt, _ = check_live_battery("开机后", auto_fastboot=True)
    if not ok_batt:
        raise SystemExit(LOW_BATT_EXIT)
    if a.measure:
        if measure(a.tag, a.out or str(img.parent / "logs" / a.tag), a.tour, a.pages, a.bench, allow_no_gpu=a.allow_no_gpu):
            rollback()
            raise SystemExit(4)


if __name__ == "__main__":
    main()
