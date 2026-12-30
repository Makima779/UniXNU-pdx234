#!/usr/bin/env python3
"""cycle.py 低电量保护机制纯离线单测：全部使用 mock，零触碰 USB/Fastboot/27027。"""
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest import mock

sys.stdout.reconfigure(encoding="utf-8")
sys.path.insert(0, str(Path(__file__).resolve().parent))
import cycle  # noqa: E402

fail = 0


def check(name, cond, detail=""):
    global fail
    if not cond:
        fail += 1
        print(f"FAIL {name}: {detail}")
    else:
        print(f"PASS {name}")


def never(*a, **k):
    raise AssertionError(f"意外调用外部进程: {a}")


# 1. parse_fb_mv 边界测试
check("parse_fb_mv 3668", cycle.parse_fb_mv("3668") == 3668)
check("parse_fb_mv 3668mV", cycle.parse_fb_mv("3668mV") == 3668)
check("parse_fb_mv 3.72V", cycle.parse_fb_mv("3.72V") == 3720)
check("parse_fb_mv 3.65", cycle.parse_fb_mv("3.65") == 3650)
check("parse_fb_mv 过小噪音 6 忽略", cycle.parse_fb_mv("6") is None)
check("parse_fb_mv 空串忽略", cycle.parse_fb_mv("") is None)
check("parse_fb_mv 越界 9999 忽略", cycle.parse_fb_mv("9999") is None)

# 2. parse_live_batt 边界测试
b1 = cycle.parse_live_batt("BATT rc=0\nbatt st=4 pct=65 mv=3796 ma=1490 temp=2630")
check("parse_live_batt 正常", b1 == {"st": 4, "pct": 65, "mv": 3796}, str(b1))
b2 = cycle.parse_live_batt("batt st=4 pct=11 mv=3450 ma=900")
check("parse_live_batt 低电", b2 == {"st": 4, "pct": 11, "mv": 3450}, str(b2))
check("parse_live_batt 未知文本", cycle.parse_live_batt("ERR disabled") is None)


def run_fb_guard(mv_str, action_fn, env=None):
    calls = []

    def fake_fb(*a, timeout=0):
        calls.append(a)
        if a[0] == "getvar":
            if a[1] == "battery-voltage":
                return 0, f"battery-voltage: {mv_str}\n"
            if a[1] == "current-slot":
                return 0, "current-slot: a\n"
            if a[1] == "slot-retry-count:a":
                return 0, "slot-retry-count:a: 7\n"
        if a[0] == "flash":
            return 0, "Writing OKAY\n"
        return 0, "OKAY\n"

    logs = []
    with mock.patch.multiple(
        cycle,
        fb=fake_fb,
        to_fastboot=lambda: None,
        baselines=lambda: True,
        log=logs.append,
        wait=lambda *a: False,
        in_fastboot=lambda: True,
        usb_up=lambda: False,
    ), mock.patch.object(subprocess, "run", never), mock.patch.dict(os.environ):
        for k in ("PDX_MIN_FB_MV", "PDX_MIN_LIVE_PCT", "PDX_MIN_LIVE_MV", "PDX_FORCE_LOW_BATT"):
            os.environ.pop(k, None)
        if env:
            os.environ.update(env)
        err = None
        try:
            action_fn()
        except SystemExit as e:
            err = e.code
    return err, calls, logs


# 3. Fastboot 刷机/重启低电硬拦截
err, calls, logs = run_fb_guard("3663", lambda: cycle.flash_and_boot("cand.img"))
check("Fastboot 3663 mV 拦截 flash（不刷不重启）",
      err == cycle.LOW_BATT_EXIT and not any(a[0] in ("flash", "reboot") for a in calls),
      f"err={err} calls={calls}")

err, calls, logs = run_fb_guard("3699", lambda: cycle.reboot())
check("Fastboot 3699 mV 拦截 reboot",
      err == cycle.LOW_BATT_EXIT and not any(a[0] == "reboot" for a in calls),
      f"err={err} calls={calls}")

err, calls, logs = run_fb_guard("3700", lambda: cycle.reboot())
check("Fastboot 3700 mV 放行 reboot",
      err is None and any(a[0] == "reboot" for a in calls),
      f"err={err} calls={calls}")

err, calls, logs = run_fb_guard("3650", lambda: cycle.reboot(), env={"PDX_FORCE_LOW_BATT": "1"})
check("PDX_FORCE_LOW_BATT=1 强制放行 reboot",
      err is None and any(a[0] == "reboot" for a in calls),
      f"err={err} calls={calls}")

err, calls, logs = run_fb_guard("3663", lambda: cycle.cmd_batt(protect=False))
check("cmd_batt Fastboot 低电返回 10", err == cycle.LOW_BATT_EXIT, str(err))

err, calls, logs = run_fb_guard("3820", lambda: cycle.cmd_batt(protect=False))
check("cmd_batt Fastboot 正常返回 0", err is None, str(err))

# 4. 紧急 rollback 在低电时绝不拦截，只记告警
with tempfile.TemporaryDirectory() as d:
    p = Path(d) / "f3c6r2.img"
    p.write_bytes(b"stable")
    import hashlib
    tbl = {"f3c6r2": ("nm-fp-f3-c6r2", p, hashlib.sha256(b"stable").hexdigest())}
    with mock.patch.object(cycle, "ROLLBACKS", tbl):
        err, calls, logs = run_fb_guard("3520", lambda: cycle.rollback())
    check("紧急 rollback 3520 mV 不拦截且记录警告",
          err is None and any(a[0] == "flash" for a in calls) and any("仍继续紧急回滚" in m for m in logs),
          f"err={err} calls={calls} logs={logs}")


# 5. 开机运行态 27027 BATT 低电保护
def run_live_guard(batt_str, action_fn, env=None):
    fb_called = []
    logs = []
    with mock.patch.multiple(
        cycle,
        in_fastboot=lambda: False,
        usb_up=lambda: True,
        to_fastboot=lambda: fb_called.append(True),
        log=logs.append,
        run_jank=lambda *a, **k: None,
        home=lambda: None,
        health=lambda allow_no_gpu=False: ([], {"te": "120/120", "flips": 100, "gpu_jobs": 10}),
    ), mock.patch.object(cycle.bench, "send", return_value=batt_str), \
         mock.patch.object(subprocess, "run", never), mock.patch.dict(os.environ):
        for k in ("PDX_MIN_FB_MV", "PDX_MIN_LIVE_PCT", "PDX_MIN_LIVE_MV", "PDX_FORCE_LOW_BATT"):
            os.environ.pop(k, None)
        if env:
            os.environ.update(env)
        err = None
        try:
            action_fn()
        except SystemExit as e:
            err = e.code
    return err, bool(fb_called), logs


err, did_fb, logs = run_live_guard("batt st=4 pct=15 mv=3600", lambda: cycle.cmd_batt(protect=True))
check("开机态 pct=15% + --protect 自动切 Fastboot 并返回 10", err == cycle.LOW_BATT_EXIT and did_fb, f"err={err} fb={did_fb}")

err, did_fb, logs = run_live_guard("batt st=4 pct=22 mv=3480", lambda: cycle.cmd_batt(protect=True))
check("开机态带载 mv=3480 < 3500 + --protect 自动切 Fastboot", err == cycle.LOW_BATT_EXIT and did_fb, f"err={err} fb={did_fb}")

err, did_fb, logs = run_live_guard("batt st=4 pct=11 mv=3450", lambda: cycle.cmd_batt(protect=False))
check("开机态仅查电(无 --protect)返回 10 且不切 Fastboot", err == cycle.LOW_BATT_EXIT and not did_fb, f"err={err} fb={did_fb}")

err, did_fb, logs = run_live_guard("batt st=2 pct=0 mv=0", lambda: cycle.cmd_batt(protect=True))
check("ADSP 电池未就绪(st=2)不误触发低电拦截", err is None and not did_fb, f"err={err} fb={did_fb}")

err, did_fb, logs = run_live_guard("batt st=4 pct=45 mv=3750", lambda: cycle.cmd_batt(protect=True))
check("开机态 45% / 3750 mV 正常放行", err is None and not did_fb, f"err={err} fb={did_fb}")

with tempfile.TemporaryDirectory() as d:
    err, did_fb, logs = run_live_guard("batt st=4 pct=12 mv=3460", lambda: cycle.measure("t", d, tour=1, pages=0, nbench=0))
check("measure() 压测前遇低电自动停测并切 Fastboot", err == cycle.LOW_BATT_EXIT and did_fb, f"err={err} fb={did_fb}")

print(f"\n总计失败: {fail}")
sys.exit(bool(fail))
