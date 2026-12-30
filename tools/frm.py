#!/usr/bin/env python3
"""NM-R57 逐帧拆分（需 R57+ 内核：FRM / FRM_PID）。

每帧（设备 us）：v 校验(交换到达) c0 上帧完成 call 合成首次 GPU 调用 sub0/sub1 首末提交
  kick 首次翻页尝试 done 合成 GPU 完成 latch 写锁存 cmpl 完成上屏；pack = 提交数|簇掩码|任务CPU|大核CPU。
帧间隔 Δ = cmpl_k - cmpl_{k-1}（真实上屏节拍）；掉拍 = round(Δ/8.333) - 1。
阶段：T 起跑 = call(或 sub0) - c0；P 编码 = sub1 - call；G = done - max(sub0, 上帧 done)；
      L 等锁存 = latch - max(done, kick)；C = cmpl - latch。掉拍帧按“超出该阶段中位数最多”归因。
用法：
  python frm.py run --preset pages --rounds 10 --out ${PDX_RUNS_DIR}/nm-r57\\logs\\f1 [--pid 63] [--tail 1.5]
  python frm.py show <json>
"""
import argparse
import json
import re
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bench  # noqa: E402

BEAT = 8333.3
WIN = {"pages": (20, 660), "drag": (20, 1150), "tour": (20, 660)}
STAGES = ["T", "P", "G", "L", "C"]


def frm(since=0):
    t = bench.send(f"FRM {since}" if since else "FRM", 4.0)
    lines = t.splitlines()
    if not lines or not lines[0].startswith("FRM "):
        raise RuntimeError(f"FRM 不支持: {t[:80]!r}")
    head = {k: int(v) for k, v in re.findall(r"(\w+)=(\d+)", lines[0])}
    rows = []
    for l in lines[1:]:
        p = l.split()
        if len(p) != 11:
            continue
        i, v = int(p[0]), int(p[1])
        f = lambda s: None if s == "x" else v + int(s)  # noqa: E731
        pk = int(p[6], 16)
        rows.append({"i": i, "v": v, "c0": f(p[2]), "call": f(p[3]), "sub0": f(p[4]), "sub1": f(p[5]),
                     "nsub": pk & 255, "cl": (pk >> 8) & 7, "cpu": (pk >> 16) & 0xffffff, "perf": (pk >> 40) & 0xffffff,
                     "kick": f(p[7]), "done": f(p[8]), "latch": f(p[9]), "cmpl": f(p[10])})
    return head, rows


def frx(since=0):
    """NM-R59+: 每帧附加 22 个计数（不支持时返回 {}）。"""
    try:
        t = bench.send(f"FRX {since}" if since else "FRX", 4.0)
    except Exception:
        return {}
    out = {}
    for l in t.splitlines()[1:]:
        p = l.split()
        if len(p) in (23, 53):  # R59 c1: 22 / c2: 52
            out[int(p[0])] = [int(x, 16) for x in p[1:]]
    return out


def find_bbd_pid():
    t = bench.send("HEALTH", 3.0)
    m = re.search(r"(\d+)\D{0,12}backboardd", t) or re.search(r"backboardd\D{0,12}(\d+)", t)
    return int(m.group(1)) if m else 0


CLOCK = "cmpl"  # 节拍口径：cmpl=完成时刻；latch=锁存写入时刻（C1 提前完成时用 latch）


def stages(prev, f):
    if not (f["cmpl"] and prev and prev["cmpl"] and f[CLOCK] and prev[CLOCK]):
        return None
    d = {"dt": f[CLOCK] - prev[CLOCK]}
    start = f["call"] or f["sub0"]
    if f["c0"] and start:
        d["T"] = start - f["c0"]
    if start and f["sub1"]:
        d["P"] = f["sub1"] - start
    if f["done"] and f["sub0"]:
        d["G"] = f["done"] - max(f["sub0"], prev["done"] or 0)
    if f["latch"] and f["done"]:
        d["L"] = f["latch"] - max(f["done"], f["kick"] or 0)
    if f["latch"]:
        d["C"] = f["cmpl"] - f["latch"]
    d["miss"] = max(0, round(d["dt"] / BEAT) - 1)
    d["lc"] = round(1 - f["perf"] / f["cpu"], 2) if f["cpu"] else None
    d["cl"], d["nsub"], d["cpu"] = f["cl"], f["nsub"], f["cpu"]
    if f.get("x"):
        d["x"] = f["x"]
        d["v"], d["pv"] = f["v"], prev["v"]  # R59 c2: 绝对校验时刻（us），x 里的发送时刻与之对齐
    return d


def one_gesture(label, coords, dur_ms, tail_s):
    if not bench_idle():
        raise RuntimeError("手势通道忙")
    h0, _ = frm(10**12)  # 只取头
    r0 = time.time()
    r = bench.send("GESTURE " + " ".join(map(str, (*coords, dur_ms))), 1.5).strip()
    if not r.startswith("OK"):
        raise RuntimeError(f"GESTURE 失败: {r!r}")
    tg = h0["now_us"] + int((time.time() - r0) * 1e6)  # 发出时刻（设备时基近似，误差约一个往返）
    time.sleep(dur_ms / 1000.0)
    bench_idle(5.0)
    time.sleep(tail_s)
    h1, rows = frm(max(h0["idx"] - 2, 0))
    xs = frx(max(h0["idx"] - 2, 0))
    for r in rows:
        if r["i"] in xs:
            r["x"] = xs[r["i"]]
    return {"label": label, "tg": tg, "idx0": h0["idx"], "idx1": h1["idx"], "overflow": h1["idx"] - h0["idx"] > 500,
            "frames": rows}


def bench_idle(limit=5.0):
    end = time.time() + limit
    while time.time() < end:
        if "active=0" in bench.send("GESTURE_STATUS", 1.5):
            return True
        time.sleep(0.2)
    return False


def analyze(doc):
    lo, hi = WIN.get(doc.get("preset"), (20, 660))
    allf = []
    for g in doc["gestures"]:
        fr = sorted(g["frames"], key=lambda x: x["i"])
        for a, b in zip(fr, fr[1:]):
            s = stages(a, b)
            if not s or s["dt"] >= 1_000_000:
                continue
            s["t"] = (b["cmpl"] - g["tg"]) / 1000.0
            s["g"] = g["label"]
            if s["t"] - s["dt"] / 1000.0 < 0:  # 起点早于手势发出：上一手势尾帧
                continue
            s["win"] = "scroll" if lo <= s["t"] < hi else ("tail" if s["t"] >= hi else "pre")
            allf.append(s)
    med = {k: statistics.median([f[k] for f in allf if f["win"] == "scroll" and k in f and f["miss"] == 0] or [0])
           for k in STAGES}
    for f in allf:
        if f["miss"]:
            ex = {k: f[k] - med[k] for k in STAGES if k in f}
            f["why"] = max(ex, key=ex.get) if ex else "?"
    out = {"median_ok_us": {k: round(v) for k, v in med.items()}}
    for w in ("scroll", "tail"):
        fs = [f for f in allf if f["win"] == w]
        n = len(fs)
        miss = [f for f in fs if f["miss"]]
        why = {}
        for f in miss:
            why[f["why"]] = why.get(f["why"], 0) + f["miss"]
        lc_ok = [f["lc"] for f in fs if not f["miss"] and f["lc"] is not None]
        lc_ms = [f["lc"] for f in miss if f["lc"] is not None]
        out[w] = {
            "frames": n, "miss_frames": len(miss), "miss_pct": round(100 * len(miss) / n, 1) if n else None,
            "miss1": sum(1 for f in miss if f["miss"] == 1), "miss2p": sum(1 for f in miss if f["miss"] >= 2),
            "worst_ms": round(max((f["dt"] for f in fs), default=0) / 1000, 1),
            "why_beats": dict(sorted(why.items(), key=lambda x: -x[1])),
            "lc_ok": round(statistics.mean(lc_ok), 2) if lc_ok else None,
            "lc_miss": round(statistics.mean(lc_ms), 2) if lc_ms else None,
            "stage_med_miss_us": {k: round(statistics.median([f[k] for f in miss if k in f] or [0])) for k in STAGES},
            "nsub_med": statistics.median([f["nsub"] for f in fs]) if fs else None,
        }
    return out, allf


def main():
    ap = argparse.ArgumentParser()
    sp = ap.add_subparsers(dest="cmd", required=True)
    r = sp.add_parser("run")
    r.add_argument("--preset", default="pages")
    r.add_argument("--rounds", type=int, default=10)
    r.add_argument("--out", required=True)
    r.add_argument("--tag", default="frm")
    r.add_argument("--pid", type=int, default=-1)
    r.add_argument("--tail", type=float, default=1.5)
    s = sp.add_parser("show")
    s.add_argument("json")
    for x in (r, s):
        x.add_argument("--clock", default="latch", choices=["latch", "cmpl"])
    a = ap.parse_args()
    global CLOCK
    CLOCK = a.clock
    if a.cmd == "show":
        doc = json.loads(Path(a.json).read_text(encoding="utf-8"))
        print(json.dumps(analyze(doc)[0], ensure_ascii=False, indent=1))
        return
    import jank  # 复用手势预设
    pid = a.pid if a.pid >= 0 else find_bbd_pid()
    print(bench.send(f"FRM_PID {pid}", 1.5).strip())
    steps = jank.preset_steps(a.preset, None, 0)
    doc = {"preset": a.preset, "pid": pid, "gestures": []}
    for rd in range(a.rounds + 1):  # 第 0 轮预热，不计
        for label, coords, dur, extra in steps:
            g = one_gesture(f"r{rd}-{label}", coords, dur, a.tail + extra)
            if rd:
                doc["gestures"].append(g)
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    p = out / f"frm-{a.tag}-{a.preset}.json"
    summ, allf = analyze(doc)
    doc["summary"] = summ
    p.write_text(json.dumps(doc), encoding="utf-8")
    (out / f"frm-{a.tag}-{a.preset}-frames.json").write_text(json.dumps(allf), encoding="utf-8")
    print(p)
    print(json.dumps(summ, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
