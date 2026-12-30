#!/usr/bin/env python3
"""NM-R33 可重复卡顿测量：脚本化手势 + 只计手势窗口内的帧（需 NM-R33 c1+ 内核：LONG 命令）。

每个手势：PERF(前) → LONG(前, t0=now_us) → GESTURE → 等手势结束 + tail → LONG(后, t1) → PERF(后)
  - 帧数/直方 = PERF 直方差值（内核已排除 >=1 s 的空闲周期）；
  - 长帧(>25 ms) 只取 LONG 环中 [起点=end-period >= t0, end <= t1] 的项；起点早于 t0 的
    （跨越手势前空闲的首帧）从直方对应档扣除。
预设：
  pages  主屏左右翻页快划（220 ms），每轮 左+右
  drag   主屏慢拖翻页（700 ms，跟手），每轮 左+右
  apps   点图标 → 等 open_s → 底部上划回主屏；需 --tap x,y[;x,y...]
用法：
  python jank.py run --preset pages --rounds 10 --out ${PDX_RUNS_DIR}/nm-r33\\logs\\c6 --tag c6
  python jank.py compare A.json B.json
R55 §11：另出“滚动期”口径 = 起点在手势发出后 [60,600) ms 的长帧（翻页对比以此为准；
  之后的 30 Hz 尾部动画空档会被全窗口径算成慢帧/长帧）。采样顺序改为先 LONG 后 PERF（旧顺序漏扣上一手势尾帧）。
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

W, H = 1644, 3840
SCR_LO, SCR_HI = 60, 600  # 滚动期窗口：相对手势发出 ms（R55 §11，csb2 滚动 281..643）
BUCKETS = ["<=9", "<=17.5", "<=26", "<=34", "<=60", ">60"]
EDGES = [9000, 17500, 26000, 34000, 60000]


def bucket(period_us):
    for i, e in enumerate(EDGES):
        if period_us <= e:
            return i
    return 5


def perf_hist():
    text = bench.send("PERF", 2.5)
    m = re.search(r"frame_tl: period=(\d+)/(\d+)/(\d+).*?hist=([\d/]+)", text)
    if not m:
        raise RuntimeError("PERF 无 frame_tl/hist")
    p = bench.parse_perf(text)
    return [int(x) for x in m[4].split("/")], (p.get("gpu_jobs", 0), p.get("gpu_sum_us", 0))


PT_OK = [None]


def pt_snap():
    """NM-R33 c7+: PT -> {pid: (name, [s,m,b,hs,hm,hb])} 与 tick/us；旧内核返回 None。"""
    if PT_OK[0] is False:
        return None
    text = bench.send("PT", 2.5)
    if not text.startswith("PT "):
        PT_OK[0] = False
        return None
    PT_OK[0] = True
    lines = text.strip().splitlines()
    head = {k: int(v) for k, v in re.findall(r"(\w+)=(\d+)", lines[0])}
    rows = {}
    for ln in lines[1:]:
        f = ln.split()
        if len(f) == 9:
            rows[int(f[0])] = (f[1], [int(x) for x in f[2:8]])
    return head["tb"] / head["now_us"], rows


def pt_diff(a, b, top=8):
    if not a or not b:
        return None
    tpu, ra = a
    _, rb = b
    out = []
    for pid, (nm, v1) in rb.items():
        v0 = ra.get(pid, (nm, [0] * 6))[1]
        d = [round((x - y) / tpu / 1000.0, 1) for x, y in zip(v1, v0)]  # ms
        if sum(d[:3]) >= 1.0:
            out.append([nm, pid] + d)
    out.sort(key=lambda r: -sum(r[2:5]))
    return out[:top]


def long_ring():
    text = bench.send("LONG", 2.5)
    if not text.startswith("LONG"):
        raise RuntimeError(f"LONG 不支持: {text[:80]!r}")
    head = {k: int(v) for k, v in re.findall(r"(\w+)=(\d+)", text.splitlines()[0])}
    ring = [tuple(map(int, l.split(":"))) for l in text.splitlines()[1:] if re.match(r"^\d+:\d+$", l)]
    return head, ring


def gesture_status_idle():
    return "active=0" in bench.send("GESTURE_STATUS", 1.5)


def wait_idle(limit=5.0):
    end = time.time() + limit
    while time.time() < end:
        if gesture_status_idle():
            return True
        time.sleep(0.2)
    return False


def preset_steps(name, taps, open_s):
    y = 2000
    left = ("left", (1400, y, 240, y))
    right = ("right", (240, y, 1400, y))
    if name == "pages":
        return [(n, c, 220, 0.0) for n, c in (left, right)]
    if name == "drag":
        return [(n, c, 700, 0.0) for n, c in (left, right)]
    if name == "tour":
        # 主屏布局（iOS）：小组件页 ← 应用页A ← 主页 → 资源库；手指右划=去左边一页
        fr, fl = (240, y, 1400, y), (1400, y, 240, y)
        seq = [("home>A", fr), ("A>wid", fr), ("wid>A", fl), ("A>home", fl), ("home>lib", fl), ("lib>home", fr)]
        return [(n, c, 220, 0.0) for n, c in seq]
    if name == "apps":
        if not taps:
            raise SystemExit("apps 预设需要 --tap x,y[;x,y...]")
        steps = []
        for i, (x, yy) in enumerate(taps):
            steps.append((f"open{i}", (x, yy, x, yy), 90, open_s))
            steps.append((f"home{i}", (822, 3820, 822, 1900, ), 220, 0.0))
        return steps
    raise SystemExit(f"未知预设 {name}")


def one_gesture(label, coords, dur_ms, extra_s, tail_s):
    if not wait_idle():
        raise RuntimeError("手势通道忙")
    # R55 §11 修正：先 LONG 再 PERF。旧顺序 PERF→PT→LONG 使这段时间内结束的帧（上一手势 30 Hz 尾部）
    # 进了直方却不在长帧环核对范围，被算进本手势。现在这些帧在环里、起点 < t0，按 pre 扣除。
    l0, _ = long_ring()
    t0 = l0["now_us"]
    ref0 = time.time()
    h0, g0 = perf_hist()
    p0 = pt_snap()
    ref = time.time()
    tg = t0 + int((ref - ref0) * 1e6)  # 手势发出时刻（设备时基，近似）；long_ev 相对 tg
    r = bench.send("GESTURE " + " ".join(map(str, (*coords, dur_ms))), 1.5).strip()
    if not r.startswith("OK"):
        raise RuntimeError(f"GESTURE 失败: {r!r}")
    time.sleep(dur_ms / 1000.0)
    wait_idle()
    time.sleep(tail_s + extra_s)
    l1, ring = long_ring()
    p1 = pt_snap()
    h1, g1 = perf_hist()
    t1 = l1["now_us"]
    hist = [b - a for a, b in zip(h0, h1)]
    new = l1["idx"] - l0["idx"]
    recent = ring[-new:] if 0 < new <= len(ring) else (ring if new > len(ring) else [])
    longs, pre, ev = [], [], []
    for end, per in recent:
        if end - per >= t0 and end <= t1:
            longs.append(per)
            ev.append([round((end - tg) / 1000.0, 1), per])
        else:
            pre.append(per)
    for per in pre:  # 跨越手势前空闲的首帧，不计入
        b = bucket(per)
        if hist[b] > 0:
            hist[b] -= 1
    extra = {"tg_off_ms": round((tg - t0) / 1000.0, 1)}
    return {
        "label": label, "coords": coords, "dur_ms": dur_ms,
        "win_ms": round((t1 - t0) / 1000.0, 1), "frames": sum(hist), "hist": hist,
        "long_us": longs, "long_ev": ev, "pre_excluded": len(pre), "ring_overflow": new > 64, **extra,
        "gpu_jobs": g1[0] - g0[0], "gpu_us": g1[1] - g0[1], "pt": pt_diff(p0, p1),
    }


def summarize(rows):
    hist = [sum(r["hist"][i] for r in rows) for i in range(6)]
    n = sum(hist)
    longs = [p for r in rows for p in r["long_us"]]
    per_g = [sum(r["hist"][2:]) for r in rows]  # 每手势 >17.5 ms（掉 ≥1 帧）的帧数
    return {
        "gestures": len(rows), "frames": n, "hist": hist,
        "slow_pct": round(100.0 * sum(hist[2:]) / n, 2) if n else None,  # >17.5 ms 占比
        "gt26": sum(hist[3:]), "gt34": sum(hist[4:]), "gt60": hist[5],
        "long25": len(longs), "worst_ms": round(max(longs) / 1000.0, 1) if longs else 0,
        "slow_per_gesture_mean": round(statistics.mean(per_g), 2) if per_g else 0,
        "slow_per_gesture_sd": round(statistics.stdev(per_g), 2) if len(per_g) > 1 else 0,
        "overflow": any(r["ring_overflow"] for r in rows),
        **scroll_summary(rows),
    }


def scroll_summary(rows, lo=None, hi=None):
    """滚动期口径（R55 §11）：只看起点落在手势发出后 [lo, hi) ms 的长帧（LONG 环 >25 ms，时间戳精确）。
    csb2 实测滚动 = tg+281..643 ms；hi 之后是 30 Hz 尾部动画空档，lo 之前多为上一手势尾部拖进来的帧。
    PERF 直方无时间戳且一次查询约 280 ms，无法按时间切，所以滚动期只给长帧计数，不给 slow%。"""
    lo, hi = SCR_LO if lo is None else lo, SCR_HI if hi is None else hi
    rs = [r for r in rows if "long_ev" in r]
    if not rs:
        return {}
    ls = [p for r in rs for e, p in r["long_ev"] if lo <= e - p / 1000.0 < hi]
    return {"scr_win": [lo, hi], "scr_gestures": len(rs), "scr_gt25": len(ls),
            "scr_gt34": sum(p > 34000 for p in ls), "scr_gt60": sum(p > 60000 for p in ls),
            "scr_worst_ms": round(max(ls) / 1000.0, 1) if ls else 0,
            "scr_per_g": round(len(ls) / len(rs), 2)}


def fmt_summary(tag, s):
    return (f"{tag:>10} | 手势 {s['gestures']:3d} | 帧 {s['frames']:5d} | 直方 {'/'.join(map(str, s['hist']))} | "
            f">17.5ms {s['slow_pct']}% | >26/>34/>60 {s['gt26']}/{s['gt34']}/{s['gt60']} | "
            f"每手势慢帧 {s['slow_per_gesture_mean']}±{s['slow_per_gesture_sd']} | 最差 {s['worst_ms']} ms"
            + (f"\n{'滚动期':>10} | 窗 {s['scr_win']} ms | >25/>34/>60 {s['scr_gt25']}/{s['scr_gt34']}/{s['scr_gt60']} | "
               f"每手势 >25 {s['scr_per_g']} | 最差 {s['scr_worst_ms']} ms"
               if s.get("scr_win") else ""))


PT_DETAIL = [True]


def label_lines(rows):
    out = []
    for lab in dict.fromkeys(r["label"] for r in rows):
        sub = [r for r in rows if r["label"] == lab]
        s = summarize(sub)
        big = sum(1 for r in sub for x in r["long_us"] if x > 150000)
        gj = sum(r.get("gpu_jobs", 0) for r in sub)
        gu = sum(r.get("gpu_us", 0) for r in sub)
        out.append(f"{'':>10}   {lab:<8} 帧 {s['frames']:5d} | 直方 {'/'.join(map(str, s['hist']))} | "
                   f">17.5ms {s['slow_pct']}% | >150ms {big} 次 | 最差 {s['worst_ms']} ms"
                   + (f" | 滚动期 >25/>34/>60 {s['scr_gt25']}/{s['scr_gt34']}/{s['scr_gt60']} 最差 {s['scr_worst_ms']}"
                      if s.get("scr_win") else "")
                   + (f" | GPU {gu / gj:.0f} us/job" if gj else ""))
        if PT_DETAIL[0] and any(r.get("pt") for r in sub):
            agg = {}
            for r in sub:
                for e in r.get("pt") or []:
                    a = agg.setdefault(e[0], [0.0] * 6)
                    for i in range(6):
                        a[i] += e[2 + i]
            top = sorted(agg.items(), key=lambda kv: -sum(kv[1][:3]))[:5]
            out.append(f"{'':>13}每手势 ms 小/中/大(pri>=47): " + "; ".join(
                f"{k} {v[0]/len(sub):.0f}/{v[1]/len(sub):.0f}/{v[2]/len(sub):.0f}({v[3]/len(sub):.0f}/{v[4]/len(sub):.0f}/{v[5]/len(sub):.0f})"
                for k, v in top))
    return out


def cmd_run(a):
    taps = [tuple(map(int, t.split(","))) for t in a.tap.split(";")] if a.tap else []
    steps = preset_steps(a.preset, taps, a.open_s)
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    rows = []
    for k in range(a.warmup + a.rounds):
        for label, coords, dur, extra in steps:
            row = one_gesture(label, coords, dur, extra, a.tail)
            row["round"] = k - a.warmup
            if k >= a.warmup:
                rows.append(row)
            time.sleep(a.gap)
        if k >= a.warmup:
            last = rows[-len(steps):]
            print(f"轮 {k - a.warmup + 1:2d}: " + "  ".join(
                f"{r['label']} n={r['frames']} slow={sum(r['hist'][2:])} max={max(r['long_us'], default=0)//1000}ms"
                for r in last))
    s = summarize(rows)
    res = {"tag": a.tag, "preset": a.preset, "rounds": a.rounds, "tail_s": a.tail,
           "time": time.strftime("%Y-%m-%d %H:%M:%S"), "summary": s, "rows": rows}
    p = out / f"jank-{a.tag}-{a.preset}.json"
    p.write_text(json.dumps(res, ensure_ascii=False, indent=1), encoding="utf-8")
    print(fmt_summary(a.tag, s))
    print("\n".join(label_lines(rows)))
    if s["overflow"]:
        print("警告: 某手势长帧 >64，LONG 环溢出，长帧计数偏低")
    print(f"已写 {p}")


def cmd_compare(a):
    for f in a.files:
        d = json.loads(Path(f).read_text(encoding="utf-8"))
        print(fmt_summary(f"{d['tag']}/{d['preset']}", d["summary"]))
        print("\n".join(label_lines(d["rows"])))


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--preset", default="pages", choices=["pages", "drag", "tour", "apps"])
    r.add_argument("--rounds", type=int, default=10)
    r.add_argument("--warmup", type=int, default=1, help="预热轮数（不计）")
    r.add_argument("--tail", type=float, default=0.8, help="手势结束后计入的动画尾巴 s")
    r.add_argument("--gap", type=float, default=1.2, help="手势间空闲 s（>1 s 使首帧被内核排除）")
    r.add_argument("--tap", default="", help="apps 预设的图标坐标 x,y;x,y（触摸坐标 1644x3840）")
    r.add_argument("--open-s", dest="open_s", type=float, default=1.5)
    r.add_argument("--tag", default="cur")
    r.add_argument("--out", required=True)
    c = sub.add_parser("compare")
    c.add_argument("files", nargs="+")
    a = ap.parse_args()
    (cmd_run if a.cmd == "run" else cmd_compare)(a)


if __name__ == "__main__":
    main()
