"""NM-R33 c1 冷启动代价采集（需 NM-R33 c1 及以后的内核：LONG 命令 + HEALTH CACHE）。

固定流程，每个阶段结束时拍一次快照：
  python coldstart.py snap boot      --out ${PDX_RUNS_DIR}/nm-r33/logs   开机解锁后、什么都不碰
  python coldstart.py snap swipe1    ...                               首滑 3 s 后
  python coldstart.py snap apps1     ...                               首开 3 个应用(各停 3 s 回桌面)后
  python coldstart.py snap apps2     ...                               再开同样 3 个应用后
  python coldstart.py snap steady    ...                               稳态手势 5 次后
  python coldstart.py report --out ${PDX_RUNS_DIR}/nm-r33/logs           相邻快照差分 -> coldstart-report.md
"""
import argparse, glob, json, os, re, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bench  # noqa: E402

HIST = ("<=9", "<=17.5", "<=26", "<=34", "<=60", ">60")


def fetch_long():
    text = bench.send("LONG", 2.5)
    if not text.startswith("LONG"):
        raise RuntimeError(f"LONG 不支持或回复异常: {text[:120]!r}")
    head = dict(re.findall(r"(\w+)=(\d+)", text.splitlines()[0]))
    ring = [tuple(map(int, l.split(":"))) for l in text.splitlines()[1:] if re.match(r"^\d+:\d+$", l)]
    return {k: int(v) for k, v in head.items()}, ring


def fetch_cache():
    text = bench.send("HEALTH CACHE 0", 4.0)
    if not text.startswith("HEALTH"):
        raise RuntimeError(f"HEALTH CACHE 回复异常: {text[:120]!r}")
    rows = {}
    for l in text.splitlines():
        f = l.split("\t")
        if f[0] == "C" and len(f) >= 8:
            rows[f[1]] = [int(x) for x in f[2:6]]
    drop = int((re.search(r"cache_drop=(\d+)", text) or [0, 0])[1])
    return rows, drop


def fetch_hist():
    text = bench.send("PERF", 2.5)
    m = re.search(r"frame_tl: period=(\d+)/(\d+)/(\d+).*?hist=([\d/]+)", text)
    if not m:
        return None
    return {"n": int(m[1]), "sum_us": int(m[2]), "hist": [int(x) for x in m[4].split("/")]}


def fetch_rt():
    """NM-R33 c3: RT -> 每 CPU 在核 tick；旧内核返回 None。"""
    try:
        text = bench.send("RT", 2.5)
    except Exception:
        return None
    if not text.startswith("RT"):
        return None
    lines = text.strip().splitlines()
    m = re.match(r"RT now_us=(\d+) tb=(\d+)", lines[0])
    d = {"now_us": int(m[1]), "tb": int(m[2])}
    for ln in lines[1:]:
        k, *v = ln.split()
        d[k] = [int(x) for x in v] if k in ("busy", "mig") else [[int(y) for y in x.split(":")] for x in v]
    return d


CLUSTERS = (("小核0-2", range(0, 3)), ("中核3-6", range(3, 7)), ("大核7", range(7, 8)))


def rt_rows(a, b, dt_s):
    ra, rb = a.get("rt"), b.get("rt")
    if not ra or not rb:
        return []
    tpu = rb["tb"] / rb["now_us"]  # mach tick / us
    out = []
    for k, label in (("busy", "全部非空闲"), ("bbd_hi", "backboardd pri>=50"), ("bbd_lo", "backboardd 其他"), ("isa", "iconservicesagent")):
        cells = []
        for _, cpus in CLUSTERS:
            if k == "busy":
                t = sum(rb[k][c] - ra[k][c] for c in cpus); n = None
            else:
                t = sum(rb[k][c][0] - ra[k][c][0] for c in cpus); n = sum(rb[k][c][1] - ra[k][c][1] for c in cpus)
            ms = t / tpu / 1e3
            cells.append(f"{ms:.0f} ms ({ms / 10 / dt_s:.1f}%)" + (f" /{n}" if n is not None else ""))
        out.append(f"| {b['tag']} | {label} | " + " | ".join(cells) + " |")
    return out


def snap(tag, out):
    lh, ring = fetch_long()
    cache, drop = fetch_cache()
    d = {"tag": tag, "time": time.time(), "long": lh, "ring": ring, "cache": cache, "cache_drop": drop,
         "frame": fetch_hist(), "rt": fetch_rt()}
    os.makedirs(out, exist_ok=True)
    p = os.path.join(out, f"cold-{int(d['time'])}-{tag}.json")
    json.dump(d, open(p, "w", encoding="utf-8"), ensure_ascii=False)
    tot = sum(sum(v) for v in cache.values())
    print(p)
    print(f"{tag}: now={lh['now_us']/1e6:.1f}s long>25/50/100={lh['n25']}/{lh['n50']}/{lh['n100']} "
          f"cache_miss_total={tot} procs={len(cache)} drop={drop}")


def report(out):
    snaps = [json.load(open(p, encoding="utf-8")) for p in sorted(glob.glob(os.path.join(out, "cold-*.json")))]
    if len(snaps) < 2:
        sys.exit("至少要两份快照")
    md = ["# 冷启动代价（相邻快照差分）", "",
          "| 阶段 | 时长 s | 帧 | >25ms | >50ms | >100ms | 帧周期直方 " + "/".join(HIST) + " | 着色器缓存未命中 |",
          "|---|---|---|---|---|---|---|---|"]
    for a, b in zip(snaps, snaps[1:]):
        dl = {k: b["long"][k] - a["long"][k] for k in ("n25", "n50", "n100")}
        dt = (b["long"]["now_us"] - a["long"]["now_us"]) / 1e6
        fa, fb = a.get("frame"), b.get("frame")
        hist = "/".join(str(y - x) for x, y in zip(fa["hist"], fb["hist"])) if fa and fb else "-"
        nf = fb["n"] - fa["n"] if fa and fb else "-"
        miss = sum(sum(v) for v in b["cache"].values()) - sum(sum(v) for v in a["cache"].values())
        md.append(f"| {b['tag']} | {dt:.1f} | {nf} | {dl['n25']} | {dl['n50']} | {dl['n100']} | {hist} | {miss} |")
    md += ["", "## 着色器缓存未命中（按进程，相邻快照增量，列=Library/var-tmp/V2/其他）", ""]
    for a, b in zip(snaps, snaps[1:]):
        rows = []
        for name, v in b["cache"].items():
            o = a["cache"].get(name, [0, 0, 0, 0])
            dv = [y - x for x, y in zip(o, v)]
            if sum(dv):
                rows.append((sum(dv), name, dv))
        rows.sort(reverse=True)
        md.append(f"- **{b['tag']}**: " + ("; ".join(f"{n} {'/'.join(map(str, dv))}" for _, n, dv in rows[:8]) or "无"))
    rt = []
    for a, b in zip(snaps, snaps[1:]):
        rt += rt_rows(a, b, (b["long"]["now_us"] - a["long"]["now_us"]) / 1e6)
    mig = []
    for a, b in zip(snaps, snaps[1:]):
        ma, mb = (a.get("rt") or {}).get("mig"), (b.get("rt") or {}).get("mig")
        if ma and mb:
            d = [y - x for x, y in zip(ma, mb)]
            mig.append(f"| {b['tag']} | " + " | ".join(map(str, d)) + " |")
    if mig:
        md += ["", "## UI 线程(pri>=47)开跑位置（c4）", "",
               "| 阶段 | 小核开跑 | 其中被抢占迁走 | c7 未推荐 | c7 空闲 | 中核开跑 | c7 开跑 |",
               "|---|---|---|---|---|---|---|"] + mig
    if rt:
        md += ["", "## 在核时间（按簇，% = 占该簇单核×时长，/n = 上核次数）", "",
               "| 阶段 | 对象 | " + " | ".join(c for c, _ in CLUSTERS) + " |", "|---|---|---|---|---|"] + rt
    md += ["", "## 最长的 12 帧（全程，来自 64 项环形缓冲）", "", "| 结束时刻 s | 周期 ms | 落在阶段 |", "|---|---|---|"]
    ring = {t: p for s in snaps for t, p in s["ring"]}
    bounds = [(s["long"]["now_us"], s["tag"]) for s in snaps]
    for t, p in sorted(ring.items(), key=lambda kv: -kv[1])[:12]:
        phase = next((tag for end, tag in bounds if t <= end), "?")
        md.append(f"| {t/1e6:.2f} | {p/1e3:.1f} | {phase} |")
    path = os.path.join(out, "coldstart-report.md")
    open(path, "w", encoding="utf-8").write("\n".join(md) + "\n")
    print(path)
    print("\n".join(md[:4 + len(snaps)]))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["snap", "report"])
    ap.add_argument("tag", nargs="?")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    if a.cmd == "snap":
        if not a.tag:
            sys.exit("snap 需要标签")
        snap(a.tag, a.out)
    else:
        report(a.out)
