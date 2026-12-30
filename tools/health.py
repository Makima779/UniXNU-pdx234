"""用户态体检（NM-R31 内核）。

  python health.py snap <标签> --out ${PDX_RUNS_DIR}/nm-r31/logs   每个阶段结束时拍一次（boot/unlock/swipe/apps/idle）
  python health.py report --out ${PDX_RUNS_DIR}/nm-r31/logs        按严重程度汇总 -> health-report.md
"""
import argparse, glob, json, os, re, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


def fetch(what):
    import bench
    rows, start = [], 0
    while True:
        text = bench.send(f"HEALTH {what} {start}", 4.0)
        m = re.search(r"^next=(\d+)$", text, re.M)
        if not text.startswith("HEALTH") or not m:
            raise RuntimeError(f"HEALTH {what} 回复不完整或内核不支持: {text[:120]!r}")
        head = text.splitlines()[0]
        rows += [l.split("\t")[1:] for l in text.splitlines() if "\t" in l]
        nxt = int(m.group(1))
        if nxt <= start:
            return head, rows
        start = nxt


def snap(tag, out):
    data = {"tag": tag, "time": time.time()}
    for what in ("PATHS", "EXITS", "CPU"):
        head, data[what] = fetch(what)
        data[what + "_head"] = head
    os.makedirs(out, exist_ok=True)
    path = os.path.join(out, f"health-{int(data['time'])}-{tag}.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False)
    fetch("RESET")  # 路径表清零,下一份快照只含下一阶段
    print(path)
    print(data["PATHS_head"])
    print(f"paths={len(data['PATHS'])} exit_names={len(data['EXITS'])} procs={len(data['CPU'])}")


def uptime(s):
    return int(re.search(r"uptime_us=(\d+)", s["CPU_head"]).group(1)) / 1e6


def report(out):
    snaps = [json.load(open(p, encoding="utf-8")) for p in sorted(glob.glob(os.path.join(out, "health-*.json")))]
    if not snaps:
        sys.exit("没有快照")
    last = snaps[-1]
    md = ["# 用户态体检清单", "", "快照: " + ", ".join(f"{s['tag']}@{uptime(s):.0f}s" for s in snaps),
          "", last["PATHS_head"], ""]

    md += ["## 1. 崩溃与反复重启", "", "| 进程 | 退出 | 信号终止 | 末次 rv | reason ns/code |", "|---|---|---|---|---|"]
    bad = [r for r in last["EXITS"] if int(r[2]) > 0 or int(r[1]) >= 3]
    for r in sorted(bad, key=lambda r: (-int(r[2]), -int(r[1])))[:30]:
        md.append(f"| {r[0]} | {r[1]} | {r[2]} | 0x{int(r[3]):x} | {r[4]}/0x{int(r[5]):x} |")

    # CPU：相邻快照之间的增量；只有一份快照时用开机以来的平均。
    md += ["", "## 2. 高 CPU 进程（单核百分比）", "", "| 阶段 | 进程(pid) | CPU% | 其中内核态% |", "|---|---|---|---|"]
    prev = None
    for s in snaps:
        base = {(r[0], r[1]): (int(r[2]), int(r[3])) for r in prev["CPU"]} if prev else {}
        span = uptime(s) - (uptime(prev) if prev else 0)
        rows = []
        for r in s["CPU"]:
            u0, k0 = base.get((r[0], r[1]), (0, 0))
            u, k = int(r[2]) - u0, int(r[3]) - k0
            rows.append(((u + k) / 1e4 / span, k / 1e4 / span, f"{r[1]}({r[0]})"))
        for total, kern, name in sorted(rows, reverse=True)[:8]:
            if total >= 3:
                md.append(f"| {s['tag']} | {name} | {total:.0f} | {kern:.0f} |")
        prev = s

    # 路径表每次快照后清零：跨阶段按键累加。
    merged, total = {}, {}
    for s in snaps:
        for count, name, code, err, path in s["PATHS"]:
            key = (name, code, err, path)
            merged[key] = merged.get(key, 0) + int(count)
            total[name] = total.get(name, 0) + int(count)
    paths = [[str(c), n, sc, e, p] for (n, sc, e, p), c in merged.items()]
    md += ["", "各阶段路径丢弃: " + ", ".join(
        f"{s['tag']}={re.search(r'path_drop=(\d+)', s['PATHS_head']).group(1)}" for s in snaps)]
    md += ["", "## 3. 失败的文件访问", "", "| 进程 | 失败次数 |", "|---|---|"]
    md += [f"| {n} | {c} |" for n, c in sorted(total.items(), key=lambda x: -x[1])[:15]]
    md += ["", "| 次数 | 进程 | syscall | errno | 路径 |", "|---|---|---|---|---|"]
    top = sorted(paths, key=lambda r: -int(r[0]))[:60]
    md += [f"| {r[0]} | {r[1]} | {r[2]} | {r[3]} | `{r[4]}` |" for r in top]
    # ENOENT(2) 之外的错误（权限、沙箱、IO）次数少也值得看。
    odd = sorted((r for r in paths if r[3] != "2"), key=lambda r: -int(r[0]))[:40]
    md += ["", "## 4. ENOENT 以外的错误", "", "| 次数 | 进程 | syscall | errno | 路径 |", "|---|---|---|---|---|"]
    md += [f"| {r[0]} | {r[1]} | {r[2]} | {r[3]} | `{r[4]}` |" for r in odd]

    path = os.path.join(out, "health-report.md")
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(md) + "\n")
    print(path)
    print("\n".join(md[:36]))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("action", choices=["snap", "report"])
    ap.add_argument("tag", nargs="?", default="snap")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    snap(a.tag, a.out) if a.action == "snap" else report(a.out)
