"""读取 NM-R35 背光时间线（BLPOL / BLTRACE）。

  python bltrace.py [--since N] [--out trace.txt] [--head 30]
输出：写者计数、面板实际写入的方向反转次数（抖动指标）、单次 DCS 写事务耗时。
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bench  # noqa: E402


def fetch():
    text = bench.send("BLTRACE", 6.0)
    if not text.startswith("BLTRACE total="):
        raise RuntimeError(f"BLTRACE 不可用: {text[:80]!r}")
    rows = []
    for line in text.splitlines()[1:]:
        p = line.split()
        if len(p) != 5:
            continue
        info = int(p[2], 16)
        rows.append(dict(i=int(p[0]), t=int(p[1]), kind=info >> 24, key=(info >> 8) & 255, admit=info & 255, a=int(p[3]), b=int(p[4])))
    return int(text.split("\n", 1)[0].split("=")[1]), rows


def reversals(values, dead=8):
    """方向反转次数；幅度小于 dead 的抖动忽略。"""
    count, direction, last = 0, 0, None
    for v in values:
        if last is None:
            last = v
            continue
        if abs(v - last) < dead:
            continue
        d = 1 if v > last else -1
        if direction and d != direction:
            count += 1
        direction, last = d, v
    return count


def summarize(rows):
    req = [r for r in rows if r["kind"] == 1]
    start = [r for r in rows if r["kind"] == 2]
    done = [r for r in rows if r["kind"] == 3]
    for key, name in ((0, "nits"), (1, "brightness")):
        rs = [r for r in req if r["key"] == key]
        if rs:
            goals = [r["a"] >> 16 for r in rs]
            print(f"  key={name} n={len(rs)} drop={sum(1 for r in rs if not r['admit'])} goal={min(goals)}..{max(goals)} "
                  f"first={goals[0]} last={goals[-1]} max_fade_ms={max(r['a'] & 0xffff for r in rs)}")
    print(f"请求目标反转={reversals([r['a'] >> 16 for r in req if r['admit']])} "
          f"面板写入反转={reversals([r['a'] for r in done])}")
    durations, begin = [], None
    for r in rows:
        if r["kind"] == 2:
            begin = r["t"]
        elif r["kind"] == 3 and begin is not None:
            durations.append((r["t"] - begin) & 0xffffffff)
            begin = None
    if durations:
        durations.sort()
        print(f"写事务耗时 us: n={len(durations)} p50={durations[len(durations) // 2]} max={durations[-1]} starts={len(start)}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--since", type=int, default=0)
    ap.add_argument("--out", default=None)
    ap.add_argument("--head", type=int, default=0)
    a = ap.parse_args()
    print(bench.send("BLPOL", 3.0).strip().splitlines()[0])
    total, rows = fetch()
    rows = [r for r in rows if r["i"] >= a.since]
    print(f"total={total} shown={len(rows)}")
    if a.out:
        with open(a.out, "w", encoding="utf-8") as f:
            for r in rows:
                f.write(" ".join(f"{k}={v}" for k, v in r.items()) + "\n")
    summarize(rows)
    if a.head and rows:
        t0 = rows[0]["t"]
        for r in rows[:a.head]:
            ms = ((r["t"] - t0) & 0xffffffff) / 1000
            if r["kind"] == 1:
                print(f"{ms:10.2f}ms req k{r['key']} goal={r['a'] >> 16} fade={r['a'] & 0xffff} "
                      f"raw={r['b']} {'' if r['admit'] else 'DROP'}")
            else:
                print(f"{ms:10.2f}ms {'start' if r['kind'] == 2 else 'done '} level={r['a']} dbv={r['b']}")


if __name__ == "__main__":
    main()
