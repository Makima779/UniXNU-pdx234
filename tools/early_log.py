"""NM-R50 方案①：刷候选镜像后从 27027 起来的第一刻起高频拉 LOG（msgbuf），直到复位；然后回滚。
用法: python early_log.py <img> <outdir> [--no-rollback]
产物: <outdir>/early-raw.txt（每次抓取带时间戳）、early-merged.txt（去重拼接）、early-events.txt
"""
import sys
import time
from pathlib import Path

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(errors="replace")
    except Exception:
        pass

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bench  # noqa: E402
import cycle  # noqa: E402


def merge(prev, new):
    """把 new 接到 prev 后面：找 prev 尾部在 new 中的最长重叠。"""
    if not prev:
        return new
    tail = prev[-2000:]
    for k in (2000, 800, 300, 120):
        key = tail[-k:]
        i = new.rfind(key)
        if i >= 0:
            return prev + new[i + len(key):]
    return prev + "\n<<<GAP>>>\n" + new


def main():
    img = Path(sys.argv[1])
    out = Path(sys.argv[2])
    out.mkdir(parents=True, exist_ok=True)
    raw = open(out / "early-raw.txt", "w", encoding="utf-8")
    ev = open(out / "early-events.txt", "w", encoding="utf-8")

    def event(m):
        line = f"{time.strftime('%H:%M:%S')} {m}"
        print(line, flush=True)
        ev.write(line + "\n")
        ev.flush()

    cycle.baselines()
    cycle.to_fastboot()
    rc, o = cycle.fb("flash", "boot_a", str(img), timeout=300)
    if rc != 0 or "OKAY" not in o:
        raise SystemExit("flash 失败: " + o[-400:])
    event(f"flash boot_a OKAY {cycle.sha256(img)[:16]}")
    cycle.fb("reboot", timeout=30)
    t0 = time.time()
    event("fastboot reboot")
    time.sleep(5)

    merged, first, last_ok, fails, n = "", None, None, 0, 0
    while time.time() - t0 < 240:
        try:
            if first is None:
                txt = bench.send("LOG 0", 1.2)
            else:
                txt = bench.send("LOG 0", 0.9)
            ok = bool(txt) and not txt.startswith("LOG_EMPTY")
        except Exception:
            ok, txt = False, ""
        now = time.time() - t0
        if ok:
            n += 1
            if first is None:
                first = now
                event(f"27027 首次应答 t={now:.1f}s")
                hist = []
                for p in range(15, 0, -1):          # 先补全历史（旧→新）
                    try:
                        h = bench.send(f"LOG {p}", 1.0)
                        if h and not h.startswith("LOG_EMPTY"):
                            hist.append(h)
                    except Exception:
                        pass
                for h in hist:
                    merged = merge(merged, h)
                raw.write(f"=== HIST t={now:.1f} chunks={len(hist)}\n")
            raw.write(f"=== t={now:.2f}\n{txt}\n")
            raw.flush()
            merged = merge(merged, txt)
            last_ok, fails = now, 0
            (out / "early-merged.txt").write_text(merged, encoding="utf-8")
            time.sleep(0.4)
        else:
            fails += 1
            if first is not None and fails == 1:
                event(f"LOG 失败（上次成功 t={last_ok:.1f}s）")
            if first is not None and cycle.in_fastboot():
                event(f"已在 fastboot t={now:.1f}s（最后一次 LOG t={last_ok:.1f}s）")
                break
            if first is not None and now - last_ok > 120:
                event("120 s 无应答且不在 fastboot")
                break
            time.sleep(0.5)
    event(f"抓取 {n} 次，merged {len(merged)} 字节")
    (out / "early-merged.txt").write_text(merged, encoding="utf-8")

    if "--no-rollback" not in sys.argv:
        if not cycle.in_fastboot():
            cycle.wait(lambda: cycle.in_fastboot() or cycle.usb_up(), 120)
        cycle.rollback()
        ok = cycle.wait(cycle.usb_up, 300, 3)
        event(f"回滚后 27027 {'正常' if ok else '未起来'}")
        if ok:
            event("STATUS " + bench.send("STATUS", 2.0).splitlines()[0][:120])


if __name__ == "__main__":
    main()
