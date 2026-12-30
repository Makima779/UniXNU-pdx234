#!/usr/bin/env python3
"""PDX234 截屏（NM-R34+ 内核的 USB `SHOT` 命令，只读 GOP 扫描面）。

  python shot.py [--step 2] [--out ${PDX_RUNS_DIR}/nm-r34\\logs\\shot.png] [--grid]

坐标：显示面 1096x2560；GESTURE/tap 用的触摸坐标系 1644x3840 = 像素 x1.5。
--via auto（默认）：先走 27027 SHOT；回 "SHOT busy" 或 SHOT 不可用时改走 27028（pdx-hotd v3.2 的 SCREEN_SHOT）。
--via 27027 保持旧行为；--via 27028 只用新通道。27028 失败时 auto 继续按旧方式重试 27027。
--grid 叠加每 200 触摸单位一条的网格线（标注在 PNG 文件名旁的 .txt 无需，线色按 x/y 交替），便于校准点按位置。
直翻进行中会回 "SHOT busy"，自动重试（最多 --tries 次，每次间隔 0.3 s）。
"""
import argparse
import os
import struct
import sys
import time
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bench  # noqa: E402

TOUCH_SCALE = 1.5
VIAS = ("auto", "27027", "27028")


def grab28(step=2, timeout=20.0):
    """27028 截屏。密钥默认经 27027 读取；PDX_HOTD_TCP / PDX_HOTD_KEY_FILE 只供本地测试。"""
    where = os.environ.get("PDX_HOTD28_HOST", r"${PDX_RUNS_DIR}\nm-heal8-perf-hotd28\hotd32\host")
    if where not in sys.path:
        sys.path.insert(0, where)
    import hotlib
    key = os.environ.get("PDX_HOTD_KEY_FILE")
    w, h, st, data, hello = hotlib.Hotd(os.environ.get("PDX_HOTD_TCP"), key_file=key, auto_key=not key,
                                        timeout=timeout).shot(step)
    if "settled" not in hello:  # v3.2 以前的 hotd 会在 GPU 画完前取图
        print("警告：手机上的 pdx-hotd 早于 v3.2，画面可能缺内容", file=sys.stderr)
    elif not hello["settled"]:
        print("警告：GPU 未按时画完，画面可能缺内容", file=sys.stderr)
    if hello.get("blank"):
        raise RuntimeError("27028 返回全黑：屏幕已息屏，或 pdx-hotd 缺 com.apple.QuartzCore.global-capture 权限")
    return w, h, st, data


def grab(step=2, tries=20, timeout=20.0, via="auto"):
    if via not in VIAS:
        raise ValueError("via")
    if via == "27028":
        return grab28(step, timeout)
    last = ""
    other = via == "auto"  # 27028 只试一次
    for _ in range(tries):
        s = bench.conn()
        if not s:
            raise RuntimeError("27027 连接失败")
        s.sendall(f"SHOT {step}\n".encode())
        s.settimeout(timeout)
        buf = bytearray()
        while b"\n" not in buf:
            c = s.recv(4096)
            if not c:
                break
            buf += c
        line, _, rest = bytes(buf).partition(b"\n")
        last = line.decode(errors="replace")
        if not last.startswith("SHOT ok"):
            s.close()
            if other:
                other = False
                try:
                    return grab28(step, timeout)
                except Exception as e:  # noqa: BLE001 旧内核或旧 hotd：回到原来的行为
                    print(f"27028 不可用：{e}", file=sys.stderr)
            if last.startswith("SHOT busy"):
                time.sleep(0.3)
                continue
            raise RuntimeError(f"SHOT 不可用：{last!r}（内核需 NM-R34+）")
        kv = dict(t.split("=", 1) for t in last.split()[2:] if "=" in t)
        w, h = int(kv["w"]), int(kv["h"])
        need = w * h * 4
        data = bytearray(rest)
        while len(data) < need:
            c = s.recv(min(1 << 20, need - len(data)))
            if not c:
                break
            data += c
        s.close()
        if len(data) < need:
            raise RuntimeError(f"数据不完整 {len(data)}/{need}")
        return w, h, int(kv["step"]), bytes(data)
    raise RuntimeError(f"直翻持续进行，{tries} 次均 busy：{last}")


def to_rgb_rows(w, h, bgra, grid_px=None):
    rows = []
    for y in range(h):
        r = bytearray(w * 3)
        line = bgra[y * w * 4:(y + 1) * w * 4]
        r[0::3] = line[2::4]
        r[1::3] = line[1::4]
        r[2::3] = line[0::4]
        if grid_px:
            if y % grid_px == 0:
                r[0::3] = b"\xff" * w
                r[1::3] = b"\x00" * w
                r[2::3] = b"\xff" * w
            else:
                for x in range(0, w, grid_px):
                    r[x * 3:x * 3 + 3] = b"\x00\xff\xff"
        rows.append(bytes(r))
    return rows


def write_png(path, w, h, rows):
    raw = b"".join(b"\x00" + r for r in rows)

    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xffffffff)

    png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
    png += chunk(b"IDAT", zlib.compress(raw, 6)) + chunk(b"IEND", b"")
    Path(path).write_bytes(png)


def shoot(out, step=2, grid=False, via="auto"):
    w, h, st, data = grab(step, via=via)
    # 网格：每 200 触摸单位 = 200/1.5 显示像素 / step
    grid_px = max(1, round(200 / TOUCH_SCALE / st)) if grid else None
    write_png(out, w, h, to_rgb_rows(w, h, data, grid_px))
    return w, h, st


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--step", type=int, default=2)
    ap.add_argument("--out", default=r"${PDX_RUNS_DIR}\nm-r34\logs\shot.png")
    ap.add_argument("--grid", action="store_true")
    ap.add_argument("--via", choices=VIAS, default="auto")
    a = ap.parse_args()
    t = time.time()
    w, h, st = shoot(a.out, a.step, a.grid, a.via)
    print(f"{a.out} {w}x{h} step={st} {time.time() - t:.1f}s（触摸坐标 = 像素 × {TOUCH_SCALE * st:g}）")


if __name__ == "__main__":
    main()
