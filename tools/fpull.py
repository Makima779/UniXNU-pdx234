#!/usr/bin/env python3
"""NM-R56: 通过 USB 27027 的只读 FLS/FGET（仅 /var 下）列目录、拉文件。

  python fpull.py ls <dir>                       # 列一层（d_type: 4=目录 8=文件 10=链接）
  python fpull.py find <dir> [--pat \\.nmir3$] [--depth 6]   # 递归列出匹配文件数（不下载）
  python fpull.py pull <dir> <本地目录> [--pat \\.nmir3$] [--depth 6]   # 递归下载并保持相对路径
"""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bench  # noqa: E402


def _req(cmd, timeout=20.0):
    s = bench.conn()
    if not s:
        raise RuntimeError("27027 连接失败")
    s.settimeout(timeout)
    s.sendall((cmd + "\n").encode())
    buf = bytearray()
    while True:
        try:
            c = s.recv(1 << 20)
        except TimeoutError:
            break
        if not c:
            break
        buf += c
    s.close()
    return bytes(buf)


def ls(path):
    out, start = [], 0
    while True:
        t = _req(f"FLS {path} {start}").decode(errors="replace")
        if t.startswith("FS denied"):
            raise RuntimeError(f"拒绝：{path}")
        lines = t.splitlines()
        tail = lines[-1] if lines else ""
        m = re.match(r"err=(-?\d+) next=(\d+)", tail)
        if not m:
            raise RuntimeError(f"FLS 应答异常：{t[:200]!r}")
        for ln in lines[1:-1]:
            ty, _, name = ln.partition("\t")
            out.append((int(ty), name))
        err, nxt = int(m.group(1)), int(m.group(2))
        if err or not nxt:
            return out, err
        start = nxt


def get(path):
    data, off, size = bytearray(), 0, None
    while size is None or off < size:
        raw = _req(f"FGET {path} {off}")
        nl = raw.index(b"\n")
        m = re.match(rb"FGET err=(-?\d+) size=(\d+) off=\d+ len=(\d+)", raw[:nl])
        if not m:
            raise RuntimeError(f"FGET 应答异常：{raw[:120]!r}")
        err, size, n = int(m.group(1)), int(m.group(2)), int(m.group(3))
        if err:
            raise RuntimeError(f"FGET {path} err={err}")
        body = raw[nl + 1:]
        if len(body) != n:
            raise RuntimeError(f"FGET {path} 截断 {len(body)}/{n}")
        if not n:
            break
        data += body
        off += n
    return bytes(data)


def walk(root, pat, depth):
    hits, errs = [], 0
    stack = [(root, 0)]
    while stack:
        d, lv = stack.pop()
        ents, err = ls(d)
        errs += bool(err)
        for ty, name in ents:
            p = d.rstrip("/") + "/" + name
            if ty == 4 and lv < depth:
                stack.append((p, lv + 1))
            elif ty == 8 and pat.search(name):
                hits.append(p)
    return hits, errs


def main():
    a = sys.argv[1:]
    if len(a) < 2:
        print(__doc__)
        return 2
    pat = re.compile(a[a.index("--pat") + 1] if "--pat" in a else r"\.nmir3$")
    depth = int(a[a.index("--depth") + 1]) if "--depth" in a else 6
    if a[0] == "ls":
        ents, err = ls(a[1])
        for ty, name in ents[:60]:
            print(ty, name)
        print(f"共 {len(ents)} 项 err={err}")
    elif a[0] == "find":
        hits, errs = walk(a[1], pat, depth)
        print(f"{a[1]}: 匹配 {len(hits)} 个，目录错误 {errs}")
        for h in hits[:5]:
            print(" ", h)
    elif a[0] == "pull":
        out = Path(a[2])
        hits, errs = walk(a[1], pat, depth)
        total = 0
        for h in hits:
            b = get(h)
            dst = out / h[len(a[1].rstrip("/")) + 1:]
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(b)
            total += len(b)
        print(f"{a[1]}: 下载 {len(hits)} 个，{total} B，目录错误 {errs} -> {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
