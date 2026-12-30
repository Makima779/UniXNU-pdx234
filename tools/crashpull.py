#!/usr/bin/env python3
"""拉取设备崩溃报告（.ips）并摘要（NM-R50 c31；复用 syslog.open_service，需先 `python pair.py ensure`）。

  python crashpull.py <输出目录> [文件名正则] [--latest N] [--no-move] [--list]
流程：先连 com.apple.crashreportmover（把 DiagnosticReports 搬进 CrashReporter 目录），
再用 com.apple.crashreportcopymobile（AFC）递归列目录，下载匹配的文件（默认最新 3 份），
并对每份 .ips 打印 ≤25 行摘要：异常类型/地址、崩溃线程前 12 帧（镜像+偏移）。
"""
import json
import re
import socket
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import syslog as sl  # noqa: E402

MAGIC = b"CFA6LPAA"
OP_STATUS, OP_DATA, OP_READ_DIR, OP_GET_INFO = 1, 2, 3, 10
OP_OPEN, OP_READ, OP_CLOSE = 13, 15, 20


class AFC:
    def __init__(self, sock):
        self.s, self.n = sock, 0

    def _recvn(self, n):
        b = b""
        while len(b) < n:
            d = self.s.recv(n - len(b))
            if not d:
                raise RuntimeError("AFC 连接断开")
            b += d
        return b

    def call(self, op, hdr=b"", payload=b""):
        self.n += 1
        this = 40 + len(hdr)
        self.s.sendall(MAGIC + struct.pack("<QQQQ", this + len(payload), this, self.n, op) + hdr + payload)
        h = self._recvn(40)
        if h[:8] != MAGIC:
            raise RuntimeError("AFC 魔数错误")
        total, this, _, rop = struct.unpack("<QQQQ", h[8:])
        body = self._recvn(total - 40)
        if rop == OP_STATUS:
            code = struct.unpack("<Q", body[:8])[0]
            if code:
                raise RuntimeError(f"AFC status {code}")
        return body

    def listdir(self, path):
        d = self.call(OP_READ_DIR, path.encode() + b"\0")
        return [x.decode(errors="replace") for x in d.split(b"\0") if x and x not in (b".", b"..")]

    def info(self, path):
        d = self.call(OP_GET_INFO, path.encode() + b"\0").split(b"\0")
        return {d[i].decode(): d[i + 1].decode() for i in range(0, len(d) - 1, 2)}

    def read(self, path):
        h = struct.unpack("<Q", self.call(OP_OPEN, struct.pack("<Q", 1) + path.encode() + b"\0")[:8])[0]
        out = b""
        try:
            while True:
                d = self.call(OP_READ, struct.pack("<QQ", h, 1 << 20))
                if not d:
                    break
                out += d
        finally:
            self.call(OP_CLOSE, struct.pack("<Q", h))
        return out

    def walk(self, path="/", depth=0):
        for name in self.listdir(path):
            p = path.rstrip("/") + "/" + name
            try:
                i = self.info(p)
            except RuntimeError:
                continue
            if i.get("st_ifmt") == "S_IFDIR" and depth < 3:
                yield from self.walk(p, depth + 1)
            else:
                yield p, int(i.get("st_mtime", "0")), int(i.get("st_size", "0"))


def move():
    try:
        ms, keep = sl.open_service("com.apple.crashreportmover")
        ms.settimeout(30)
        print("mover:", ms.recv(16))
        ms.close()
    except (RuntimeError, socket.timeout, TimeoutError, OSError) as e:
        print("mover 失败（继续）:", e)


def summarize(raw, name):
    txt = raw.decode(errors="replace")
    lines = [f"== {name}"]
    try:
        head, body = txt.split("\n", 1)
        j = json.loads(body)
    except (ValueError, json.JSONDecodeError):
        return lines + ["  非 JSON ips；前 8 行："] + ["  " + x[:160] for x in txt.splitlines()[:8]]
    ex = j.get("exception", {})
    lines.append(f"  exc={ex.get('type')} sig={ex.get('signal')} sub={ex.get('subtype')} codes={ex.get('codes')}")
    if j.get("termination"):
        t = j["termination"]
        lines.append(f"  term={t.get('namespace')} code={t.get('code')} ind={t.get('indicator')}")
    if j.get("asi"):
        lines.append("  asi=" + json.dumps(j["asi"], ensure_ascii=False)[:200])
    imgs = j.get("usedImages", [])
    ft = j.get("faultingThread", 0)
    th = (j.get("threads") or [{}])[ft] if j.get("threads") else {}
    st = th.get("threadState", {})
    for r in ("pc", "lr", "far", "esr"):
        v = st.get(r, {})
        if isinstance(v, dict) and "value" in v:
            sym = v.get("matchesCrashFrame", "")
            lines.append(f"  {r}=0x{v['value']:x} {v.get('description', '')} {sym}".rstrip())
    lines.append(f"  thread {ft} queue={th.get('queue')} name={th.get('name')}")
    for k, fr in enumerate(th.get("frames", [])[:12]):
        im = imgs[fr.get("imageIndex", 0)] if imgs else {}
        nm = im.get("name") or Path(im.get("path", "?")).name
        sym = fr.get("symbol", "")
        if sym:
            sym = f" {sym}+{fr.get('symbolLocation', 0)}"
        lines.append(f"  #{k:<2} {nm} +0x{fr.get('imageOffset', 0):x}{sym}")
    return lines[:25]


def main():
    args = sys.argv[1:]
    if not args:
        print(__doc__)
        return 2
    out = Path(args[0])
    pat = re.compile(args[1] if len(args) > 1 and not args[1].startswith("--") else r"airplayd")
    latest = int(args[args.index("--latest") + 1]) if "--latest" in args else 3
    if "--no-move" not in args:
        move()
    ms, keep = sl.open_service("com.apple.crashreportcopymobile")
    ms.settimeout(30)
    afc = AFC(ms)
    files = sorted((f for f in afc.walk("/") if pat.search(f[0])), key=lambda f: f[1], reverse=True)
    print(f"匹配 {len(files)} 份：" + ", ".join(Path(p).name for p, _, _ in files[:6]))
    if "--list" in args:
        return 0
    out.mkdir(parents=True, exist_ok=True)
    for p, _, size in files[:latest]:
        raw = afc.read(p)
        (out / Path(p).name).write_bytes(raw)
        print(f"-> {out / Path(p).name} ({len(raw)} B)")
    if files:
        p = files[0][0]
        print("\n".join(summarize((out / Path(p).name).read_bytes(), Path(p).name)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
