#!/usr/bin/env python3
"""NM-R72: 经 USB 27027 的只读 `MODEM part <name> <off>` 备份 EFS/校准分区（modemst1/modemst2/fsg/fsc/persist）。
  python efs_dump.py <out_dir> [name ...]
每个分区读两遍比对 sha256，一致才落盘。"""
import hashlib, re, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import bench  # noqa: E402


def _req(cmd, timeout=30.0):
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


def read_part(name):
    data, off, size = bytearray(), 0, None
    while size is None or off < size:
        raw = _req(f"MODEM part {name} {off}")
        nl = raw.index(b"\n")
        m = re.match(rb"PART err=(-?\d+) size=(\d+) off=\d+ len=(\d+)", raw[:nl])
        if not m:
            raise RuntimeError(f"应答异常 {raw[:120]!r}")
        err, size, n = int(m.group(1)), int(m.group(2)), int(m.group(3))
        body = raw[nl + 1:]
        if err or len(body) != n or (n == 0 and off < size):
            raise RuntimeError(f"{name} off={off} err={err} n={n} got={len(body)}")
        data += body
        off += n
    return bytes(data)


def main():
    out = Path(sys.argv[1]); out.mkdir(parents=True, exist_ok=True)
    names = sys.argv[2:] or ["fsc", "fsg", "modemst1", "modemst2", "persist"]
    for nm in names:
        a = read_part(nm); b = read_part(nm)
        ha, hb = hashlib.sha256(a).hexdigest(), hashlib.sha256(b).hexdigest()
        nz = sum(1 for i in range(0, len(a), 4096) if any(a[i:i + 4096]))
        if ha != hb:
            print(f"{nm}: 两次读取不一致 {ha[:12]} vs {hb[:12]}，未落盘"); continue
        (out / f"{nm}.img").write_bytes(a)
        print(f"{nm}: {len(a)} B nonzero_blocks={nz} sha256={ha}")
        with open(out / "SHA256SUMS", "a") as f:
            f.write(f"{ha}  {nm}.img\n")


if __name__ == "__main__":
    main()
