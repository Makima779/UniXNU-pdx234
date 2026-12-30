"""os_trace_relay CreateArchive：拉取机上持久化统一日志归档（tar），并用纯 Python LZ4 解出 tracev3 中的可读字符串。
用法: python logarchive.py <outdir> [正则]   （需先 pair.ensure；输出 archive.tar、strings.txt，匹配摘要 ≤25 行）"""
import io, plistlib, re, struct, sys, tarfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
import syslog as sl

def recvall(s, n):
    b = bytearray()
    while len(b) < n:
        c = s.recv(n - len(b))
        if not c:
            raise ConnectionAbortedError
        b += c
    return bytes(b)

def collect(out):
    ms, _ = sl.open_service("com.apple.os_trace_relay")
    d = plistlib.dumps({"Request": "CreateArchive"})
    ms.sendall(struct.pack(">I", len(d)) + d)
    first = recvall(ms, 1)[0]
    n = struct.unpack(">I", recvall(ms, 4))[0]
    st = plistlib.loads(recvall(ms, n))
    print("hdr", first, st)
    tot = 0
    raw = bytearray()
    while True:
        try:
            c = ms.recv(1 << 20)
        except OSError:
            break
        if not c:
            break
        raw += c
    Path(str(out) + ".raw").write_bytes(raw)
    for end in ("<", ">"):
        o = bytearray(); i = 0; ok = True
        while i < len(raw):
            if raw[i] != 3 or i + 5 > len(raw):
                ok = False; break
            n = struct.unpack(end + "I", raw[i + 1:i + 5])[0]
            o += raw[i + 5:i + 5 + n]; i += 5 + n
        print("framing", end, "ok" if ok else f"bad@{i}", len(o))
        if ok:
            Path(out).write_bytes(o); tot = len(o); break
    print("archive bytes", tot)

def lz4(src, dlen):
    o = bytearray(); i = 0
    while i < len(src):
        t = src[i]; i += 1
        l = t >> 4
        if l == 15:
            while True:
                b = src[i]; i += 1; l += b
                if b != 255: break
        o += src[i:i + l]; i += l
        if i >= len(src) or len(o) >= dlen: break
        off = src[i] | src[i + 1] << 8; i += 2
        m = t & 15
        if m == 15:
            while True:
                b = src[i]; i += 1; m += b
                if b != 255: break
        m += 4; p = len(o) - off
        for k in range(m): o.append(o[p + k])
    return bytes(o)

def strings_of(blob):
    out = []
    # chunkset: bv41 <u32 dlen> <u32 clen> data ... bv4$
    for m in re.finditer(rb"bv41", blob):
        j = m.start(); dlen, clen = struct.unpack_from("<II", blob, j + 4)
        try:
            out.append(lz4(blob[j + 12:j + 12 + clen], dlen))
        except Exception:
            pass
    out.append(blob)
    return [s.decode("latin1") for d in out for s in re.findall(rb"[\x20-\x7e]{6,}", d)]

if __name__ == "__main__":
    od = Path(sys.argv[1]); od.mkdir(parents=True, exist_ok=True)
    pat = re.compile(sys.argv[2] if len(sys.argv) > 2 else r"Sheng|Thunderbolt|VirtualAudio", re.I)
    tar = od / "archive.tar"
    if not tar.exists():
        collect(tar)
    S = []
    with tarfile.open(tar) as tf:
        names = tf.getnames()
        print("members", len(names), sum(1 for n in names if n.endswith(".tracev3")), "tracev3")
        for mbr in tf.getmembers():
            if mbr.isfile() and mbr.name.endswith(".tracev3"):
                S += strings_of(tf.extractfile(mbr).read())
    (od / "strings.txt").write_text("\n".join(S), encoding="utf-8")
    hits = [s for s in S if pat.search(s)]
    seen = []
    for h in hits:
        k = re.sub(r"\d+", "#", h)[:160]
        if k not in seen: seen.append(k)
    print("strings", len(S), "hits", len(hits), "uniq", len(seen))
    for k in seen[:25]: print(" ", k)
