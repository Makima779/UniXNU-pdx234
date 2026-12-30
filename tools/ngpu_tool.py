"""NGPUADD2 addon 解析/列表工具：python ngpu_tool.py <addon> [--cat name]"""
import struct, sys, zlib


def parse(b):
    assert b[:8] == b"NGPUADD2"
    n = struct.unpack_from('<I', b, 8)[0]
    o = 24
    out = []
    for _ in range(n):
        nl, mode, raw, comp = struct.unpack_from('<IIQQ', b, o)
        o += 24
        name = b[o:o + nl].rstrip(b'\x00').decode()
        o += (nl + 7) & ~7
        data = b[o:o + comp]
        o += (comp + 7) & ~7
        out.append((name, mode, raw, comp, data))
    return out


if __name__ == '__main__':
    ents = parse(open(sys.argv[1], 'rb').read())
    if len(sys.argv) > 3 and sys.argv[2] == '--cat':
        for n, m, r, c, d in ents:
            if n == sys.argv[3]:
                sys.stdout.write(zlib.decompress(d).decode(errors='replace'))
    else:
        for n, m, r, c, d in ents:
            print(f'{oct(m)} {r:>9} {n}')
