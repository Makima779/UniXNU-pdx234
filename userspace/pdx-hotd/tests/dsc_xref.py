"""Find adrp+add and pointer references to addresses. usage: dsc_xref.py IMAGE ADDR[,ADDR]"""
import array, bisect, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import dsc_audit as d, dsc_dis


def refs(im, want):
    exports = {d.images[im]+v[1]: k for k, v in d.library(im)[0].items()}
    keys = sorted(exports)
    pages = {}
    for t in want:
        pages.setdefault(t >> 12, []).append(t)

    def near(a):
        i = bisect.bisect_right(keys, a)-1
        return exports[keys[i]]+'+'+hex(a-keys[i]) if i >= 0 else '?'
    for name, addr, size in dsc_dis.segs(im):
        if name == '__text':
            w = array.array('I', d.read(addr, size & ~3))
            for k, v in enumerate(w):
                if v & 0x9f000000 == 0x90000000:
                    imm = ((v >> 5 & 0x7ffff) << 2) | (v >> 29 & 3)
                    if imm >= 1 << 20:
                        imm -= 1 << 21
                    page = (addr+4*k >> 12)+imm
                    if page in pages:
                        for x in w[k+1:k+9]:
                            if x & 0xffc00000 == 0x91000000 and (x >> 5 & 31) == (v & 31):
                                for t in pages[page]:
                                    if x >> 10 & 0xfff == t & 0xfff:
                                        yield t, 'code', addr+4*k, near(addr+4*k)
                                break
                elif v & 0x9f000000 == 0x10000000:
                    imm = ((v >> 5 & 0x7ffff) << 2) | (v >> 29 & 3)
                    if imm >= 1 << 20:
                        imm -= 1 << 21
                    if addr+4*k+imm in want:
                        yield addr+4*k+imm, 'code', addr+4*k, near(addr+4*k)
        elif name.startswith(('__const', '__data', '__auth_const', '__cfstring')) and size:
            low = {t & 0x3ffffffff: t for t in want} | {t-0x180000000: t for t in want}
            for k, v in enumerate(array.array('Q', d.read(addr, size & ~7))):
                if v & 0x3ffffffff in low:
                    yield low[v & 0x3ffffffff], 'data '+name, addr+8*k, ''


if __name__ == '__main__':
    for t, kind, at, where in refs(sys.argv[1], [int(x, 16) for x in sys.argv[2].split(',')]):
        print(hex(t), kind, hex(at), where)
