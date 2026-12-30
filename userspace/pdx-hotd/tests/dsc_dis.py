"""Disassemble exported functions of the 24A446 cache. usage: dsc_dis.py IMAGE SYMBOL [BYTES] ; dsc_dis.py strings IMAGE REGEX"""
import re, subprocess, sys, struct, tempfile, os
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import dsc_audit as d
def dis(addr, n):
    raw = d.read(addr, n)
    with tempfile.TemporaryDirectory() as t:
        s = Path(t, 'a.s'); o = Path(t, 'a.o')
        s.write_text('.text\n' + ''.join('.inst 0x%08x\n' % w for w in struct.unpack('<%dI' % (n//4), raw)))
        subprocess.check_call(['clang-21', '--target=aarch64-linux-gnu', '-march=armv8.6-a', '-c', str(s), '-o', str(o)])
        out = subprocess.check_output(['llvm-objdump-21', '-d', '--no-show-raw-insn', '--mattr=+all', '--adjust-vma=%d' % addr, str(o)], text=True)
    return [l for l in out.splitlines() if re.match(r'\s*[0-9a-f]+:', l)]
def segs(image):
    base = d.images[image]
    h = d.read(base, 32 + d.u32(d.read(base, 32), 20))
    for cmd, lc in d.commands(h):
        if cmd == 25:
            n = d.u32(lc, 64)
            for i in range(n):
                s = lc[72+80*i:152+80*i]
                name = s[:16].rstrip(b'\0').decode(); addr, size = struct.unpack_from('<QQ', s, 32)
                yield name, addr, size
if __name__ == '__main__':
    if sys.argv[1] == 'strings':
        rx = re.compile(sys.argv[3].encode())
        for name, addr, size in segs(sys.argv[2]):
            if name in ('__cstring', '__oslogstring', '__objc_methname', '__const') and size and size < 1 << 26:
                b = d.read(addr, size)
                for m in re.finditer(rb'[\x20-\x7e]{5,}', b):
                    if rx.search(m[0]): print(name, hex(addr+m.start()), m[0].decode()[:200])
    else:
        im = sys.argv[1]; e = d.library(im)[0]
        for sym in sys.argv[2].split(','):
            a = d.images[im] + e[sym][1]; print('==', sym, hex(a))
            for l in dis(a, int(sys.argv[3]) if len(sys.argv) > 3 else 256): print(l)
