"""Look up exported symbols by image and by name in the 24A446 cache, read-only.
usage: dsc_symbols.py            audits the runtime dlsym table of device/lazy.h
       dsc_symbols.py find REGEX lists exports of the graphics and system images"""
import io, contextlib, re, sys
from pathlib import Path
here = Path(__file__).resolve().parent
src = (here / 'dsc_audit.py').read_text()
mod = {'__name__': 'dsc', '__file__': str(here / 'dsc_audit.py')}
exec(compile(src.split("\nif __name__ ==")[0], 'dsc_audit.py', 'exec'), mod)
images = mod['images']
SETS = ['/System/Library/Frameworks/QuartzCore.framework/QuartzCore',
        '/System/Library/Frameworks/IOSurface.framework/IOSurface',
        '/System/Library/PrivateFrameworks/IOSurface.framework/IOSurface',
        '/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation',
        '/System/Library/PrivateFrameworks/IOMobileFramebuffer.framework/IOMobileFramebuffer',
        '/System/Library/Frameworks/CoreServices.framework/CoreServices',
        '/System/Library/Frameworks/MobileCoreServices.framework/MobileCoreServices',
        '/usr/lib/libobjc.A.dylib', '/usr/lib/libSystem.B.dylib']
if sys.argv[1:2] == ['find']:
    rx = re.compile(sys.argv[2])
    for name in SETS:
        if name not in images:
            print('-- absent', name); continue
        exports, deps, reexports = mod['library'](name)
        hits = sorted(k for k in exports if rx.search(k))
        print('--', name, 'exports', len(exports), 'reexports', len(reexports), 'hits', len(hits))
        print('   ' + ' '.join(hits[:60]))

# ---- audit: every run-time symbol of lazy.h, and the Objective-C methods named in helper.h
def pointer(addr, bits=36):
    """Pointers in the cache files are chained-fixup words: the low bits are an offset from the cache base."""
    raw = struct.unpack('<Q', mod['read'](addr, 8))[0]
    return raw and BASE + (raw & ((1 << 34) - 1))
def cstring(addr, n=300):
    while True:
        try: return mod['read'](addr, n).split(b'\0')[0].decode()
        except ValueError:
            n //= 2
            if not n: raise
def methods(cls):
    """Names in one class: its own list and the lists the cache builder attached from categories."""
    ro = pointer(cls + 32) & ~7
    found = set()
    base = struct.unpack('<Q', mod['read'](ro + 32, 8))[0]
    if not base: return found
    at = BASE + (base & ((1 << 34) - 1)); lists = [at]
    if at & 1: # list of lists: entsize, count, then (image index, relative offset) in 8 bytes each
        at &= ~1; size, count = struct.unpack('<II', mod['read'](at, 8)); assert size == 8 and count < 200, (size, count); lists = []
        for i in range(count):
            word, = struct.unpack('<q', mod['read'](at + 8 + 8*i, 8)); lists.append(at + 8 + 8*i + (word >> 16))
    for at in lists:
        flags, count = struct.unpack('<II', mod['read'](at, 8)); assert count < 5000
        if flags & 0x80000000: # small methods; 0x40000000: names are offsets from the selector base
            for i in range(count):
                k = at + 8 + 12*i; off, = struct.unpack('<i', mod['read'](k, 4))
                found.add(cstring(SELECTORS + off if flags & 0x40000000 else pointer(k + off)))
        else:
            for i in range(count): found.add(cstring(pointer(at + 8 + (flags & 0xfffc)*i)))
    return found
if len(sys.argv) == 1:
    import struct
    text = (here.parent / 'device/lazy.h').read_text(); helper = (here.parent / 'device/helper.h').read_text()
    paths = dict(re.findall(r'#define (\w+) "(/[^"]+)"', text)); table = re.findall(r'\bX\(([A-Z_]+),(\w+)', text); missing = []
    for image, name in table:
        hit = mod['resolve'](paths[image], '_' + name, set())
        print(name, image, hit and hit[0]); hit or missing.append(name)
    print('run-time symbols', len(table), 'missing', len(missing), missing)
    head = mod['cache'].read_bytes()[:0x400]; BASE = min(m[0] for m in mod['mappings'])
    where, cls = mod['resolve'](paths['SERVICES'], '_OBJC_CLASS_$_LSApplicationWorkspace', set())
    print('LSApplicationWorkspace', where, hex(cls))
    # Header field 0x1d0: offset of the Objective-C optimisation header; its sixth offset is the selector base, marked by an emoji.
    SELECTORS = BASE + struct.unpack('<6Q', mod['read'](BASE + struct.unpack_from('<Q', head, 0x1d0)[0] + 8, 48))[5]
    assert mod['read'](SELECTORS, 4) == '\U0001f92f'.encode()
    instance, meta = methods(cls), methods(pointer(cls) & ~7)
    names = set(re.findall(r'(?:SEL_\(|used=|CAN\(\w+,\(?)"([\w:]+)"', helper)) - {'respondsToSelector:'}
    print('methods', len(instance), 'class methods', len(meta))
    for n in sorted(names): print(' ', n, 'class' if n in meta else 'instance' if n in instance else 'MISSING')
    bad = missing + sorted(names - meta - instance)
    print('AUDIT', 'missing', len(bad), bad); sys.exit(bool(bad))
