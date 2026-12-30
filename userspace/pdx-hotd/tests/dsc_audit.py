"""Resolve this thin image's dyld imports against the 24A446 arm64e cache, read-only."""
import functools
import struct
import sys
import uuid
from pathlib import Path

cache = Path('${PDX_WORK_ROOT}/dsc-24A446/dyld_shared_cache_arm64e')
u32 = lambda d, off: struct.unpack_from('<I', d, off)[0]


def check(ok, why):
    if not ok:
        raise ValueError(why)


def string(blob, pos):
    return blob[pos:blob.index(b'\0', pos)].decode('ascii')


def commands(h):
    check(u32(h, 0) == 0xfeedfacf, 'not Mach-O 64')
    pos = 32
    for _ in range(u32(h, 16)):
        cmd, size = struct.unpack_from('<II', h, pos)
        check(8 <= size <= len(h)-pos, 'bad load command')
        yield cmd, h[pos:pos+size]
        pos += size
    check(pos == 32+u32(h, 20), 'load command size')


def imports(blob):
    deps = []
    for cmd, lc in commands(blob):
        if cmd == 12:
            deps.append(string(lc, u32(lc, 8)))
        elif cmd == 2:
            sym, count, strings, _ = struct.unpack_from('<4I', lc, 8)
        elif cmd == 0x80000034:
            pos, size = struct.unpack_from('<II', lc, 8)
            fix = blob[pos:pos+size]
        elif cmd in (0x80000018, 0x8000001f, 0x80000023, 0x20):
            raise ValueError('unexpected dependency kind')
    check(set(deps) == {'/usr/lib/libz.1.dylib', '/usr/lib/libSystem.B.dylib'}, deps)
    ver, _, imp, pool, n, fmt, compressed = struct.unpack_from('<7I', fix)
    check((ver, fmt, compressed) == (0, 1, 0), 'unsupported chain encoding')
    binds = set()
    for i in range(n):
        v = u32(fix, imp+4*i)
        ordinal = v & 255
        check(1 <= ordinal <= len(deps) and not v & 256, 'weak/special ordinal')
        binds.add((deps[ordinal-1], string(fix, pool+(v >> 9))))
    table = set()
    for i in range(count):
        name, flags, _, desc, _ = struct.unpack_from('<IBBHQ', blob, sym+16*i)
        if flags == 1:
            ordinal = desc >> 8
            check(1 <= ordinal <= len(deps), 'undefined ordinal')
            table.add((deps[ordinal-1], string(blob, strings+name)))
    print('nlist-only', sorted(table-binds), 'fixups-only', sorted(binds-table))
    check(binds and table, 'missing import table')
    print('chained imports', n, 'unique', len(binds), 'nlist', len(table), 'dependencies', deps)
    return sorted(binds | table)


def index():
    data = cache.read_bytes()
    check(data[:16].rstrip(b'\0') == b'dyld_v1  arm64e', 'cache architecture')
    off, count = struct.unpack_from('<II', data, 0x1c0)
    sub, n = struct.unpack_from('<II', data, 0x188)
    print('cache', cache, 'uuid', uuid.UUID(bytes=data[88:104]), 'images', count, 'subcaches', n)
    check((count, n) == (4691, 77), 'unexpected cache layout')
    images, mappings = {}, []
    for i in range(count):
        addr, _, _, path, _ = struct.unpack_from('<QQQII', data, off+32*i)
        images[string(data, path)] = addr
    for i in range(-1, n):
        p = cache
        if i >= 0:
            j = sub+56*i
            p = Path(str(cache)+string(data, j+24))
        with p.open('rb') as f:
            h = f.read(4096)
        if i >= 0:
            check(data[j:j+16] == h[88:104], 'subcache UUID mismatch '+p.name)
        m, number = struct.unpack_from('<II', h, 16)
        for j in range(number):
            base, size, offset = struct.unpack_from('<QQQ', h, m+32*j)
            mappings.append((base, base+size, p, offset))
    return images, mappings


def read(addr, n):
    for start, end, p, offset in mappings:
        if start <= addr and addr+n <= end:
            with p.open('rb') as fp:
                fp.seek(offset+addr-start)
                b = fp.read(n)
            check(len(b) == n, 'short read')
            return b
    raise ValueError('unmapped '+hex(addr))


def trie(d):
    def uleb(pos):
        v = 0
        for shift in range(0, 64, 7):
            b = d[pos]
            v |= (b & 127) << shift
            pos += 1
            if b < 128:
                return v, pos
        raise ValueError('oversize uleb')

    def walk(pos, prefix):
        size, j = uleb(pos)
        off = j+size
        if size:
            flags, k = uleb(j)
            value, k = uleb(k)
            entries[prefix] = (flags, value, string(d, k) if flags & 8 else '')
        k = off+1
        for _ in range(d[off]):
            edge = string(d, k)
            child, k = uleb(k+len(edge)+1)
            walk(child, prefix+edge)
    entries = {}
    if d:
        walk(0, '')
    return entries


@functools.cache
def library(name):
    base = images[name]
    h = read(base, 32+u32(read(base, 32), 20))
    deps, reexports, exports = [], [], {}
    pos = length = 0
    for cmd, lc in commands(h):
        if cmd == 25 and string(lc, 8) == '__LINKEDIT':
            vm, size, fileoff = struct.unpack_from('<QQQ', lc, 24)
        if cmd == 0x80000033:
            pos, length = struct.unpack_from('<II', lc, 8)
        if cmd in (12, 0x80000018, 0x8000001f, 0x80000023):
            dep = string(lc, u32(lc, 8))
            deps.append(dep)
            if cmd == 0x8000001f:
                reexports.append(dep)
    if length:
        check(fileoff <= pos and pos+length <= fileoff+size, 'trie outside linkedit')
        exports = trie(read(vm+pos-fileoff, length))
    return exports, deps, reexports


def resolve(name, symbol, seen):
    if (name, symbol) in seen:
        return
    seen.add((name, symbol))
    entries, deps, reexports = library(name)
    if symbol in entries:
        flags, value, alternate = entries[symbol]
        if flags & 8:
            check(1 <= value <= len(deps), 'bad re-export')
            return resolve(deps[value-1], alternate or symbol, seen)
        check(not flags & 3, 'non-regular export '+symbol)
        address = images[name]+value
        read(address, 1)
        return name, address
    for dep in reexports:
        found = resolve(dep, symbol, seen)
        if found:
            return found


images, mappings = index()

if __name__ == '__main__':
    wanted = imports(Path(sys.argv[1]).read_bytes())
    missing = []
    for dep, symbol in wanted:
        match = resolve(dep, symbol, set())
        if match:
            print(symbol, dep, '->', match[0], hex(match[1]))
        else:
            missing.append(symbol)
    print('total', len(wanted), 'resolved', len(wanted)-len(missing), 'missing', len(missing), missing)
    check(not missing, 'missing symbols')
