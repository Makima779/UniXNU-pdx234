#!/usr/bin/env python3
"""最小 EROFS 只读解包器（纯 Python，支持 plain/inline/LZ4 压缩 full+compact 索引）。
用法: erofs_rd.py <img> ls [pattern]  |  erofs_rd.py <img> x <outdir> [pattern]
"""
import struct, sys, os, fnmatch

def lz4_block(src, out_len, dst_hint=None):
    dst = bytearray(); i = 0; n = len(src)
    while i < n:
        t = src[i]; i += 1
        l = t >> 4
        if l == 15:
            while True:
                b = src[i]; i += 1; l += b
                if b != 255: break
        dst += src[i:i+l]; i += l
        if i >= n or len(dst) >= out_len: break
        off = src[i] | (src[i+1] << 8); i += 2
        m = t & 15
        if m == 15:
            while True:
                b = src[i]; i += 1; m += b
                if b != 255: break
        m += 4
        s = len(dst) - off
        if off >= m: dst += dst[s:s+m]
        else:
            for k in range(m): dst.append(dst[s+k])
        if len(dst) >= out_len: break
    return bytes(dst[:out_len])

class Erofs:
    def __init__(s, path):
        s.f = open(path, 'rb'); sb = s.rd(1024, 128)
        assert struct.unpack_from('<I', sb, 0)[0] == 0xE0F5E1E2
        s.bb = sb[0x0C]; s.bs = 1 << s.bb
        s.root = struct.unpack_from('<H', sb, 0x0E)[0]
        s.meta = struct.unpack_from('<I', sb, 0x28)[0]
        s.incompat = struct.unpack_from('<I', sb, 0x50)[0]
    def rd(s, off, n): s.f.seek(off); return s.f.read(n)
    def inode(s, nid):
        off = s.meta * s.bs + nid * 32
        h = s.rd(off, 64)
        fmt, xic, mode = struct.unpack_from('<HHH', h, 0)
        ext = fmt & 1; lay = (fmt >> 1) & 7
        if ext:
            size = struct.unpack_from('<Q', h, 8)[0]; iu = struct.unpack_from('<I', h, 16)[0]; isz = 64
        else:
            size = struct.unpack_from('<I', h, 8)[0]; iu = struct.unpack_from('<I', h, 16)[0]; isz = 32
        xs = 0 if xic == 0 else 12 + (xic - 1) * 4
        return dict(nid=nid, off=off, mode=mode, lay=lay, size=size, iu=iu, isz=isz, xs=xs)
    def data(s, ino):
        lay, size = ino['lay'], ino['size']
        if lay in (0, 2):
            nb = (size // s.bs) if lay == 2 else -(-size // s.bs)
            d = s.rd(ino['iu'] * s.bs, nb * s.bs)
            if lay == 2 and len(d) < size:
                d += s.rd(ino['off'] + ino['isz'] + ino['xs'], size - len(d))
            return d[:size]
        if lay in (1, 3): return s.zdata(ino)
        raise NotImplementedError('layout %d' % lay)
    def zmap(s, ino):
        """按内核 zmap.c 逐 lcn 解码 -> [(type, clusterofs, pblk_or_delta0)]; type 0=PLAIN 1=HEAD1 2=NONHEAD 3=HEAD2"""
        base = (ino['off'] + ino['isz'] + ino['xs'] + 7) & ~7
        mh = s.rd(base, 8)
        idata, adv = struct.unpack_from('<HH', mh, 2)
        algo = mh[6]; clb = mh[7] & 7
        lcb = s.bb + clb; assert lcb == s.bb, 'lclusterbits'
        assert not (adv & 0x2), 'big pcluster unsupported'
        s.last_adv = adv; s.last_idata = idata
        nl = -(-ino['size'] // s.bs)
        recs = []
        if ino['lay'] == 1:
            raw = s.rd(base + 8, nl * 8)
            for i in range(nl):
                a_, clo, u = struct.unpack_from('<HHI', raw, i * 8)
                recs.append((a_ & 3, clo, u))
            return recs, algo, base + 8 + nl * 8
        ebase = base + 8
        c4 = (32 - ebase % 32) // 4
        if c4 == 8: c4 = 0
        c2 = ((nl - c4) // 16) * 16 if ((adv & 1) and c4 < nl) else 0
        cache = {}
        def pack(pos, sh):
            vcnt = 2 if sh == 2 else 16; psz = vcnt << sh
            pb = pos - (pos - ebase) % psz if False else pos - ((pos) % psz)
            if pb not in cache:
                raw = s.rd(pb, psz); eb = (psz - 4) * 8 // vcnt
                val = int.from_bytes(raw[:psz], 'little')
                ents = [((val >> (eb * k)) & ((1 << eb) - 1)) for k in range(vcnt)]
                cache[pb] = ([((v >> 12) & 3, v & 0xFFF) for v in ents], struct.unpack_from('<I', raw, psz - 4)[0])
            return cache[pb], (pos - pb) >> sh, vcnt
        for lcn in range(nl):
            pos = ebase; l = lcn
            if l < c4: sh = 2
            else:
                pos += c4 * 4; l -= c4
                if l < c2: sh = 1
                else: pos += c2 * 2; l -= c2; sh = 2
            pos += l << sh
            (ents, fld), i, vcnt = pack(pos, sh)
            t, lo = ents[i]
            if t == 2:
                recs.append((2, s.bs, lo)); continue
            nblk = 1; j = i
            while j > 0:
                j -= 1; tt, ll = ents[j]
                if tt == 2: j -= ll
                if j >= 0: nblk += 1
            recs.append((t, lo, fld + nblk))
        end = ebase + c4 * 4 + c2 * 2 + (nl - c4 - c2) * 4
        return recs, algo, end
    def zdata(s, ino):
        recs, algo, iend = s.zmap(ino)
        size = ino['size']; bs = s.bs
        heads = [(lcn * bs + clo, t, u) for lcn, (t, clo, u) in enumerate(recs) if t != 2]
        out = bytearray(size)
        for k, (ls_, t, blk) in enumerate(heads):
            le = heads[k + 1][0] if k + 1 < len(heads) else size
            ol = le - ls_
            if ol <= 0: continue
            if (s.last_adv & 0x8) and k + 1 == len(heads):  # ztailpacking 内联尾簇
                raw = s.rd((iend + 31) & ~31 if False else iend, s.last_idata)
            else:
                raw = s.rd(blk * bs, bs)
            if t == 0:
                out[ls_:le] = raw[:ol]
            else:
                src = raw.lstrip(b'\x00') if (s.incompat & 1) else raw
                d = lz4_block(src, ol)
                out[ls_:ls_ + len(d)] = d
        return bytes(out)
    def ls(s, nid=None, path=''):
        ino = s.inode(s.root if nid is None else nid)
        d = s.data(ino)
        for bo in range(0, len(d), s.bs):
            blk = d[bo:bo + s.bs]
            n0 = struct.unpack_from('<H', blk, 8)[0] // 12
            ents = [struct.unpack_from('<QHBB', blk, i * 12) for i in range(n0)]
            for i, (cnid, no, ft, _) in enumerate(ents):
                ne = ents[i + 1][1] if i + 1 < n0 else len(blk)
                name = blk[no:ne].split(b'\x00')[0].decode()
                if name in ('.', '..'): continue
                p = path + '/' + name
                yield p, cnid, ft
                if ft == 2: yield from s.ls(cnid, p)

if __name__ == '__main__':
    e = Erofs(sys.argv[1]); cmd = sys.argv[2]
    if cmd == 'ls':
        pat = sys.argv[3] if len(sys.argv) > 3 else '*'
        for p, nid, ft in e.ls():
            if fnmatch.fnmatch(p, pat):
                ino = e.inode(nid); print(ino['lay'], ino['size'], p)
    elif cmd == 'x':
        od = sys.argv[3]; pat = sys.argv[4] if len(sys.argv) > 4 else '*'
        for p, nid, ft in e.ls():
            if ft == 1 and fnmatch.fnmatch(p, pat):
                d = e.data(e.inode(nid)); fp = os.path.join(od, p.lstrip('/'))
                os.makedirs(os.path.dirname(fp), exist_ok=True)
                open(fp, 'wb').write(d); print(len(d), p)
