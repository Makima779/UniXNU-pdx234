# 24A446 local restore archive. Stage only the immutable boot subset; no access to hardware.
import os
from pathlib import Path
import hashlib, io, zlib, zipfile
def prepare(out):
    ipsw = Path(os.environ.get('PDX_IPSW', 'inputs/ipsw/iPhone14,7_27.0.1_24A446_Restore.ipsw'))
    with zipfile.ZipFile(ipsw) as z:
        buf = z.read('Firmware/Mav22-6.00.01.Release.bbfw')
    digest = hashlib.sha256(buf).hexdigest()
    if digest != '675263341839333389b25547c7f1129ccd685cf684df36b75fc67bc0af5ebfcb':
        raise ValueError('Unexpected Mav22 archive')
    names = ('Info.plist','sbl1.mbn','xbl_cfg.elf','xbl_support.elf','aop.mbn','sec.elf',
             'multi_image_qti.mbn','apps.mbn','hyp.mbn','multi_image.mbn','apdp.mbn',
             'acdb.mbn','devcfg.mbn','tz.mbn','uefi.elf','restoresbl1.mbn','qdsp6sw.mbn','bbcfg.mbn')
    payload = bytearray()
    rows = []
    with zipfile.ZipFile(io.BytesIO(buf)) as fw:
        for name in names:
            raw = fw.read(name)
            # c72 metadata-only projection. A read past the original headers must
            # return EOF. Never extend, synthesize missing bytes, or send to MPSS.
            if name == 'qdsp6sw.mbn':
                import struct
                ph,sh,ents,n,sz,m = struct.unpack_from('<IIxxxxxxHHHH',raw,28)
                if (raw[:6],ph,sh,ents,n,sz,m,len(raw)) != (b'\x7fELF\x01\x01',52,0,32,32,40,0,108550664):
                    raise ValueError('unexpected ELF program table')
                first = min(struct.unpack_from('<I',raw,ph+i*ents+4)[0] for i in range(n)
                            if struct.unpack_from('<I',raw,ph+i*ents)[0] == 1)
                if first != 8192 or ph+n*ents>first: raise ValueError('unexpected payload offset')
                raw = raw[:first]
            if name == 'bbcfg.mbn':
                if raw[:4] != b'\x00GFC' or len(raw)!=70704822: raise ValueError('unexpected MI header')
                raw = raw[:40]
            data = zlib.compress(raw,9)
            if not raw or zlib.decompress(data) != raw:
                raise ValueError(name)
            rows.append('        {"%s", %d, %d, %d},' % (name,len(payload),len(data),len(raw)))
            payload.extend(data)
    if len(payload) > 8*1024*1024:
        raise ValueError('Mav22 stage budget exceeded')
    path = out/'stage3_mav22_boot.z'
    if not path.exists() or path.read_bytes()!=payload:
        path.write_bytes(payload)
    print('c72 Mav22 boot subset + headers',len(payload),'bytes',len(rows),'files',hashlib.sha256(payload).hexdigest())
    return '\n'.join(rows), '\n.p2align 3\n.globl _pdx_mav22_boot_z\n_pdx_mav22_boot_z:\n.incbin "%s"\n' % path
