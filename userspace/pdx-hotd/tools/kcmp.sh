#!/bin/bash
# kcmp.sh: compares the kernel builds base (no patch), off (PDX_DEV_HOTLOAD=0) and on (=1).
cd ${PDX_WORK_ROOT}/nm-hotd28-gsc2-offline/kbuild; export PYTHONDONTWRITEBYTECODE=1
sha256sum {base,off,on,onv3}.{mach,macho}
diff base.objs <(grep -v 'obj/PdxHotCdh.o\|obj/kern_trustcache.o' off.objs) && echo "objects: base = off ($(wc -l < base.objs)); the two extra files on disk were left by the earlier ON build and are not in the link list"; cmp base.filelist off.filelist && echo "link list: base = off"
diff base.objs on.objs | grep '^[<>]' | awk '{print $1,$3}'; diff base.filelist on.filelist | grep '^[<>]'
python3 - <<'P'
import struct,sys,re,subprocess,os
def segs(p):
    d=open(p,'rb').read(); n=struct.unpack_from('<I',d,16)[0]; o=32; r={}
    for _ in range(n):
        c,l=struct.unpack_from('<2I',d,o)
        if c==0x19:
            s=d[o+8:o+24].rstrip(b'\0').decode(); r[s]=struct.unpack_from('<Q',d,o+32)[0]
            for i in range(struct.unpack_from('<I',d,o+64)[0]):
                q=o+72+80*i; r[s+','+d[q:q+16].rstrip(b'\0').decode()]=struct.unpack_from('<Q',d,q+40)[0]
        o+=l
    return r
r={k:segs(k+'.mach') for k in ('base','off','on','onv3') if os.path.exists(k+'.mach')}
for name in sorted(set().union(*r.values())):
    v=[r[k].get(name,0) for k in r]
    if len(set(v))>1 or name in ('__TEXT_EXEC','__TEXT_EXEC,__text'):print(f'{name:32}',dict(zip(r,v)),'on-base',v[2]-v[0])
# base and off after clearing the object-file times that the linker copies into N_OSO debug symbols
def plain(p):
    d=bytearray(open(p,'rb').read()); n=struct.unpack_from('<I',d,16)[0]; o=32; k=0
    for _ in range(n):
        c,l=struct.unpack_from('<2I',d,o)
        if c==2:
            s,m=struct.unpack_from('<2I',d,o+8)
            for i in range(m):
                if d[s+16*i+4]==0x66 and any(d[s+16*i+8:s+16*i+16]):d[s+16*i+8:s+16*i+16]=bytes(8); k+=1
        o+=l
    return bytes(d),k
a,b=plain('base.mach'),plain('off.mach'); print('base = off apart from N_OSO times:',a[0]==b[0],'records',a[1]); 
x,y=open('base.macho','rb').read(),open('off.macho','rb').read(); print('final kernel.macho base/off: sizes',len(x),len(y),'different bytes',sum(1 for i in range(len(x)) if x[i]!=y[i]) if len(x)==len(y) else '-')
# whole-kernel instruction counts
def text(p):
    d=open(p,'rb').read(); n=struct.unpack_from('<I',d,16)[0]; o=32; out=b''
    for _ in range(n):
        c,l=struct.unpack_from('<2I',d,o)
        if c==0x19:
            for i in range(struct.unpack_from('<I',d,o+64)[0]):
                q=o+72+80*i
                if d[q:q+16].rstrip(b'\0')==b'__text' and b'EXEC' in d[q+16:q+32]:a,s,f=struct.unpack_from('<QQI',d,q+32); out+=d[f:f+s]
        o+=l
    return out
import array
for k in r:
    w=array.array('I',text(k+'.mach')); brk=sum(x==0xd437ffc0 for x in w)
    # FP/SIMD: data processing (op0 x111) and loads/stores with V=1
    fp=sum(((x>>25)&7)==7 or (((x>>25)&5)==4 and (x>>26)&1) for x in w); print(k,'words',len(w),'brk #0xbffe',brk,'FP/SIMD words',fp)
P
N=/usr/lib/llvm-21/bin
for o in PdxHotCdh kern_trustcache; do [ -f $o.o ] && { echo "== $o.o"; $N/llvm-nm $o.o | grep -i "div\|multi3\|modti" ; $N/llvm-objdump -d --no-show-raw-insn --mattr=+all $o.o > $o.dis; echo "brk 0xbffe: $(grep -c 'brk.*#0xbffe' $o.dis) fp regs: $(grep -cE '[^a-z0-9_][qdsv][0-9]+(\.|,|$)' $o.dis)"; sort -t$'\t' -k2 -nr $o.su | head -4; }; done
for k in base off on onv3; do [ -f $k.log ] && echo "$k: undef $(grep -ci 'undefined symbol' $k.log), $(grep -iE 'unresolved|strict' $k.log | tail -2 | tr '\n' ' ' | cut -c1-300)"; done; $N/llvm-nm -u on.mach | head -3; $N/llvm-nm on.mach | grep -E "udivti3|umodti3|divti3|pdx_hot"; $N/llvm-nm base.mach | grep -cE "udivti3|umodti3|divti3"
python3 - <<'P'
import hashlib,re; t=open('onv3.trust','rb').read(); h=re.search(r'hotd|anchor ([0-9a-f]{40})',open('onv3.log').read()); a=re.search(r'anchor ([0-9a-f]{40})',open('onv3.log').read())[1]
print('embedded v3 anchor',a,'in owner-trust.bundle:',bytes.fromhex(a) in t)
P
grep -h "hotd [0-9]" on.log onv3.log
