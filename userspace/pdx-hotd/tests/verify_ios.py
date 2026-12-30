"""Checks the phone binary: architecture, direct imports, signature pages and slots, entitlements (XML and DER), hash, size.
verify_ios.py <binary> <entitlements.plist> <builder's codesign.py>"""
import hashlib, importlib.util, os, plistlib, struct, subprocess as sp, sys, zlib
from pathlib import Path
p=Path(sys.argv[1]); d=p.read_bytes(); want=plistlib.loads(Path(sys.argv[2]).read_bytes()); u=lambda f,o:struct.unpack_from(f,d,o)
magic,cpu,sub,kind,n,size,flags=u('<7I',0); assert (magic,cpu,sub,kind)==(0xfeedfacf,0x100000c,0x80000002,2),hex(sub)
o=32; libs=[]; sig=None; ver=None
for _ in range(n):
    c,l=u('<2I',o)
    if c in (0xc,0x80000018,0x8000001f):x=u('<I',o+8)[0]; libs.append(d[o+x:o+l].split(b'\0')[0].decode())
    if c==0x1d:sig=u('<2I',o+8)
    if c==0x32:ver=u('<4I',o+8)
    if c==0x25:ver=(2,)+u('<2I',o+8)
    if c==0x19 and d[o+8:o+24].rstrip(b'\0')==b'__LINKEDIT':end=sum(u('<2Q',o+40))
    o+=l
assert sorted(libs)==['/usr/lib/libSystem.B.dylib','/usr/lib/libz.1.dylib'],libs
s,sl=sig; assert s+sl==len(d)==end,(s+sl,len(d),end); m,total,count=u('>3I',s); assert m==0xfade0cc0 and total<=sl
blobs={}
for i in range(count):
    t,off=u('>2I',s+12+8*i); m,l=u('>2I',s+off); assert off+l<=total; blobs[t]=d[s+off:s+off+l]
cd=blobs[0]; m,l,v,fl,ho,io,ns,nc,limit=struct.unpack_from('>9I',cd); hs,ht,_,pg=struct.unpack_from('4B',cd,36); assert m==0xfade0c02 and (hs,ht,pg)==(32,2,12) and limit==s and fl&2,(hs,ht,pg,limit,fl)
assert cd[io:].split(b'\0')[0]==b'org.unixnu.pdx-hotd'; H=lambda b:hashlib.sha256(b).digest()
assert nc==(s+4095)//4096 and all(cd[ho+32*i:ho+32*i+32]==H(d[4096*i:min(4096*i+4096,s)]) for i in range(nc))
for slot,blob in ((2,blobs.get(2)),(5,blobs[5]),(7,blobs[7])):
    if blob:assert cd[ho-32*slot:ho-32*slot+32]==H(blob),slot
assert plistlib.loads(blobs[5][8:])==want
def der(b,i):
    t=b[i]; l=b[i+1]; i+=2
    if l&128:k=l&127; l=int.from_bytes(b[i:i+k],'big'); i+=k
    return t,b[i:i+l],i+l
t,v,e=der(blobs[7],8); assert e==len(blobs[7])
t1,one,e=der(v,0); t2,items,_=der(v,e); assert (t1,one,t2)==(2,b'\1',0xb0),(t1,one,t2)
got={}; i=0
while i<len(items):
    t,pair,i=der(items,i); a,k,j=der(pair,0); b,x,_=der(pair,j); assert a==12 and b in (1,0x30)
    if b==1:got[k.decode()]=x!=b'\0'
    else:
        vs=[];q=0
        while q<len(x):w,y,q=der(x,q); assert w==12; vs.append(y.decode())
        got[k.decode()]=vs
assert got==want,(got,want)
h=H(cd)[:20].hex(); spec=importlib.util.spec_from_file_location('c',sys.argv[3]); mod=importlib.util.module_from_spec(spec); sys.modules['c']=mod; spec.loader.exec_module(mod); info=mod.inspect(p); assert info['cdhash']==h,(info['cdhash'],h)
print(f'arm64e abi {sub:#x} PASS; imports {libs}; entitlements XML = DER = plist ({len(got)}); {nc} pages and slots 2/5/7 PASS')
print(f'cdhash {h} (same as the kernel builder)\nraw {len(d)} B, zlib-9 {len(zlib.compress(d,9))} B, sha256 {hashlib.sha256(d).hexdigest()}')
