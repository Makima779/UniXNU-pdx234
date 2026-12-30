from pathlib import Path
import struct, runpy, sys, subprocess as sp, json, hashlib, tempfile
R=Path('${PDX_RUNS_DIR}/nm-16k-stage12-v2-offline')
W=Path('${PDX_REPO_ROOT}')
tag=sys.argv[1]
d=W/f'kernel/.h8p/dual-16k-cand{tag}/stage/EFI/UniXNU/Payloads'
k=d/'kernel.macho'
a=runpy.run_path(str(W/'kernel/source/scripts/ci/install-d27-entry-probe.py'))
sy=a['native_symbols'](k)
sy={name:addr for addr,name in sy.items()}
layout=json.loads((R/f'logs/gate-16k-cand{tag}.json').read_text())['prelink_segment_layout']['__TEXT_EXEC']
delta=int(layout['new'],16)-int(layout['old'],16)
for line in (R/f'logs/syms-{tag}.txt').read_text().splitlines():
 addr,_,name=line.split(); target=int(addr,16)+delta
 assert sy.get(name,target)==target
 sy[name]=target
b=k.read_bytes()
print('kernel',hashlib.sha256(b).hexdigest())
seg=[struct.unpack_from('<QQQQ',b,i+24) for t,i,n in a['commands'](b) if t==25 and struct.unpack_from('<Q',b,i+32)[0]]
v=min(x[0] for x in seg);end=max(x+y for x,y,_,_ in seg)
def off(addr):
 return next(o+addr-x for x,y,o,n in seg if x<=addr<x+n)
for name in ['_arm_init','_boot_reset_arm','_boot_reset_prepare_panic','_boot_reset_panic_fastboot','_bootstrap_pagetables','_start_first_cpu']:
 print(name,hex(sy.get(name,0)))
P=16384;L=1<<25;D=0x980000000;M=0x130000000
p=D+v%L
assert v==0xfffffff007004000 and p==0x981004000
assert p+M<=D+0x180000000 and not (p+M)%P
assert v%L==p%L and v%(1<<21)==p%(1<<21)
print('old bias',hex(v%L-(D+v%(1<<21))%L),'new',v%L-p%L,'end',hex(p+M),'arm_init PA',hex(p+sy['_arm_init']-v))
assert M//L==152
pages=2+sum(((x+M-1)>>36)-(x>>36)+1 for x in (v,p))
assert pages<=6<=8
print('tables',pages*P,'conservative',6*P,'budget',8*P)
def rnd(x):return (x+P-1)&-P
at=rnd(p+end-v)
assert b'PackedRAMDisk' in (d/'kernel.macho.adt').read_bytes()
for name,n in [('Args',P),('Tree','kernel.macho.adt'),('Ramdisk','scratch-data.img'),('TrustCache','kernel.macho.trustcache'),('Addon','kernel.macho.gpuaddon'),('Policy','kernel.macho.vroot')]:
 assert at%P==0
 size=n if type(n)==int else (d/n).stat().st_size
 print(name,hex(at),size)
 at=rnd(at+size)
assert at-p<=M-L
print('used',hex(at-p),'limit',hex(M-L))
j=json.loads((R/f'logs/panic-{tag}.json').read_text())
lo=int(j['caves']['1'],16);hi=int(j['panic_cave_end'],16)
def dis(addr,size,label):
 with tempfile.TemporaryDirectory() as td:
  z=Path(td)/'raw'
  z.write_bytes(b[off(addr):off(addr)+size])
  sp.run(['llvm-objcopy','-I','binary','-O','elf64-littleaarch64','-B','aarch64',str(z),str(z)+'.o'],check=True)
  s=sp.check_output(['llvm-objdump','-D','-j','.data','--adjust-vma='+hex(addr),str(z)+'.o'],text=True)
  (R/f'logs/{label}-{tag}.asm').write_text(s)
  return s
for h in j['panic_hooks']:
 addr=int(h['hook'],16);ins=struct.unpack_from('<I',b,off(addr))[0]
 dest=addr+(((ins&0x3ffffff)^0x2000000)-0x2000000)*4
 print(h['symbol'],'branch',hex(dest))
 assert lo<=dest<hi
s=dis(lo,hi-lo,'panic')
print('target',hex(sy['_boot_reset_panic_fastboot']))
dis(sy['_start_first_cpu'],2048,'start')
import re
start=(R/f'logs/start-{tag}.asm').read_text()
assert start.count('=0x20000\n')==2 and start.count('#0x2000000 ')==2
assert 'SCTLR_EL1' in s and 'CNTFRQ_EL0' in s and 'CNTPCT_EL0' in s and '=25\n' in s
hi30=re.search(r'adrp\s+x30, (0x[\da-f]+)',start)
lo30=re.search(r'add\s+x30, x30, #(0x[\da-f]+)',start)
assert int(hi30[1],16)+int(lo30[1],16)==sy['_arm_init']
# Reconstruct the MOVN/MOVK chain immediately preceding the indirect call.
chain=s.split('CNTFRQ_EL0')[1].split('blr\tx8')[0]
value=int(re.search(r'mov\s+x8, #(-?0x[\da-f]+)',chain)[1],16)%(1<<64)
for imm,shift in re.findall(r'movk\s+x8, #(0x[\da-f]+), lsl #(\d+)',chain):
 shift=int(shift);value=(value&~(65535<<shift))|(int(imm,16)<<shift)
assert value==sy['_boot_reset_panic_fastboot'] and 'blr\tx8' in s
assert hashlib.sha256(b).hexdigest()==json.loads((R/f'logs/final-gates-cand{tag}.json').read_text())['kernel_sha256']
print('PASS x30, SCTLR, table bounds, timer and BLR',hex(value))
