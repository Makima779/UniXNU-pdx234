from pathlib import Path
import sys,struct,capstone,bisect
d=Path(__file__).resolve().parent.parent
exec(Path('runs/nm-r72/c37prep/inspect_sc.py').read_text(encoding='utf-8-sig').split("if __name__")[0].replace("${PDX_HOME}/workspace",d.as_posix()))
m=capstone.Cs(capstone.CS_ARCH_ARM64,capstone.CS_MODE_ARM)
sym,sec=get('libCommCenterMCommandDrivers.dylib')
keys=sorted(sym)
for pair in sys.argv[1:]:
 a,n=(int(x,16) for x in pair.split(','))
 if a<0x3000000:
  b=(d/'nm-r72-m7/CommCenter62').read_bytes()[a:a+n]
 else:
  b=read(a,n);k=keys[bisect.bisect_right(keys,a)-1]
  print(hex(k),sym[k][:165])
 for j in m.disasm(b,a):
  print('%x %s %s %s'%(j.address,j.mnemonic,j.op_str,sym.get(j.address,'')[:145]))
