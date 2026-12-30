from pathlib import Path
import subprocess,re,os
S=Path(os.environ['K'])/'stage3'
for name in ['pdx-PdxFpF1Probe.o','pdx-PdxFpUserClient.o','PdxFpUserClient.late.o','pdx-AdspProbe.o','pdx-NativeUfs.o']:
 f=S/'display'/name
 if not f.exists(): f=next(S.rglob('*NativeUfs*.o'))
 text=subprocess.check_output(['llvm-objdump-21','--macho','-d',str(f)],text=True)
 sizes={}
 for l in text.splitlines():
  if l.endswith(':'): sym=l[:-1]; sizes[sym]=0
  m=re.search(r'\[sp, #-(0x[0-9a-f]+|[0-9]+)\]!|\bsub\s+sp, sp, #(0x[0-9a-f]+|[0-9]+)',l)
  if m:sizes[sym]+=int(m[1] or m[2],0)*(4096 if 'lsl #12' in l else 1)
 peak=max(sizes,key=sizes.get)
 print(f.name,sizes[peak],peak[:85])
 assert 0<sizes[peak]<=3072
