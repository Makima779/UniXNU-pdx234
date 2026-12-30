from pathlib import Path
import runpy, hashlib, subprocess as sp, json
R=Path('${PDX_RUNS_DIR}/nm-16k-stage12-v2-offline')
S=Path('${PDX_REPO_ROOT}/kernel/source/scripts')
U=Path('${PDX_CLEAN_ROOT}/out/uefi-pdx234-high')
m=runpy.run_path(str(S/'check-firmware-services.py'))
old=(U/'SILICIUM_UEFI.fd').read_bytes()
new=(R/'SILICIUM_UEFI-16k.fd').read_bytes()
before,after=map(m['volume_files'],[old,new])
g='1b64af87-8415-4b57-9b16-680d70913b9f'
c='9e21fd93-9c72-4c15-8c4b-e77f1db2d792'
assert len(old)==len(new)==0x300000 and before.keys()==after.keys()
assert {k for k in before if before[k]!=after[k]}=={g,c}
assert m['inspect_firmware'](new)['passed']
def pe(mod):return next(x for t,x in mod[g] if t==16)
assert pe(after)==(R/'DarwinBoot-16k.efi').read_bytes()
assert len(pe(before))==len(pe(after))
print('PASS inspect_firmware, modules',len(before),'PE bytes',len(pe(after)))
for k in sorted(before):
 print(k,'changed' if before[k]!=after[k] else 'identical')
dis=sp.check_output(['llvm-objdump','-d',R/'DarwinBoot-16k.efi'],text=True)
assert dis.count('#0x1ffffff\n')>=2 and dis.count('#0x3fff\n')>=7 and '=0x4000' in dis
(R/'logs/DarwinBoot.asm').write_text('\n'.join(x for x in dis.splitlines() if x.strip() and '2000:'<=x.strip()[:5]<='2300:')+'\n')
import lzma
files=runpy.run_path(str(S/'ci/retain-firmware-replace-loader.py'))['files']
def inner(image):
 at,n=next((a,n) for a,n,u in files(image) if u==c)
 data=lzma.decompress(image[at+48:at+n],format=lzma.FORMAT_ALONE)
 pos=0
 while data[pos+3]!=23:
  pos=(pos+int.from_bytes(data[pos:pos+3],'little')+3)&-4
 pos+=4
 off,length=next((a,k) for a,k,u in files(data[pos:]) if u==g)
 return image[:at],data[:pos+off],data[pos+off+length:]
assert inner(old)==inner(new)
print('PASS outer prefix and decoded volume identical outside DarwinBoot FFS')
