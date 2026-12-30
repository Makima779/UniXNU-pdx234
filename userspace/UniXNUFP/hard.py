import os, re, json, hashlib, subprocess, zlib
from pathlib import Path
import verify_f3a_pack_gates as v
K,W,C,D=[Path(os.environ[x]) for x in ('K','W','C','D')]
S=K/'stage3'
img=next(C.glob('boot*.img'))
fat=K/'c6r2/check.fat'
v.extract_fat_from_boot_img(img,fat)
def get(ext): return v.mtype_fat(fat,'EFI/UniXNU/Payloads/kernel.macho'+ext)
raw=get('.trustcache')
mods=v.split_trust_modules(raw,'FAT')
assert len(mods)==14 and raw==(S/'owner-trust.bundle').read_bytes()
assert mods[1:]==v.split_trust_modules((D/'runs/nm-r83/c3/owner-trust.bundle').read_bytes(),'R83')
h=v.parse_trust_bundle_hashes(raw,'FAT')
kernel=get('')
assert kernel==(S/'kernel.macho').read_bytes()
assert hashlib.sha256(get(".gpuaddon")).hexdigest()=="f01e67661455c5670c9c29a63e4b6e09901c833aa9fdf211a0a7a7014389a8c7"
assert len(get('.adt'))==14492
metal=bytes.fromhex('7c8f2ff77a8500938c2ec7ea0f6d92950aa4b0f5')
print('has_R83_NativeMetal ==',metal in h,metal.hex())
assert metal in h
for name in ['UniXNUFP.dylib','libBKDM1.dylib','UniXNULayout.dylib']:
 f=S/name
 cd=v.macho_cdhash(f)
 print(name,cd.hex(),cd in h)
 assert cd in h and v.blob_embedded(kernel,f.read_bytes(),zlib.compress(f.read_bytes(),9))
 if 'Layout' in name:
  assert cd in v.parse_trust_bundle_hashes((D/'baselines/nm-r81-b1/owner-trust.bundle').read_bytes(),'R79 inherited')
  assert f.read_bytes()==(W/'kernel/stage3'/name).read_bytes()
 else: assert f.read_bytes()==(K/'c6r2/out'/name).read_bytes()
fat.unlink()
exec((C/'src/stack.py').read_text())
print('C6R2_HARD_GATES_PASS',hashlib.sha256(img.read_bytes()).hexdigest())
