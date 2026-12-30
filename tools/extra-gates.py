from pathlib import Path as P
import json, hashlib,sys,tempfile,zlib,subprocess,shutil,re
w=P('${PDX_REPO_ROOT}');k=w/'kernel';s=k/'stage3'
sys.path[:0]=[str(w/'tools'),str(k/'source/ci/platform069')]
import pack_and_verify as pv,launchd_cache as lc
sha=lambda b:hashlib.sha256(b).hexdigest()
def check(b,name):
 if not b:raise SystemExit('FAILED '+name)
 print('PASS',name)
img=P('boot-pdx234-16k-persist2-b4r8.img').resolve()
f=json.loads(P('logs/final-gates-b4r8.json').read_text())
v=json.JSONDecoder().raw_decode(P('logs/verify-img-b4r8.txt').read_text().split('\n',1)[1].lstrip())[0]
check(all(f[h]==v[h] for h in v if h!='verify_img') and P(v['verify_img'])==img and sha(img.read_bytes())==v['image_sha256'] and img.stat().st_size<=98304*1024,'FAT / package / image SHA & size '+str(img.stat().st_size))
g=json.loads(P('logs/gate-16k-b4r8.json').read_text())
check(g['PASS'] and not g['boot_watchdog_has_cs_lazy'] and g['granule_16k_audit']['page_size_mode_file']=='1' and g['expected_persist']==2,'persist=2 mode=1 no 4K cs-lazy')
cc=P('${PDX_WORK_ROOT}/xnu-16k-base/build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/compile_commands.json')
data=cc.read_bytes()
check(b'XNU_ARM64_16K_PAGES=1' in data,'XNU_ARM64_16K_PAGES=1 in XNU compilation database')
symbols=subprocess.check_output(['llvm-nm',s/'mach.development.bcm2837.stage3'])
check(b'cs_native4k_' not in symbols,'zero cs_native4k_* symbols')
fd=P('../nm-16k-stage12-v2-offline/SILICIUM_UEFI-16k.fd')
with tempfile.TemporaryDirectory() as td:
 fat=P(td)/'fat'
 pv.extract_fat(img,fat,uefi_fd=fd)
 print('PASS 16K FD combo independently relinked',sha(fd.read_bytes()))
 def read(p):return pv.run_cmd('mtype','-i',fat,'::/EFI/UniXNU/'+p)
 ker=read('Payloads/kernel.macho')
 trust=read('Payloads/kernel.macho.trustcache')
 check(sha(ker)==f['kernel_sha256'] and sha(trust)==f['trust_sha256'],'FAT kernel and trust')
 check(sha(read('unixnu.toml'))=='c11a8997606d7c3a4f05f05d7c09d99ccfd6a30296b42c7cb23e21510d140c6c','daily')
 trusted=pv.trust_hashes_bytes(trust,'FAT')
 check(set(v['embedded_dylib_cdhashes_trusted'])=={p.name for p in s.glob('*.dylib')},'all stage3/*.dylib')
 check(b'preSub=%x@%u' in ker and b'isdrTry=%u isdrErr=%u:%x/%x' in ker,'r8 GA5 formats embedded')
 for n in ('stage3_xpc_launchd','stage3_xpc_launchd_sig'):
  check((s/('src/'+n+'.bin')).read_bytes() in ker,n+' embedded')
 raw=zlib.decompress((s/'src/stage3_xpc_launchd.bin').read_bytes())
 sig=zlib.decompress((s/'src/stage3_xpc_launchd_sig.bin').read_bytes())
 check(lc.build_detached_signature(raw,(s/'launchd.orig.plist.sig').read_bytes())==sig,'generated launchd signature matches original template + actual plist')
 cd=lc.inspect_detached_signature(raw,sig,'launchd-'+hashlib.sha1(raw).hexdigest())['cdhash']
 check(bytes.fromhex(cd) in trusted,'actual launchd signature trusted '+cd)
 cam=P('../nm-heal8-offline/userland/UniXNUCam.dylib').read_bytes()
 check((cam in ker or zlib.compress(cam,9) in ker) and pv.cdhash_bytes(cam,'cam') in trusted,'UniXNUCam.dylib embedded + trusted')
