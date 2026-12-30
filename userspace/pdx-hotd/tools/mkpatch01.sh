#!/bin/bash
# Makes patches/01 against kernel-heal8-perf and tries it on copies of the files it touches from three read-only trees.
set -e
S=${PDX_RUNS_DIR}/nm-hotd28-gsc2-offline; B=${PDX_WORK_ROOT}/nm-hotd28-gsc2-offline/p01; R=${PDX_WORK_ROOT}; F="build-clean-stage3-kernel.py stage3_usb_builder.py"
rm -rf $B; mkdir -p $B/a/sysfix $B/b/sysfix; cd $B
for d in a b; do cp $(printf "$R/kernel-heal8-perf/%s " $F) $d/; done
cp $S/kernel/{PdxHotCdh.c,PdxHotCdhCore.h,pdx_hotload.py} b/sysfix/
python3 - <<'P'
def e(p,a,b):
    t=open(p,newline='').read(); assert t.count(a)==1 and '\r' not in t,p; open(p,'w',newline='').write(t.replace(a,b))
e('b/build-clean-stage3-kernel.py',"    new_files.append(str(clock_obj))\n","""    new_files.append(str(clock_obj))
    from sysfix import pdx_hotload  # PDX_DEV_HOTLOAD, default 0: does nothing
    pdx_hotload.link(new_files, out, XNU_OBJ, load_obj_record, build_cmd_from_record, run_cmd,
                     load_module('p69_codesign_hot', PDX_PUBLIC / 'ci/platform069/codesign.py').inspect)
""")
e('b/stage3_usb_builder.py',"    daemon_probe_c = generate_pdx_usb_daemon_probe_c(out_dir / 'PdxUsbDaemonProbe.c')\n","""    daemon_probe_c = generate_pdx_usb_daemon_probe_c(out_dir / 'PdxUsbDaemonProbe.c')
    from sysfix import pdx_hotload
    pdx_hotload.add_usb_command(daemon_probe_c)
""")
P
diff -Naur --label a --label b a b | head -0 || true
(for f in $F sysfix/PdxHotCdh.c sysfix/PdxHotCdhCore.h sysfix/pdx_hotload.py; do o=a/$f; [ -f $o ] || o=/dev/null; diff -u --label $([ $o = /dev/null ] && echo /dev/null || echo a/$f) --label b/$f $o b/$f || true; done) > $S/patches/01-kernel-dev-hotload.patch
for k in kernel-idle-g kernel-daily48-f1 kernel-heal8-perf; do
  mkdir -p $k/sysfix; cp $(printf "$R/$k/%s " $F) $k/; for f in $F; do cp $k/$f $k/$f.0; done
  patch -d $k -p1 --fuzz=0 --no-backup-if-mismatch < $S/patches/01-kernel-dev-hotload.patch | sed "s/^/$k: /"; (cd $k; for f in $F; do python3 -c "import ast,sys;ast.parse(open('$f').read())"; done; ! ls *.rej *.orig 2>/dev/null)
  patch -d $k -p1 -R --no-backup-if-mismatch < $S/patches/01-kernel-dev-hotload.patch >/dev/null; for f in $F; do cmp $k/$f $k/$f.0; done; [ -z "$(ls $k/sysfix 2>/dev/null)" ]; echo "$k: apply without fuzz, syntax, exact reverse PASS"
done
# The HOTCDH insertion works on the port 27027 source that each tree really generates; with 0 that source is untouched.
for k in kernel-idle-g kernel-daily48-f1 kernel-heal8-perf; do
  (cd $B; rm -rf g; cp -r $k g; cp --update=none $R/$k/*.py $R/$k/*.h $R/$k/*.inc g/; patch -s -d g -p1 --no-backup-if-mismatch < $S/patches/01-kernel-dev-hotload.patch; cd g; python3 -B - $k <<'P'
import os,sys; from pathlib import Path; sys.path.insert(0,'.')
import stage3_usb_builder as b; from sysfix import pdx_hotload as h
p=Path('gen.c'); b.generate_pdx_usb_daemon_probe_c(p); a=p.read_bytes(); os.environ['PDX_DEV_HOTLOAD']='0'; h.add_usb_command(p); assert p.read_bytes()==a
os.environ['PDX_DEV_HOTLOAD']='1'; h.add_usb_command(p); t=p.read_text(); assert t.count('HOTCDH')==1 and t.count('pdx_hot_ctl(')==2
src=Path('${PDX_CLEAN_ROOT}/src/UniXNU/out/pdx234/ios-27.0.1-24A446-iphone14/pdx234_native27_probe/tree/.cache/xnu-work/bsd/kern/kern_trustcache.c').read_text(); assert src.count('\tret = xnu_query_trust_cache(query_type, cdhash, query_token);\n')==1
print(sys.argv[1]+': generated 27027 source: 0 = unchanged, 1 = HOTCDH added once PASS')
P
)
done
