#!/bin/bash
# kbuild.sh <label> [PDX_DEV_HOTLOAD value]: one kernel build of the private copy with the switches of nm-heal8-perf c1.
set -e
B=${PDX_WORK_ROOT}/nm-hotd28-gsc2-offline; K=$B/work-kernel; O=$B/kbuild; mkdir -p $O; cd $K
export PDX_DEV_DIAG=0 PDX_UFS_RECOVERY=1 PDX_PERSIST=2 PDX_FREEZER=1 PDX_DASD_GUARD_READY=0 PDX_F3B=1 PDX_F3B_HW_KEYS=1 PDX_F3B_AUTO_SECRET=1 PDX_FP_AUTO_LOAD=1 PDX_RESET=0 PDX_RESET_GENERATION=0 PDX_VPU_FASTWAKE=1 PDX_L3_DYNAMIC=1 PDX_UC6_TRIM_SB_CAM=1 PDX_DPU4_DEFAULT_UBWC=1 PDX_FP_ENROLL_ONDEMAND_HAT=0
export PDX_CAM_DYLIB=${PDX_RUNS_DIR}/nm-heal8-offline/userland/UniXNUCam.dylib PYTHONDONTWRITEBYTECODE=1
[ -z "$2" ] || export PDX_DEV_HOTLOAD=$2
s=$(date +%s); rc=0
python3 -B build-clean-stage3-kernel.py --out $K/stage3 --owner-trust ${PDX_RUNS_DIR}/nm-idle-g/base/owner-trust.bundle > $O/$1.log 2>&1 || rc=$?
echo "$1 rc=$rc $(($(date +%s)-s)) s"; [ $rc = 0 ] || { tail -30 $O/$1.log | cut -c1-600; exit 1; }
cp stage3/mach.development.bcm2837.stage3 $O/$1.mach; cp stage3/kernel.macho $O/$1.macho; cp stage3/link.filelist $O/$1.filelist; cp stage3/link.command.json $O/$1.link.json
[ ! -f stage3/obj/PdxHotCdh.o ] || cp stage3/obj/PdxHotCdh.* stage3/obj/kern_trustcache.* $O/ 2>/dev/null || true
python3 - $K $O/$1.objs <<'P'
import hashlib,sys,pathlib
k=pathlib.Path(sys.argv[1])
open(sys.argv[2],'w').write(''.join(f'{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(k)}\n' for p in sorted((k/'stage3/obj').rglob('*.o'))))
P
sha256sum $O/$1.mach $O/$1.macho
