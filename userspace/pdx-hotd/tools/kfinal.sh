set -e
S=${PDX_RUNS_DIR}/nm-hotd28-gsc2-offline; W=${PDX_WORK_ROOT}/nm-hotd28-gsc2-offline; K=$W/work-kernel
cp $S/kernel/{PdxHotCdh.c,PdxHotCdhCore.h,pdx_hotload.py} $K/sysfix/; cp $S/tools/kbuild.sh $W/kbuild.sh
cp ${PDX_WORK_ROOT}/kernel-heal8-perf/pdxvpu/bin/pdx-hotd $K/pdxvpu/bin/pdx-hotd; bash $W/kbuild.sh on 1
cp $S/device/pdx-hotd $K/pdxvpu/bin/pdx-hotd; bash $W/kbuild.sh onv3 1; cp $K/stage3/owner-trust.bundle $W/kbuild/onv3.trust
grep -n "hotd\|PDX_DEV_HOTLOAD" $W/kbuild/onv3.log
