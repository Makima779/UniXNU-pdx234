#!/bin/bash
# usage: ro_hash.sh <out> ; parallel SHA-256 of every read-only input
set -u
R=${PDX_HOME}
{ for f in $R/runs/nm-daily-g/src/hotd/device $R/runs/nm-daily-g/tools/hotd_build.sh $R/runs/nm-vpu-v2/hotd/device $R/runs/nm-vpu-v2/hotd/host/hot.py $R/runs/nm-hotd-syslog-offline $R/runs/nm-screen-gsc2-offline $R/bin/shot.py $R/bin/run_cycle_brief.py $R/bin/build_and_pack.sh \
 ${PDX_WORK_ROOT}/kernel-idle-g ${PDX_WORK_ROOT}/kernel-daily48-f1 ${PDX_WORK_ROOT}/kernel-heal8-perf ${PDX_CLEAN_ROOT}; do find "$f" -type f -print0; done; } \
 | nice ionice -c3 xargs -0 -P 4 -n 200 sha256sum | sort -k2 > "$1"
wc -l "$1"; sha256sum "$1"
