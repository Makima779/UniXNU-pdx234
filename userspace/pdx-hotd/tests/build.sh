#!/bin/bash
# Linux builds: service x3 sanitizer settings, stand-in frameworks, RUN stub
set -euo pipefail
W=${PDX_WORK_ROOT}/nm-heal8-perf-hotd32; S=${PDX_RUNS_DIR}/nm-heal8-perf-hotd28/hotd32; mkdir -p $W/bin; cd $W
C="clang-21 -Wall -Wextra -Werror"; rm -rf src; cp -r $S/device src; sed -i s#nm-hotd28-gsc2-offline#nm-heal8-perf-hotd32#g src/pdx-hotd.c  # LAB_BASE 只用于测试版
T="$W/src/pdx-hotd.c -DPDX_FIXTURE -pthread -lz -lcrypto"
$C -O2 $T -o bin/hotd-O2 & a=$!
$C -O1 -g -fsanitize=address,undefined,leak -fno-sanitize-recover=undefined $T -o bin/hotd-asan & b=$!
$C -O1 -g -fsanitize=thread $T -o bin/hotd-tsan & c=$!
$C -O2 -shared -fPIC $S/tests/fake_fw.c -lz -o bin/fake_fw.so & d=$!
$C -O2 $S/tests/stub.c -o bin/stub & e=$!
for p in $a $b $c $d $e; do wait $p; done
echo built
