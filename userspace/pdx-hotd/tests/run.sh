#!/bin/bash
# run.sh: full Linux regression on private loopback ports. Builds O2, ASan+UBSan+LSan and TSan, then runs the parts side by side.
# run.sh new|app|old|e2e|control   (parts of one or two minutes; no argument runs all; ONLY=system adds one group first)
S=${PDX_RUNS_DIR}/nm-heal8-perf-hotd28/hotd32; cd ${PDX_WORK_ROOT}/nm-heal8-perf-hotd32; mkdir -p out legacy labs; export PYTHONDONTWRITEBYTECODE=1
rm -f out/failed; bash $S/tests/build.sh || exit 1
job() { n=$1; shift; timeout 280 "$@" > out/$n.txt 2>&1; r=$?; cp out/$n.txt $S/logs/linux/$n.txt; [ $r = 0 ] || echo $n >> out/failed; echo "rc=$r $n: $(tail -1 out/$n.txt | cut -c1-200)"; }
mkdir -p $S/logs/linux; P="python3 -u"; K="O2 asan tsan"
[ -z "$ONLY" ] || { for k in $K; do job v3-$k-$ONLY $P $S/tests/test_v3.py $k $ONLY & done; wait; }
for part in ${@:-new app old e2e control}; do case $part in
 new) for g in "wire runs system hot" "screen files" "crowd idle" late; do for k in $K; do for x in $g; do job v3-$k-$x $P $S/tests/test_v3.py $k $x & done; done; wait; done;;
 app) for k in $K; do job mux-$k $P $S/tests/test_mux.py $k & done; wait; for k in $K; do job screen28-$k $P $S/tests/test_screen28.py $k & done; wait; for k in $K; do job cli-$k $P $S/tests/test_cli.py $k & done; wait;;
 old) for s in idle app_tests regress; do for k in $K; do job old-$s-$k env N=40 bash $S/tests/legacy.sh $k:$s & done; wait; done;;
 e2e) for k in $K; do job old-e2e-$k env N=40 bash $S/tests/legacy.sh $k:e2e; done;; # one at a time: it measures disk commit times
 control) job planted $P $S/tests/planted.py & job kernel-table bash $S/tests/hotcdh.sh & wait;;
esac; done
[ ! -e out/failed ] && echo ALL PASS || { echo FAILED: $(cat out/failed); exit 1; }
