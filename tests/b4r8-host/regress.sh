set -eu
cd ${PDX_RUNS_DIR}/nm-16k-b4-gpu-bb-fix
export ASAN_OPTIONS=detect_leaks=1
ulimit -c 0
for k in adreno regress;do
 bash "../nm-16k-stage12-v2-offline/run-$k-tests.sh" >"logs/$k-test-b4r8.log" 2>&1
 tail -1 "logs/$k-test-b4r8.log"
done
bash probe-r28.sh > logs/probe-r28-b4r8.txt 2>&1
sed 's/-O1 -g -UNDEBUG -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all/-O2 -UNDEBUG/' probe-r28.sh | bash >>logs/probe-r28-b4r8.txt 2>&1
bash probe-lpa.sh >logs/probe-lpa-b4r8.txt 2>&1
cat logs/probe-{r28,lpa}-b4r8.txt
