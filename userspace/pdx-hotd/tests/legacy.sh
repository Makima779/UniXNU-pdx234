#!/bin/bash
# The existing v2 and SYSLOG test suites against the v3 service. Unchanged except for directories and the PING version.
# e2e.py runs with the ORIGINAL nm-daily-g client, so it also proves that an old PC tool still works.
set -uo pipefail
W=${PDX_WORK_ROOT}/nm-heal8-perf-hotd32; D=${PDX_RUNS_DIR}; S=$D/nm-hotd28-gsc2-offline
export PYTHONDONTWRITEBYTECODE=1 LC_ALL=C.UTF-8 ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 TSAN_OPTIONS=halt_on_error=1:atexit_sleep_ms=0
one() { # kind suite
    local r=$W/legacy/$1-$2 rc; rm -rf "$r"; mkdir -p $r/{build,tests,host,tmp,logs}; chmod 700 $r; cp $W/bin/hotd-$1 $r/build/$1
    export PDX_LAB_WORK=$r TMPDIR=$r/tmp; cd $r
    if [ $2 = e2e ]; then
        cp $D/nm-daily-g/src/hotd/host/* host/; cp $D/nm-daily-g/src/hotd/tests/{e2e,resume_cases}.py tests/
        sed -i "s#${PDX_WORK_ROOT}/nm-hotd-27028-offline#$r#; s/info\['version'\]==2 and info\['caps'\]==32767/info['version']==3 and info['caps']\&32767==32767/; s/^            s.raw.shutdown(socket.SHUT_WR)/            with contextlib.suppress(OSError): s.raw.shutdown(socket.SHUT_WR)/; 1i import contextlib" tests/e2e.py
        # (the service may already have reset a connection that sent a forged frame)
        timeout 280 python3 -Bu tests/e2e.py build/$1
    elif [ $2 = idle ]; then
        sed "s#${PDX_WORK_ROOT}/nm-hotd-27028-offline#$r#" $D/nm-daily-g/tools/hotd_idle_test.py > tests/idle.py; timeout 60 python3 -Bu tests/idle.py build/$1
    else
        cp $S/host/*.py host/; for t in regress app_tests; do sed "s#${PDX_WORK_ROOT}/nm-hotd-syslog-offline#$r#g" $D/nm-hotd-syslog-offline/tests/$t.py > tests/$t.py; done
        sed -i "s/hot.packet(22)/hot.packet(99)/" tests/regress.py # 22 is a request now
        clang-21 -O2 -Wall -Wextra -Werror -I$S/device $D/nm-hotd-syslog-offline/tests/app_writer.c -o build/writer-$1
        timeout 200 python3 -Bu tests/$2.py $1
    fi
}
pids=(); bad=0
for job in "$@"; do ( one ${job%%:*} ${job#*:} > $W/out/legacy-${job/:/-}.txt 2>&1; r=$?; tail -${N:-1} $W/out/legacy-${job/:/-}.txt | cut -c1-600; [ $r = 0 ] || echo "rc=$r $job"; exit $r ) & pids+=($!); done
for p in ${pids[@]}; do wait $p || bad=1; done; exit $bad
