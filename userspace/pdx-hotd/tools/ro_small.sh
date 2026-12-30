# quick repeat for the small inputs under ${PDX_HOME}, against the list taken at the start
cd ${PDX_RUNS_DIR}/nm-hotd28-gsc2-offline; grep "  /mnt/d/" logs/ro-before.sha256 > ${PDX_WORK_ROOT}/nm-hotd28-gsc2-offline/small; wc -l < ${PDX_WORK_ROOT}/nm-hotd28-gsc2-offline/small; sha256sum -c --quiet ${PDX_WORK_ROOT}/nm-hotd28-gsc2-offline/small && echo small DIFF=0
find ${PDX_RUNS_DIR}/nm-hotd-syslog-offline ${PDX_RUNS_DIR}/nm-screen-gsc2-offline -type f | wc -l; grep -c "nm-hotd-syslog-offline\|nm-screen-gsc2-offline" logs/ro-before.sha256
