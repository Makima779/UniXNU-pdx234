S=${PDX_RUNS_DIR}/nm-heal8-perf-hotd28/hotd32; export PYTHONDONTWRITEBYTECODE=1
(python3 $S/tests/dsc_audit.py $S/device/pdx-hotd > $S/logs/dsc-imports.txt 2>&1; echo rc=$? >> $S/logs/dsc-imports.txt) &
(python3 $S/tests/dsc_symbols.py > $S/logs/dsc-runtime.txt 2>&1; echo rc=$? >> $S/logs/dsc-runtime.txt) & wait
tail -3 $S/logs/dsc-imports.txt | cut -c1-300; tail -16 $S/logs/dsc-runtime.txt | cut -c1-300
