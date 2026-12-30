set -eu
cd ${PDX_RUNS_DIR}/nm-16k-b4-gpu-bb-fix/host-r8
ulimit -c 0
w=${PDX_REPO_ROOT}
p=$w/kernel/pdxpower
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
sed -n '/^enum Auto126St/,/^} auto126;/p' "$p/ModemDial123.inc" > "$d/auto-def.inc"
sed -n '/^static void ccAutoFail126(/,/^}/p; /^static bool ccSingle126();/,/^}  \/\/ namespace/{ /namespace/!p; }' "$p/AdspProbe.cpp" > "$d/pump.inc"
sed -n '/^        if(set==0){$/,/^        }else if(set==1)/{ /if(set==/!p; }' "$p/ModemDialCmd123.inc" > "$d/off.inc"
for flags in '-O2' '-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all';do
 echo "$flags"; clang++-21 -std=c++17 $flags -I"$w/tools/ims-c3" -I"$p" -I"$d" auto.cpp -o "$d/test"
 ASAN_OPTIONS=detect_leaks=1 "$d/test"
done
