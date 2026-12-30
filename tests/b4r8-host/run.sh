set -euo pipefail
cd ${PDX_RUNS_DIR}/nm-16k-b4-gpu-bb-fix/host-r8
export ASAN_OPTIONS=detect_leaks=1
ulimit -c 0
w=${PDX_REPO_ROOT}
p=$w/kernel/pdxpower
u=$w/tools/ims-c3
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
sed -n '/^    static errno_t tx(ifnet_t f,mbuf_t m)/,/^    }/p' "$p/PdxBaseband.inc" > "$d/tx.inc"
sed '/^int main()/,$d' "$u/mapping.cpp" > "$d/offer.cpp"
cat offer.inc >>"$d/offer.cpp"
{
 sed -n '/^constexpr unsigned QEs=/,/^static unsigned esId()/{ /static unsigned esId()/!p; }' "$p/PdxIsdr.inc"
 sed -n '/^static void esReply(/,/^    if(res || !tlv(m,len,0x10,v) || v.n<4/{ /v.n<4/!p; }' "$p/PdxIsdr.inc"
 echo 'assert(false);}'
 sed -n '/^static void esDeadline84()/,/^}/p' "$p/ModemHlos.inc"
 sed -n '/^static bool isTransientIsdrOpenErr109/,/^extern "C" void pdx_cell_boot/{ /pdx_cell_boot/!p; }' "$p/AdspProbe.cpp"
 sed -n '/^static unsigned esimCommand(/,/^    const bool wake=/{ /const bool wake=/!p; }' "$p/PdxEsim.inc"
 echo 'return 0;}'
} >"$d/isdr.inc"
sed -n '/static constexpr unsigned kIsdrBackoff/,/^                    }$/p' "$p/AdspProbe.cpp" >"$d/retry.inc"
for flags in '-O2' '-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer';do
 echo "== $flags =="
 for test in offer presub isdr vpu; do
   src=$test.cpp
   case "$test" in
    offer) src="$d/offer.cpp";;
    presub) sed -n '/^static bool ccSingle126();/,/^static void ccAutoPump126() {/{ /ccAutoPump126/!p; }' "$p/AdspProbe.cpp" >"$d/unit.inc";;
    vpu) sed -n '/^extern "C" unsigned pdx_vpu_report(/,/^}/p' "$p/../pdxvpu/PdxVpuBoard.cpp" >"$d/unit.inc";;
   esac
   clang++-21 -std=c++17 -pthread $flags -I"$u" -I"$p" -I"$d" "$src" -o "$d/test"
   timeout 30s "$d/test"
 done
done
echo HOST_R8_ALL_PASS
