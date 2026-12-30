# Offline Unit & Fuzz Test Suites (`tests/`)

All test suites under `tests/` compile and run completely offline on Linux / WSL2 with zero hardware or proprietary inputs required.

## Quick Run Commands

```bash
# 1. Side Touch ID F2 + F3a Bridge (5,167 assertions, -O2 and ASan/UBSan)
bash tests/fingerprint-f3a/run_f3a_tests.sh

# 2. Idle Auto-Sleep Core (NM-R79, 1,806 assertions)
clang -O2 -Wall -Wextra -Werror -c drivers/display/SonyOledPolicy.c -o /tmp/SonyOledPolicy.o
clang++ -std=c++17 -O2 -Wall -Wextra -Werror \
  -Idrivers/display tests/autosleep-r79/test_pdx_autosleep_r79.cpp /tmp/SonyOledPolicy.o -o /tmp/test_r79 && /tmp/test_r79

# 3. Wi-Fi 7 Ath12k / known_freqs Unit Tests (NM-R80)
clang -O2 -Wall -Wextra -Werror \
  tests/wifi-r80/test_r80_unit.c -o /tmp/test_r80 && /tmp/test_r80

# 4. Wi-Fi APPLE80211_M_LQM (39) ABI & State Machine Tests (NM-R81, 201 assertions)
clang++ -std=c++17 -O2 -Wall -Wextra -Werror \
  -Idrivers/wifi tests/wifi-r81/test_r81_unit.cpp -o /tmp/test_r81 && /tmp/test_r81

# 5. Baseband b13 Hotfix Tests (cycles96 / NAS 0x6c / CommCenter, 92 assertions)
clang++ -std=c++17 -O2 -Wall -Wextra -Werror -Wno-unused-function \
  -Idrivers/modem tests/baseband-b13/test_bb_b13.cpp -o /tmp/test_b13 && /tmp/test_b13

# 6. Baseband NM-R84-BB b5 Regression + 300k/100k Fuzz Suite (runs directly against drivers/modem/)
bash tests/baseband-r84/run_b5_standalone.sh

# 7. Experimental Camera Core Host Tests (NM-CAM-C1f WIP)
bash experimental/camera/tests/run_cam_c03_tests.sh
```
