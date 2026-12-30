# Contributor Guidelines (`AGENTS.md`)

## 1. Check Upstream First
Before modifying drivers, build scripts, or patches, compare against the
upstream revisions pinned in `feeds.toml`:
- `https://unixnu.com`
- `UniXNU/UniXNU`, `UniXNU/UniXNU-sm8550-common`, `UniXNU/UniXNU-sheng`, `UniXNU/UniXNU-fuxi`
- `UniXNU/NativeMetal`, `UniXNU/Ath12kWifi`, `UniXNU/GopFramebuffer`, `UniXNU/QcomSdx70Baseband`

Review upstream changes and revert history before porting fixes; do not copy
board-specific hardware constants across devices without verification.

## 2. Repository Hygiene (Zero Tolerance)
- Run `python3 tools/check_release_hygiene.py` before every commit.
- Never commit proprietary firmware, binaries (`.img`, `.mbn`, `.dylib`, `.o`, `.a`, `.fd`, `.dtb`),
  `ModemTaData.inc`, Apple proprietary `.plist` files, keys, logs, or screenshots.
- Never commit device serial numbers, IMEIs, ICCIDs, IMSIs, phone numbers,
  non-RFC private/public IPs, Wi-Fi SSIDs, personal usernames, or hardcoded host paths.
- Use environment variables (`PDX_CLEAN_ROOT`, `PDX_WORK_ROOT`, `PDX_BASELINES_DIR`,
  `PDX_RUNS_DIR`, `PDX_SERIAL`, `PDX_IPSW`) instead of machine-specific paths.

## 3. Hardware Safety Boundaries
- Never write back `rmtfs` changes to UFS EFS (keep writes RAM-shadowed).
- Never modify PMIC rails `L1E` / `L3E` shared with UFS storage.
- Keep `DeviceTree` ADT size at exact `14,492` bytes for `24A446 / D27AP`.
- Do not write `CTL_START` on the continuous direct-flip DPU4 command-mode path.
- Keep battery protection guards active during live testing.

## 4. Verification Before PR / Commit
1. `python3 tools/check_release_hygiene.py` -> must exit `0` (0 violations).
2. `python3 -m compileall -q build tools tests` -> must exit `0`.
3. Run applicable offline host tests under `tests/` and `drivers/adreno740/tests/` (`-O2` and `ASan/UBSan`).
4. Update `porting.toml` and `docs/HARDWARE-MATRIX.md` with verified results only.
