# SM8550 Common Platform Reference

PDX234 targets upstream `UniXNU/UniXNU-sm8550-common`:
- Upstream HEAD verified 2026-12-30: `e595ea04228e89752c1081a75bdcdbc513c473d9`
- Prior PDX234 4K parity anchor: `a9f45dc`

PDX234-specific DPU4 4-layer command-mode OLED adaptations live in
`drivers/dpu4/` (with upstream licenses preserved) rather than modifying the
shared `sm8550-common` checkout directly.
