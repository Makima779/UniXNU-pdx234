#ifndef PDX_STACK_HWM_H
#define PDX_STACK_HWM_H
/* C41 arm64e, SHW1. Only byte depths and presence flags are exported.
 * Keep the first 12 ids in the same order as the C41r5 frame audit. */
enum pdx_hwm_site {
    HW_RANDOM, HW_PREFLIGHT, HW_DELIVER, HW_XML, HW_ICON, HW_OVERLAY,
    HW_LZSS, HW_VM32, HW_GPU, HW_MAILBOX, HW_WRAPPER, HW_ROUND,
    HW_LEX, HW_STRESS, HW_UCALL, HW_CORE, HW_READ4K, HW_WRITE4K,
    HW_TRIAGE, HW_SYNC, HW_SP1, HW_SERROR, HW_IRQ, HW_INTERRUPTED,
    HW_INVALID, HW_PANIC, HW_TRAP, HW_DEBUG, HW_FLUSH, HW_PANIC_SHOT,
    HW_KABORT, HW_SYNC_SAVED, HW_COUNT
};
enum { HW_THREAD=0, HW_INT=1, HW_EXC=2, HW_MISS=3 };
#ifdef __cplusplus
extern "C" {
#endif
void pdx_hwm(unsigned, unsigned long);
void pdx_hwm_range(unsigned long, unsigned long, unsigned, unsigned);
unsigned pdx_hwm_read(unsigned, unsigned);
unsigned pdx_hwm_footer(unsigned char *, unsigned, unsigned);
#ifdef __cplusplus
}
#endif
#ifndef PDX_HWM_TEST
#define PDX_HWM(site) do { unsigned long hw_sp__; \
    __asm__ volatile("mov %0, sp" : "=r"(hw_sp__) :: "memory"); \
    pdx_hwm((site),hw_sp__); } while (0)
#else
#define PDX_HWM(site) pdx_hwm((site),(unsigned long)__builtin_frame_address(0))
#endif
#endif
