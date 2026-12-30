/* PDX234 C49. Run after TUNABLE_DT and before KMEM vm_config_init. */
#include <kern/startup.h>
#include <vm/vm_pageout.h>
#include <vm/vm_compressor_internal.h>

static void
pdx_vm_policy(void)
{
    vm_compressor_mode = VM_PAGER_COMPRESSOR_NO_SWAP;
#if CONFIG_FREEZE
    /* iOS has a separate process-freeze default even without swap. */
    memorystatus_freeze_enabled = FALSE;
#endif
}
STARTUP(TUNABLES, STARTUP_RANK_LAST, pdx_vm_policy);

/* NM-DAILY48: numeric read-only report for the PERSIST command. */
#include <vm/vm_compressor_backing_store_internal.h>
extern uint32_t memorystatus_available_pages, c_segment_count;
extern unsigned int memorystatus_frozen_count, vm_swapfile_total_segs_used, vm_swapfile_total_segs_alloced;
volatile uint64_t pdx_vm_gate[4]; /* persisted pages, seed bytes, volume bytes, free bytes at the freezer gate */
unsigned pdx_vm_report(char *, unsigned);
unsigned
pdx_vm_report(char *out, unsigned size)
{
    int n = snprintf(out, size, "VM mode=%d freeze=%d frozen=%u files=%d segs=%u/%u cseg=%u swapped=%u out=%llu in=%llu avail=%u gate=%llu/%llu/%llu/%llu\n",
        (int)vm_compressor_mode, (int)memorystatus_freeze_enabled, memorystatus_frozen_count, vm_num_swap_files,
        vm_swapfile_total_segs_used, vm_swapfile_total_segs_alloced, c_segment_count, c_swappedout_count,
        counter_load(&vm_statistics_swapouts), counter_load(&vm_statistics_swapins), memorystatus_available_pages,
        pdx_vm_gate[0], pdx_vm_gate[1], pdx_vm_gate[2], pdx_vm_gate[3]);
    return n < 0 ? 0 : (unsigned)n < size ? (unsigned)n : size - 1;
}
