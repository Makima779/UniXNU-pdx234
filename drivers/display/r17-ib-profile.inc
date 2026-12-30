// One immutable histogram + per-pass summary of an R16-sized IB1. Follow packet lengths only.
// Never follow addresses in the stream, or return packet payloads to the sampler.
extern "C" {
uint32_t pdx_ib_profile_state, pdx_ib_profile_pid, pdx_ib_profile_bytes;
uint32_t pdx_ib_hist[129][2], pdx_ib_markers[16], pdx_ib_indirect_exec_words;
uint32_t pdx_ib_pass_count;
// [kind(1=SYS,4=GMEM,12=CS), tiles, w, h, mrt0_info, draws, ib2_calls, ib2_dw, wfis, ls6]
uint32_t pdx_ib_passes[32][10];
uint32_t pdx_ts_slots, pdx_ts_patched, pdx_ts_meta[128];
extern uint64_t pdx_ring0_fence_iova;
extern volatile uint32_t *pdx_ring0_fence_cpu;
}

