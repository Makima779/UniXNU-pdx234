/* Private, wired kernel BSS, no stack memory scans. Each occupied entry is
 * one atomic word: 4K-aligned base | size in 4K pages << 2 | kind.
 * Publish once before first use, retain across stack cache reuse, retire
 * before vm deallocation. No dereference of SP, thread or per-CPU pointers.
 * 32K address buckets, 8 ways. Collision loss is explicit, never guessed. */
#define HW_LEAF __attribute__((noinline,no_instrument_function))
static unsigned long hw_ranges[1024][8] __attribute__((aligned(64)));
static unsigned hw_peak[HW_COUNT][4] __attribute__((aligned(64)));
static unsigned hw_capacity[4]; /* slot 3 = sticky registration loss */
static inline __attribute__((always_inline)) unsigned hw_index(unsigned long segment)
{
    return ((unsigned)segment * 0x9e3779b1u) >> 22;
}
HW_LEAF void pdx_hwm_range(unsigned long base, unsigned long bytes, unsigned kind, unsigned add)
{
    if (kind > HW_EXC || !base || !bytes || ((base|bytes)&4095ul) ||
        bytes > 65536ul || base+bytes <= base) {
        __atomic_store_n(&hw_capacity[HW_MISS],1u,__ATOMIC_RELAXED);
        return;
    }
    unsigned long tag = base | (bytes >> 10) | kind;
    if (add) __atomic_store_n(&hw_capacity[kind],(unsigned)bytes,__ATOMIC_RELAXED);
    for (unsigned long seg=base>>15; seg<=((base+bytes-1)>>15); ++seg) {
        unsigned long *bucket=hw_ranges[hw_index(seg)];
        unsigned i;
        for (i=0;i<8;++i) {
            unsigned long before=add?0:tag;
            if (__atomic_compare_exchange_n(bucket+i,&before,add?tag:0,0,__ATOMIC_RELEASE,__ATOMIC_RELAXED)) break;
            if (add && before==tag) break;
        }
        if (i==8) __atomic_store_n(&hw_capacity[HW_MISS],1u,__ATOMIC_RELAXED);
    }
}
/* No call, stack frame, retry, per-hit counter or instruction changing SP.
 * Readers may nest on any CPU. Never replace a larger concurrent sample. */
HW_LEAF void pdx_hwm(unsigned id, unsigned long sp)
{
    if (id>=HW_COUNT) return;
    unsigned long *bucket=hw_ranges[hw_index(sp>>15)];
#pragma clang loop unroll(full)
    for (unsigned i=0;i<8;++i) {
        unsigned long tag=__atomic_load_n(bucket+i,__ATOMIC_ACQUIRE);
        unsigned long delta=sp-(tag&~4095ul);
        unsigned bytes=(unsigned)(tag&4092ul)<<10;
        if (delta < bytes) {
            unsigned depth=bytes-(unsigned)delta;
            unsigned *cell=&hw_peak[id][tag&3];
            if (depth>__atomic_load_n(cell,__ATOMIC_RELAXED)) {
#ifdef PDX_HWM_TEST
                __atomic_fetch_max(cell,depth,__ATOMIC_RELAXED);
#else
                /* ARMv8.1 LSE unsigned max, no exclusive retry loop. */
                __asm__ volatile("stumax %w0, [%1]" :: "r"(depth), "r"(cell) : "memory");
#endif
            }
            return;
        }
    }
    __atomic_store_n(&hw_peak[id][HW_MISS],1u,__ATOMIC_RELAXED);
}
HW_LEAF unsigned pdx_hwm_read(unsigned id, unsigned k)
{
    if (id>HW_COUNT || k>HW_MISS) return 0;
    return __atomic_load_n(id==HW_COUNT?&hw_capacity[k]:&hw_peak[id][k],__ATOMIC_RELAXED);
}
/* Panic buffer has a single existing writer. Use only available tail space.
 * No formatter, extra log I/O, string library, or change to the header. */
HW_LEAF unsigned pdx_hwm_footer(unsigned char *p, unsigned n, unsigned cap)
{
    if (!p || n>cap || cap-n<39) return n;
    static const unsigned char ids[4]={HW_TRAP,HW_FLUSH,HW_DELIVER,HW_PANIC_SHOT};
    static const char hex[]="0123456789abcdef";
    for (unsigned i=0;i<6;i++) p[n++]=(unsigned char)"\nSHW1:"[i];
    for (unsigned i=0;i<4;i++) {
        unsigned *row=hw_peak[ids[i]];
        unsigned word=__atomic_load_n(row+HW_MISS,__ATOMIC_RELAXED)<<31;
        for (unsigned k=0;k<3;k++) {
            unsigned d=__atomic_load_n(row+k,__ATOMIC_RELAXED);
            if (d>(word&0xffffffu)) word=(word&0x80000000u)|(k<<24)|d;
        }
        for (unsigned shift=32;shift;shift-=4) p[n++]=(unsigned char)hex[(word>>(shift-4))&15];
    }
    p[n++]='\n';
    return n;
}
