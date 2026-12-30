// PDX234 CB5 map-only qualification. The two SSPPs keep reading the GOP.
static constexpr uint64_t kPdx119Page = 4096;
static constexpr uint64_t kPdx119Block = 1ULL << 21;
static constexpr uint64_t kPdx119PaMask = 0x0000fffffffff000ULL;
static constexpr unsigned kPdx119FrameTables = 6;
static constexpr size_t kPdx119TableBytes = (3 + 6 * kPdx119FrameTables) * kPdx119Page;
static constexpr size_t kPdx119TableAllocBytes = 40u * kPdx119Page;
static constexpr uint32_t kPdx119Window = 0x10000000U;
static constexpr uint64_t kPdx119LeafAttrs = (1ULL << 54) | (1ULL << 53) | (1ULL << 10) | (1ULL << 7) | (1ULL << 6);
static IOBufferMemoryDescriptor *pdx119TableOwner;
static uint64_t *pdx119Tables;
static uint64_t pdx119TablePa;
static uintptr_t pdx119Cb;
static uint64_t pdx119PaMask = kPdx119PaMask;
static uint32_t pdx119Id2, pdx119Guard, pdx119Readback, pdx119Expected, pdx119Reg, pdx119Fsyn;
static uint64_t pdx119Far;
static uint32_t pdx119State, pdx119Maps, pdx119Unmaps, pdx119Active, pdx119Rejects;
static uint32_t pdx119Pages, pdx119Stride, pdx119EverFault, pdx119EverGfsr, pdx119Checked;
struct Pdx119Proof { unsigned pages, leftRows, rightRows, gopBlocks, mappedSync, unmappedSync, retired; };
static Pdx119Proof pdx119Proof[2];

static bool pdx119VerifyGop()
{
    constexpr uint64_t base = 0xb8000000ULL;
    constexpr unsigned blocks = (4384ULL * 2560 + kPdx119Block - 1) / kPdx119Block;
    if (pdx119Tables[base >> 30] != ((pdx119TablePa + 2 * kPdx119Page) | 3)) return false;
    for (unsigned block = 0; block < blocks; ++block) {
        const uint64_t at = base + block * kPdx119Block;
        if (pdx119Tables[1024 + ((at >> 21) & 511)] != (at | kPdx119LeafAttrs | 1)) return false;
    }
    return true;
}

static bool pdx119Route(uintptr_t smmu, unsigned groups)
{
    unsigned matches = 0;
    for (unsigned i = 0; i < groups; ++i) {
        const uint32_t smr = read32(smmu, 0x800 + 4 * i);
        const uint32_t s2cr = read32(smmu, 0xc00 + 4 * i);
        if (!(smr & (1u << 31))) continue;
        const uint32_t sid = smr & 0x7fff, mask = (smr >> 16) & 0x7fff;
        const bool display = !((sid ^ 0x1c00u) & ~mask) || !((sid ^ 0x1c02u) & ~mask);
        const bool cb5 = (s2cr & 255u) == 5 && ((s2cr >> 16) & 3u) == 0;
        if (display || cb5) {
            if (!display || !cb5 || sid != 0x1c00 || mask != 2 || s2cr != 5) return false;
            ++matches;
        }
    }
    return matches == 1;
}

extern "C" bool pdx119_cb5_start(uint64_t pa, uint64_t bytes)
{
    if (pdx119State) return pdx119State == 0x80000005u;
    pdx119State = 1;
    pdx119Guard = 1;
    if (pa != 0xb8000000ULL || bytes != 4384ULL * 2560 || !gHost.smmu || !gHost.smmuMap) return false;
    pdx119Guard = 2;
    if (sony_shared_config_lock()) return false;
    struct Unlock { ~Unlock() { sony_shared_config_unlock(); } } unlock;
    const uintptr_t smmu = gHost.smmu;
    const uint32_t id0 = read32(smmu, 0x20), id1 = read32(smmu, 0x24), id2 = read32(smmu, 0x28);
    pdx119Id2 = id2;
    const unsigned groups = id0 & 255u, banks = id1 & 255u, pages = 1u << (((id1 >> 28) & 7) + 1);
    const uintptr_t cb = smmu + (pages + 5) * 4096u;
    const unsigned oas = (id2 >> 4) & 15u;
    constexpr unsigned widths[] = {32, 36, 40, 42, 44, 48};
    pdx119Guard = 3;
    if (!(id0 & (1u << 30)) || (id1 >> 31) || !(id2 & (1u << 12)) || oas >= sizeof(widths) / sizeof(widths[0])) return false;
    pdx119PaMask = ((1ull << widths[oas]) - 1) & kPdx119PaMask;
    pdx119Guard = 4;
    if (!groups || groups > 128 || banks <= 5 || (pages + banks) * 4096u > gHost.smmuMap->getLength()) return false;
    pdx119Guard = 5;
    if (((id0 & (1u << 8)) && (read32(smmu, 0) & 8u)) || !pdx119Route(smmu, groups)) return false;
    pdx119Guard = 6;
    if (((read32(smmu, 0x1014) >> 16) & 3u) != 1 || !(read32(smmu, 0x1814) & 1u) || read32(cb, 0) != 0xe0) return false;
    pdx119EverFault = read32(cb, 0x58) & kDpuFaults;
    pdx119EverGfsr = read32(smmu, 0x48);
    pdx119Guard = 7;
    if (pdx119EverFault || pdx119EverGfsr) return false;
    pdx119Guard = 0;
    pdx119State = 2;
    auto *owner = IOBufferMemoryDescriptor::inTaskWithOptions(kernel_task,
        static_cast<IOOptionBits>(kIODirectionInOut) | static_cast<IOOptionBits>(kIOMemoryPhysicallyContiguous) |
        static_cast<IOOptionBits>(kIOMemoryMapperNone), kPdx119TableAllocBytes, PAGE_SIZE);
    if (!owner) return false;
    IOByteCount length = 0;
    const uint64_t tablePa = owner->getPhysicalSegment(0, &length, kIOMemoryMapperNone);
    auto *table = static_cast<uint64_t *>(owner->getBytesNoCopy());
    if (!table || !tablePa || (tablePa & ~pdx119PaMask) || length < kPdx119TableBytes ||
        tablePa > pdx119PaMask - kPdx119TableBytes) {
        owner->release();
        return false;
    }
    // 32-bit TTBR0 input with a 4 KiB granule starts at level 1.
    // L1[0] holds the rehearsal window, L1[2] holds the live GOP.
    bzero(table, kPdx119TableBytes);
    table[0] = (tablePa + kPdx119Page) | 3;
    table[2] = (tablePa + 2 * kPdx119Page) | 3;
    for (unsigned i = 0; i < 6 * kPdx119FrameTables; ++i)
        table[512 + (kPdx119Window >> 21) + i] = (tablePa + (3 + i) * kPdx119Page) | 3;
    for (uint64_t at = pa; at < pa + bytes; at += kPdx119Block)
        table[1024 + ((at >> 21) & 511)] = at | kPdx119LeafAttrs | 1;
    dpuClean(table, kPdx119TableBytes);

    const unsigned offsets[] = {0x20, 0x24, 0x10, 0x30, 0x38};
    const uint32_t values[] = {uint32_t(tablePa), uint32_t(tablePa >> 32), oas | (7u << 15), (2u << 30) | 32u | (1u << 23), 0x44};
    uint32_t saved[5];
    for (unsigned i = 0; i < 5; ++i) saved[i] = read32(cb, offsets[i]);
    const auto restore = [&] {
        write32(cb, 0, 0xe0);
        __asm__ volatile("dsb sy\n\tisb" ::: "memory");
        const bool off = (read32(cb, 0) & 1u) == 0;
        if (off) {
            for (unsigned i = 0; i < 5; ++i) write32(cb, offsets[i], saved[i]);
            if (dpuTlbFlush(cb)) owner->release();
        } else {
            pdx119TableOwner = owner;
        }
    };
    for (unsigned i = 0; i < 5; ++i) write32(cb, offsets[i], values[i]);
    __asm__ volatile("dsb sy" ::: "memory");
    for (unsigned i = 0; i < 5; ++i) {
        const uint32_t actual = read32(cb, offsets[i]);
        const uint32_t allowed = offsets[i] == 0x10 ? (actual & 0x60u) : 0;
        if (actual != (values[i] | allowed)) {
            pdx119Reg = offsets[i]; pdx119Expected = values[i]; pdx119Readback = actual;
            pdx119State = 3; restore(); return false;
        }
    }
    if (!dpuTlbFlush(cb)) { pdx119State = 4; restore(); return false; }
    write32(cb, 0, 0x61);
    __asm__ volatile("dsb sy\n\tisb" ::: "memory");
    if (!(read32(cb, 0) & 1u)) { pdx119State = 5; restore(); return false; }
    pdx119EverFault |= read32(cb, 0x58) & kDpuFaults;
    pdx119EverGfsr |= read32(smmu, 0x48);
    if (pdx119EverFault || pdx119EverGfsr) {
        pdx119Fsyn = read32(cb, 0x68);
        pdx119Far = read32(cb, 0x60) | (uint64_t(read32(cb, 0x64)) << 32);
        pdx119State = 6; restore(); return false;
    }
    pdx119Cb = cb;
    pdx119TablePa = tablePa;
    pdx119Tables = table;
    pdx119TableOwner = owner;
    pdx119State = 0x80000005u;
    return true;
}

static bool pdx119Healthy()
{
    if (!pdx119Cb || pdx119State != 0x80000005u || !(read32(pdx119Cb, 0) & 1u)) return false;
    pdx119EverFault |= read32(pdx119Cb, 0x58) & kDpuFaults;
    pdx119EverGfsr |= read32(gHost.smmu, 0x48);
    return !(pdx119EverFault || pdx119EverGfsr);
}

extern "C" unsigned pdx119_cb5_report(char *out, unsigned capacity)
{
    if (!out || !capacity) return 0;
    const auto &a = pdx119Proof[0];
    const auto &b = pdx119Proof[1];
    const int n = snprintf(out, capacity,
        "DPU_MAP state=%08x maps=%u unmaps=%u active=%u rejects=%u pages=%u stride=%u checked=%u fault_seen=%08x gfsr_seen=%08x iova=%08x\n"
        "cb5_preflight idr2=%08x guard=%u reg=%02x expected=%08x observed=%08x fsyn=%08x far=%016llx\n"
        "stride4480 pages=%u left_rows=%u right_rows=%u gop_blocks=%u map_sync=%u unmap_sync=%u retired=%u\n"
        "stride4608 pages=%u left_rows=%u right_rows=%u gop_blocks=%u map_sync=%u unmap_sync=%u retired=%u\n",
        pdx119State, pdx119Maps, pdx119Unmaps, pdx119Active, pdx119Rejects, pdx119Pages, pdx119Stride,
        pdx119Checked, pdx119EverFault, pdx119EverGfsr, kPdx119Window,
        pdx119Id2, pdx119Guard, pdx119Reg, pdx119Expected, pdx119Readback, pdx119Fsyn, (unsigned long long)pdx119Far,
        a.pages, a.leftRows, a.rightRows, a.gopBlocks, a.mappedSync, a.unmappedSync, a.retired,
        b.pages, b.leftRows, b.rightRows, b.gopBlocks, b.mappedSync, b.unmappedSync, b.retired);
    return n > 0 ? ((unsigned)n < capacity ? (unsigned)n : capacity - 1) : 0;
}


extern "C" bool r125_cb5_healthy()
{
    if (!pdx119Healthy()) {
        if (pdx119Cb && (pdx119EverFault || pdx119EverGfsr)) {
            pdx119Fsyn = read32(pdx119Cb, 0x68);
            pdx119Far = read32(pdx119Cb, 0x60) | (uint64_t(read32(pdx119Cb, 0x64)) << 32);
        }
        return false;
    }
    return pdx119VerifyGop();
}

extern "C" uint32_t r125_cb5_faults(unsigned global)
{
    if (pdx119Cb) (void)pdx119Healthy();
    return global ? pdx119EverGfsr : pdx119EverFault;
}

// Slots 0 and 1 are reserved for the Run 126 diagnostic. Slots 2..5 belong
// to live scanout. Display workloop serializes all operations on these leaves.
struct R127Mapping { IOMemoryDescriptor *memory; unsigned stride; bool valid; };
static R127Mapping liveSlots[4];
extern "C" uint32_t r127_cb5_slot(unsigned n) {
    return n < 4 ? kPdx119Window + (n+2)*kPdx119FrameTables*kPdx119Block : 0;
}
extern "C" bool r127_cb5_matches(unsigned n, IOMemoryDescriptor *memory,unsigned stride) {
    return n < 4 && liveSlots[n].memory == memory && liveSlots[n].valid && liveSlots[n].stride == stride;
}
extern "C" bool r127_cb5_occupied(unsigned n) {return n < 4 && liveSlots[n].memory;}
static uint64_t *liveEntries(unsigned n) {return pdx119Tables+(3+(n+2)*kPdx119FrameTables)*512;}
extern "C" bool r127_cb5_install(unsigned n,IOMemoryDescriptor *memory,unsigned stride) {
    if(n>=4 || !memory || liveSlots[n].memory || !r125_cb5_healthy() || (stride!=4416 && stride!=4480 && stride!=4608))return false;
    const uint64_t size=uint64_t(stride)*2560;
    if(memory->getLength()<size)return false;
    memory->retain();
    if(memory->prepare(kIODirectionOut)!=kIOReturnSuccess){memory->release();return false;}
    liveSlots[n]={memory,stride,false};
    uint64_t *entries=liveEntries(n);
    for(unsigned i=0;i<size/kPdx119Page;++i){
        IOByteCount length=0;
        const uint64_t pa=memory->getPhysicalSegment(uint64_t(i)*kPdx119Page,&length,kIOMemoryMapperNone);
        if(!pa || (pa & ~pdx119PaMask) || (pa>>36) || length<kPdx119Page)return false;
        entries[i]=pa | kPdx119LeafAttrs | 3;
    }
    dpuClean(entries,kPdx119FrameTables*kPdx119Page);
    liveSlots[n].valid=dpuTlbFlush(pdx119Cb) && r125_cb5_healthy();
    return liveSlots[n].valid;
}
// Caller has proved a new dual PP epoch and both VIG active addresses outside this slot.
extern "C" bool r127_cb5_remove(unsigned n) {
    if(n>=4 || !liveSlots[n].memory)return false;
    auto *entries=liveEntries(n);
    bzero(entries,kPdx119FrameTables*kPdx119Page);
    dpuClean(entries,kPdx119FrameTables*kPdx119Page);
    liveSlots[n].valid=false;
    if(!dpuTlbFlush(pdx119Cb))return false;
    liveSlots[n].memory->complete(kIODirectionOut);
    liveSlots[n].memory->release(); liveSlots[n]={};
    return true;
}

// NM-R34: read-only screenshot access to the live direct-flip slot that VIG currently scans (USB "SHOT").
extern "C" void *pdx_cb5_shot_acquire(uint32_t iova, unsigned *stride) {
    for (unsigned n = 0; n < 4; ++n) {
        if (r127_cb5_slot(n) != iova || !liveSlots[n].memory || !liveSlots[n].valid) continue;
        IOMemoryDescriptor *m = liveSlots[n].memory;
        m->retain();
        *stride = liveSlots[n].stride;
        return m;
    }
    return nullptr;
}
extern "C" unsigned pdx_cb5_shot_read(void *m, uint64_t off, void *dst, unsigned len) {
    return (unsigned)static_cast<IOMemoryDescriptor *>(m)->readBytes(off, dst, len);
}
extern "C" void pdx_cb5_shot_release(void *m) { static_cast<IOMemoryDescriptor *>(m)->release(); }

// PDX234 v2: up to three generations of four RGB layers. L1[0] is
// private to this CB5. Keep its first six legacy windows and L1[2] intact.
// Decide capacity once, before the first DPU4 upload. Never grow a live root.
static constexpr unsigned v2basic=8,v2max=12;
static R127Mapping v2slots[v2max];
static IOBufferMemoryDescriptor *v2owner;
static uint64_t *v2pt;
static unsigned v2capacity;
static constexpr unsigned v2base=kPdx119Window+6*kPdx119FrameTables*kPdx119Block;
static_assert(v2base==0x14800000u && kPdx119FrameTables*kPdx119Block==(12u<<20));
static_assert((v2base>>21)+v2max*kPdx119FrameTables<=512);
static bool v2reserve(unsigned slots){
    const unsigned v2tables=slots*kPdx119FrameTables;
    const unsigned len=v2tables*kPdx119Page;
    auto *root=pdx119Tables+512+(v2base>>21);
    for(unsigned i=0;i<v2tables;++i)if(root[i])return false;
    auto *d=IOBufferMemoryDescriptor::inTaskWithOptions(kernel_task,
        static_cast<IOOptionBits>(kIODirectionInOut)|static_cast<IOOptionBits>(kIOMemoryPhysicallyContiguous)|
        static_cast<IOOptionBits>(kIOMemoryMapperNone),len,kPdx119Page);
    if(!d)return false;
    if(d->prepare(kIODirectionInOut)!=kIOReturnSuccess){d->release();return false;}
    IOByteCount n=0;
    auto pa=d->getPhysicalSegment(0,&n,kIOMemoryMapperNone);
    auto *p=static_cast<uint64_t*>(d->getBytesNoCopy());
    if(!p || !pa || n<len || (pa&~pdx119PaMask) || pa>pdx119PaMask-len){
        d->complete(kIODirectionInOut);d->release();return false;
    }
    bzero(p,len);dpuClean(p,len);v2owner=d;
    for(unsigned i=0;i<v2tables;++i)root[i]=(pa+i*kPdx119Page)|3;
    dpuClean(root,v2tables*8);
    if(!dpuTlbFlush(pdx119Cb) || !r125_cb5_healthy())return false;
    v2pt=p;v2capacity=slots;return true;
}
// The display workloop serializes this with install/remove. Only failures
// BEFORE publishing L2 entries permit a smaller allocation. After publication,
// retain the table even on TLB failure, and never overwrite the uncertain root.
extern "C" unsigned pdx4_capacity(){
    if(!pdx119Tables || !r125_cb5_healthy() ||
       pdx119Tables[0]!=((pdx119TablePa+kPdx119Page)|3))return 0;
    if(v2pt)return v2capacity;
    if(v2owner)return 0;
    if(v2reserve(v2max))return v2capacity;
    if(v2owner || !r125_cb5_healthy())return 0;
    return v2reserve(v2basic)?v2capacity:0;
}
extern "C" bool pdx4_remove(unsigned n){
    if(n>=v2capacity)return false;
    auto &s=v2slots[n];if(!s.memory)return true;
    auto *p=v2pt+n*kPdx119FrameTables*512;
    s.valid=false;
    bzero(p,kPdx119FrameTables*kPdx119Page);
    dpuClean(p,kPdx119FrameTables*kPdx119Page);
    if(!dpuTlbFlush(pdx119Cb) || !r125_cb5_healthy())return false;
    if(s.memory->complete(kIODirectionOut)!=kIOReturnSuccess)return false;
    s.memory->release();s={};return true;
}
extern "C" unsigned pdx4_install(unsigned n,IOMemoryDescriptor *m,unsigned bytes,uint64_t *first){
    if(!m || !first || n>=v2max || !bytes || bytes>12u<<20 || (bytes&4095) ||
       m->getLength()<bytes || n>=pdx4_capacity())return 0;
    auto &s=v2slots[n];
    auto *p=v2pt+n*kPdx119FrameTables*512;
    if(s.memory!=m || !s.valid || s.stride!=bytes){
        if(!pdx4_remove(n))return 0;
        m->retain();
        if(m->prepare(kIODirectionOut)!=kIOReturnSuccess){m->release();return 0;}
        s={m,bytes,false};
        for(unsigned i=0;i<bytes/4096;i++){
            IOByteCount l=0;
            auto a=m->getPhysicalSegment(i*4096,&l,kIOMemoryMapperNone);
            if(!a || (a&~pdx119PaMask) || a>>36 || l<4096){pdx4_remove(n);return 0;}
            p[i]=a|kPdx119LeafAttrs|3;
        }
        dpuClean(p,kPdx119FrameTables*kPdx119Page);
        s.valid=dpuTlbFlush(pdx119Cb) && r125_cb5_healthy();
        if(!s.valid)return 0;
    }
    *first=p[0]&pdx119PaMask;
    return v2base+n*kPdx119FrameTables*kPdx119Block;
}

// Workloop only. Exact descriptor + live prepared PTEs, never a PA-only hit.
// Both users share one existing wire. install() is deliberately not called.
extern "C" unsigned pdx4_existing(unsigned n,IOMemoryDescriptor *m,unsigned bytes,uint64_t *first){
    if(!v2pt || n>=v2capacity || !first || !m || !bytes)return 0;
    auto &s=v2slots[n];
    if(!s.valid || s.memory!=m || s.stride!=bytes)return 0;
    *first=v2pt[n*kPdx119FrameTables*512]&pdx119PaMask;
    return v2base+n*kPdx119FrameTables*kPdx119Block;
}
