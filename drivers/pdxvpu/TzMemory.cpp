/* PDX234 c37 IOBufferMemoryDescriptor path, never borrows an ADSP PA. */
#include <IOKit/IOLib.h>
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <libkern/crypto/sha2.h>
#include <kern/task.h>
#include "target.h"
static uint8_t *snapshot;
/* TrustZone refuses metadata above 4 GiB (AdspProbe.cpp stageLow, NM-R72 c5) and every page this kernel owns lies above it. The last four
 * 64 KiB slots of that same low, unmanaged block are the VPU's (AdspProbe's own count is cut to 60). A slot is used again only after a
 * confirmed shutdown. */
static IOMemoryMap *meta;
static unsigned slot;
static int metadata(void *,pdx_backing *out,int release){
 if(!out)return PDX_BAD;
 /* 1: done, 2: drop the mapping only, 3: done, but the shutdown was refused - that page is never written again */
 if(release){if(meta)meta->release();meta=nullptr;if(release==3)slot++;return 0;}
 if(meta||slot>=4)return PDX_DIRTY;
 const uint64_t pa=0xd05c0000ULL+0x10000ULL*slot;
 IODeviceMemory *m=IODeviceMemory::withRange(pa,0x10000);
 if(!m)return PDX_IO;
 meta=m->map(kIOMapAnywhere|kIOMapWriteCombineCache);m->release();
 if(!meta)return PDX_IO;
 *out={pa,(uintptr_t)meta->getVirtualAddress(),8192};return 0;
}
static int verify_file(void *,const uint8_t *f,uint32_t n,const uint8_t hash[32]){
 if(!snapshot||snapshot!=f||n!=2302568||!hash)return PDX_BAD;
 SHA256_CTX h;uint8_t got[32];
 SHA256_Init(&h);SHA256_Update(&h,f,n);SHA256_Final(got,&h);
 return memcmp(got,hash,32)?PDX_DENIED:0;
}
static int clean(void *,const void *addr,uint32_t n){
 uintptr_t a=reinterpret_cast<uintptr_t>(addr);
 if(!a||!n||a>UINTPTR_MAX-n)return PDX_BAD;
 /* The firmware area is mapped write-combined, and only while it is filled. */
 if(n==0x700000){__asm__ volatile("dsb sy":::"memory");return 0;}
 uint64_t ctr;__asm__ volatile("mrs %0, ctr_el0":"=r"(ctr));
 const uintptr_t line=4UL<<((ctr>>16)&15);
 if(line<16||line>4096||a+n>UINTPTR_MAX-line)return PDX_BAD;
 for(uintptr_t x=a&~(line-1);x<a+n;x+=line)
  __asm__ volatile("dc civac, %0"::"r"(x):"memory");
 __asm__ volatile("dsb sy":::"memory");return 0;
}
/* One immutable kernel copy for the statically installed service. The
 * metadata pin is a separate, per-PAS lifetime. Serialize before publish. */
extern "C" int pdx_target_install(const pdx_owner *in){
 if(!in||snapshot||!in->fw||in->fw_len!=2302568||!in->pil||in->metadata||in->metadata_pa||
    !in->attest||!in->ctx||!in->tz_lock)return PDX_DENIED;
 static pdx_owner o;
 o=*in;
 snapshot=const_cast<uint8_t *>(o.fw);/* the board's own checked copy, never freed */
 o.verified=verify_file;o.meta=metadata;o.clean=clean;
 int rc=pdx_target_bind(&o);
 if(!rc)rc=pdx_physical_install(&o);
 if(rc){snapshot=nullptr;}
 return rc;
}
