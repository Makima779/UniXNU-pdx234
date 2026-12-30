#include "gate.h"
#include <string.h>
#define BIT(x) (1u<<(x))
/* All calls serialized by owner. PAS_RESET may only release a master behind a
 * previously confirmed deny-all fence. L3 installs translations before doorbells. */
int pdx_recover(struct pdx_gate *g){
 if(!g||!g->io.step||!g->io.off)return PDX_BAD;
 g->all_off=0;g->poison=1;
 if((g->held&BIT(PAS_RESET))&&!g->fenced){
  if(!g->io.quiesce||g->io.quiesce(g->io.cookie))return PDX_DIRTY;
  g->fenced=1;
 }
 for(int i=NSTEPS-1;i>0;i--){
  if(!(g->held&BIT(i)))continue;
  if(g->io.step(g->io.cookie,i,1))return PDX_DIRTY;
  g->held&=~BIT(i);
 }
 g->level=0;
 if(g->io.off(g->io.cookie))return PDX_DIRTY;
 g->poison=0;g->fenced=0;g->all_off=1;return 0;
}
int pdx_level(struct pdx_gate *g,unsigned l){
 static const uint8_t end[]={PROBE,CLOCKS,PAS_RESET,QUEUES,CAPS,DECODE,ENCODE};
 if(!g||l>7||!g->io.step||!g->io.off||!g->io.quiesce)return PDX_BAD;
 if(l==7)return pdx_recover(g);
 if(g->poison)return PDX_DIRTY;
 if(l==0)return g->io.step(g->io.cookie,PROBE,0)?PDX_DENIED:0;
 if(l<g->level)return PDX_BAD;
 if(!g->held && pdx_level(g,0))return PDX_DENIED;
 for(unsigned i=1;i<=end[l];i++){
  if(g->held&BIT(i))continue;
  g->held|=BIT(i);g->all_off=0;
  if(g->io.step(g->io.cookie,(int)i,0)){
   g->fault=i;
   return pdx_recover(g)?PDX_DIRTY:PDX_IO;
  }
 }
 g->level=l;return 0;
}
static int valid(uint64_t p,uint64_t n){return n && !((p|n)&4095) && p<=UINT64_MAX-n;}
/* NM-VPU-V2: session memory is ordinary wired kernel memory, page by page. Its "address" here is the kernel virtual address (bit 63
 * set, never a physical address); translation.inc looks up each page. The fixed pool keeps its physical check. */
static int overlap(uint64_t p,uint64_t n,struct pdx_range r){return p<r.addr+r.bytes&&r.addr<p+n;}
/* A free-looking SCTLR is insufficient. 'lease' is a positive grant array from
 * the shared allocator under AppsSmmuLock, indexed by hardware CB. */
int pdx_claim(struct pdx_domain *d,unsigned cb,const uint8_t *lease,unsigned count){
 if(!d||!lease||pdx_denied_cb(cb)||count!=70||cb>=count||lease[cb]!=1||d->cb||d->count)return PDX_DENIED;
 d->cb=cb;return 0;
}
int pdx_map(struct pdx_domain *d,uint32_t sid,uint64_t va,uint64_t pa,uint64_t n){
 const struct pdx_range fw={0x9bb00000,0x700000};
 if(!d||pdx_denied_cb(d->cb)||d->count>=128||(sid!=0x1940&&sid!=0x1947))return PDX_DENIED;
 if(!valid(pa,n)||!valid(va,n)||va<(sid==0x1947?0x100000u:0x25800000u)||va+n>0xe0000000ULL||
    !valid(d->pool.addr,d->pool.bytes)||(!(pa>>63)&&(pa<d->pool.addr||pa+n>d->pool.addr+d->pool.bytes))||
    overlap(pa,n,fw))return PDX_BAD;
 for(unsigned i=0;i<d->count;i++)
  if(overlap(va,n,d->maps[i].va)||overlap(pa,n,d->maps[i].pa))return PDX_DENIED;
 d->maps[d->count++]=(struct pdx_mapping){{va,n},{pa,n},sid};return 0;
}
static uint32_t le(const uint8_t *p){return p[0]|((uint32_t)p[1]<<8)|((uint32_t)p[2]<<16)|((uint32_t)p[3]<<24);}
/* Strict structural preflight for the signed 24A446 project input. The provider
 * must pin the file digest before this parser and pass the MDT to PAS 9. */
int pdx_parse(struct pdx_plan *q,const uint8_t *f,uint32_t n){
 if(!q||!f||n!=2302568||le(f)!=0x464c457f||f[4]!=1||f[5]!=1||f[18]!=94||f[19]||
    le(f+24)!=0xf500000||le(f+28)!=52||le(f+40)!=0x200034||f[44]!=20||f[45])return PDX_BAD;
 memset(q,0,sizeof(*q));
 for(unsigned i=0;i<20;i++){
  const uint8_t *p=f+52+i*32;
  uint32_t type=le(p),off=le(p+4),pa=le(p+12),sz=le(p+16),mem=le(p+20),flags=le(p+24);
  if(off>n||sz>n-off)return PDX_BAD;
  if(!i){if(type||off||sz!=692||flags!=0x7000000)return PDX_BAD;q->header=sz;continue;}
  if(i==19){if(type||flags!=0x2000000||off!=0x231000||sz!=0x1268)return PDX_BAD;q->hash_off=off;q->hash_len=sz;continue;}
  if(type!=1||!(flags&0x08000000)||pa<0xf500000||pa>=0xfc00000||mem>0xfc00000-pa||sz>mem||off<0x100000||off+sz>0x231000)return PDX_BAD;
  if(!mem)continue;
  for(uint32_t j=0;j<q->count;j++){
   struct pdx_segment s=q->seg[j];
   if(overlap(pa-0xf500000,mem,(struct pdx_range){s.dst,s.memsz}))return PDX_BAD;
  }
  q->seg[q->count++]=(struct pdx_segment){off,pa-0xf500000,sz,mem};
 }
 return q->count?0:PDX_BAD;
}
/* c37 AdspProbe::ioCopy/ioZero. The PIL destination can be write-combined.
 * Keep both zeroing and stores volatile. No bzero/DC ZVA on the carveout. */
__attribute__((noinline)) static void pil_store(uint8_t *dst,const uint8_t *src,uint32_t n){
 volatile uint8_t *d=dst;
 while(n&&((uintptr_t)d&7)){*d++=src?*src++:0;--n;}
 while(n>=8){
  uint64_t w=0;
  if(src){__builtin_memcpy(&w,src,8);src+=8;}
  *(volatile uint64_t *)(void *)d=w;
  d+=8;n-=8;
 }
 while(n){*d++=src?*src++:0;--n;}
}
void pdx_plain(void *dst,const void *src,uint32_t n){pil_store(dst,src,n);}
void pdx_plain_read(void *dst,const void *src,uint32_t n){
 const volatile uint8_t *s=src;uint8_t *d=dst;
 while(n&&((uintptr_t)s&3)){*d++=*s++;--n;}
 while(n>=4){uint32_t w=*(const volatile uint32_t *)(const volatile void *)s;__builtin_memcpy(d,&w,4);s+=4;d+=4;n-=4;}
 while(n){*d++=*s++;--n;}
}
int pdx_stage(const struct pdx_plan *q,const uint8_t *f,uint32_t n,uint8_t *dst,uint32_t cap){
 struct pdx_plan check;
 if(!q||!dst||cap!=0x700000||pdx_parse(&check,f,n)||memcmp(q,&check,sizeof(check)))return PDX_BAD;
 pil_store(dst,NULL,cap);
 for(uint32_t i=0;i<check.count;i++){
  struct pdx_segment s=check.seg[i];pil_store(dst+s.dst,f+s.src,s.filesz);
 }
 return 0;
}
