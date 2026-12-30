#include "dma.h"
#include <string.h>
/* Provider validates ownership under the shared lock. pte(remove) has to be
 * idempotent even after partial map. tlbi only succeeds on observed completion. */
static int erase(struct pdx_dma *m,unsigned i){
 struct pdx_mapping *p=&m->d.maps[i];
 struct pdx_backing *b=m->hold+i;
 if((p->va.bytes&&(m->io.pte(m->io.ctx,m->d.cb,p,1)||
     m->io.tlbi(m->io.ctx,m->d.cb,p->va.addr,p->va.bytes)))||
    m->io.unpin(m->io.ctx,b)){
  m->dirty=1;return PDX_DIRTY;
 }
 unsigned last=--m->d.count;
 *p=m->d.maps[last];*b=m->hold[last];
 memset(m->d.maps+last,0,sizeof(*p));memset(m->hold+last,0,sizeof(*b));return 0;
}
int pdx_dma_take(struct pdx_dma *m,uint32_t sid,uint32_t va,uint32_t n,int cached,uintptr_t *out){
 if(!m||!out||!n||m->dirty||pdx_denied_cb(m->d.cb)||m->d.count>=128||
   !m->io.pin||!m->io.unpin||!m->io.pte||!m->io.tlbi||n>UINT32_MAX-4095)return PDX_BAD;
 *out=0;
 uint32_t bytes=(n+4095)&~4095u;
 if((va&4095)||va>=0xe0000000u||bytes>0xe0000000u-va||
    (sid!=0x1940&&sid!=0x1947)||va<(sid==0x1940?0x25800000u:0x100000u))return PDX_BAD;
 unsigned i=m->d.count;
 struct pdx_backing b={0};
 if(m->io.pin(m->io.ctx,bytes,cached,&b))return PDX_IO;
 m->hold[i]=b;
 int bad=!b.kva||(b.kva&4095)||b.bytes!=bytes||b.kva>UINTPTR_MAX-bytes;
 for(unsigned j=0;j<i&&!bad;j++){
  const struct pdx_backing *a=&m->hold[j];
  if(a->kva<b.kva+bytes&&b.kva<a->kva+a->bytes)bad=1;
 }
 if(bad||pdx_map(&m->d,sid,va,b.phys,bytes)){
  memset(&m->d.maps[i],0,sizeof(m->d.maps[i]));
  ++m->d.count;
  return erase(m,i)?PDX_DIRTY:PDX_DENIED;
 }
 if(m->io.pte(m->io.ctx,m->d.cb,m->d.maps+i,0)||
    m->io.tlbi(m->io.ctx,m->d.cb,va,bytes))return erase(m,i)?PDX_DIRTY:PDX_IO;
 *out=b.kva;return 0;
}
int pdx_dma_drop(struct pdx_dma *m,uint32_t va,uintptr_t addr){
 if(!m||m->dirty||!addr||m->d.count>128)return PDX_DENIED;
 for(unsigned i=0;i<m->d.count;i++)
  if(m->d.maps[i].va.addr==va&&m->hold[i].kva==addr)return erase(m,i);
 return PDX_DENIED;
}
int pdx_dma_drain(struct pdx_dma *m,int fenced){
 if(!m||fenced!=1||m->d.count>128)return PDX_DENIED;
 while(m->d.count)if(erase(m,m->d.count-1))return PDX_DIRTY;
 m->dirty=0;return 0;
}
