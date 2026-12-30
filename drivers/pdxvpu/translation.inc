/* PDX234 APPS stage 1, as in PdxCamStreamCore.h. Contiguous private
 * pre-pinned table memory. 1 root + 4 L2 + 1792 L3 pages. Never shared
 * with DMA data. Internal nodes remain invariant until the CB is off. */
static int table_valid(const struct pdx_owner *o){
 const struct pdx_backing *t=&o->tables;
 if(t->bytes!=PDX_TABLE_BYTES||((t->kva|t->phys)&4095)||
    !separate(t->phys,t->bytes,0x9bb00000,0x700000)||
    !separate(t->phys,t->bytes,o->pool.addr,o->pool.bytes)||
    !separate(t->kva,t->bytes,(uintptr_t)o->pil,0x700000)||
    !separate(t->kva,t->bytes,(uintptr_t)o->fw,o->fw_len))return FAIL;
 for(unsigned i=0;i<WINDOWS;i++)
  if(!separate(t->phys,t->bytes,o->w[i].pa,o->w[i].bytes)||
     !separate(t->kva,t->bytes,(uintptr_t)o->w[i].va,o->w[i].bytes))return FAIL;
 return 0;
}
static int build_tables(struct pdx_phys *p){
 static const unsigned widths[]={32,36,40,42,44,48};
 uint32_t id,ctl;
 if(!p->claimed||p->changed||p->o.blocked(p->o.ctx)||take())return FAIL;
 int fail=ticket(p,CHECK)||healthy(p)||rd(p,APPS,0x80000+p->t.cb*4096,&ctl)||(ctl&1)||rd(p,APPS,0x28,&id);
 sm8550_apps_smmu_unlock();
 if(fail||((id>>4)&15)>5)return FAIL;
 uint64_t limit=1ull<<widths[(id>>4)&15],pa=p->o.tables.phys;
 if(pa+PDX_TABLE_BYTES>limit||p->o.pool.addr+p->o.pool.bytes>limit)return FAIL;
 uint64_t *a=(uint64_t *)p->o.tables.kva;
#if PDX_VPU_FASTWAKE
 if(p->tables_built&&!p->tables_dirty&&p->mapped_pages==0){
  /* V3: L2 and all 1792 L3 leaf pages are invariant & verified zero; only restore 4 root entries cleared by fence(). */
  for(unsigned i=0;i<4;i++)a[i]=(pa+4096*(1+i))|3;
  int rc=p->o.clean(p->o.ctx,a,64);
  if(!rc)pte_notify(0,2);
  else {p->tables_dirty=1;pte_notify(0,3);}
  return rc;
 }
#endif
 pdx_plain(a,NULL,PDX_TABLE_BYTES);
 for(unsigned i=0;i<4;i++)a[i]=(pa+4096*(1+i))|3;
 for(unsigned i=0;i<1792;i++)a[512+i]=(pa+4096*(5+i))|3;
 int rc=p->o.clean(p->o.ctx,a,PDX_TABLE_BYTES);
 if(!rc){p->tables_built=1;p->tables_dirty=0;p->mapped_pages=0;pte_notify(0,1);}
 else {p->tables_dirty=1;pte_notify(0,3);}
 return rc;
}
/* Caller holds the APPS lock. Domain owner installs the context registers
 * and attests ACTLR and ASID policy. Verify the critical translation profile
 * independently before publishing either SID. */
static int root_ok(struct pdx_phys *p){
 unsigned b=p->t.cb*4096+0x80000;uint32_t hi,mair;
 return check_reg(p,b,0x21)||check_reg(p,b+0x20,(uint32_t)p->o.tables.phys)||
  rd(p,APPS,b+0x24,&hi)||(hi&0xffff)!=(p->o.tables.phys>>32)||
  check_reg(p,b+0x30,0x80800020)||rd(p,APPS,b+0x38,&mair)||(mair&255)!=0x44||
  p->o.context_ok(p->o.ctx,&p->t,&p->o.tables)?FAIL:0;
}
static int pin_page(void *ctx,uint32_t n,int cached,struct pdx_backing *b){
 struct pdx_phys *p=ctx;
 if(check_claim(p)||p->changed!=3)return FAIL;
 return p->o.dma.pin(p->o.dma.ctx,n,cached,b);
}
static int unpin_page(void *ctx,const struct pdx_backing *b){
 struct pdx_phys *p=ctx;return p->o.dma.unpin(p->o.dma.ctx,b);
}
extern uint64_t pdx_vpu_page(uint64_t kva);
static uint64_t leaf_pa(const struct pdx_mapping *m,unsigned i){
 uint64_t a=m->pa.addr+4096ull*i;
 return a>>63?pdx_vpu_page(a):a;
}
static int update(void *ctx,uint32_t cb,const struct pdx_mapping *m,int remove){
 struct pdx_phys *p=ctx;
 if(!m||cb!=p->t.cb||p->changed!=3||!m->va.bytes||m->va.bytes!=m->pa.bytes||
    (m->sid!=0x1940&&m->sid!=0x1947)||m->va.addr<(m->sid==0x1940?0x25800000:0x100000)||
    m->va.addr>=0xe0000000||m->va.bytes>0xe0000000-m->va.addr||
    ((m->pa.addr|m->va.addr|m->va.bytes)&4095)||
    (!(m->pa.addr>>63)&&(m->pa.addr<p->o.pool.addr||m->pa.bytes>p->o.pool.bytes||
      m->pa.addr-p->o.pool.addr>p->o.pool.bytes-m->pa.bytes))||
    check_claim(p))return FAIL;
 uint64_t *leaf=(uint64_t *)(p->o.tables.kva+5*4096)+(m->va.addr>>12);
 const uint64_t attrs=(1ull<<54)|(1ull<<53)|(1ull<<10)|(1ull<<6)|3;
 unsigned count=(unsigned)(m->va.bytes>>12);
 /* Preflight every occupied PTE before changing any. A failed unmap must
  * never zero a foreign entry, including a late one in this range. */
 for(unsigned i=0;i<count;i++){
  uint64_t value=__atomic_load_n(leaf+i,__ATOMIC_ACQUIRE);
  uint64_t pa=leaf_pa(m,i);
  if(!pa||(pa&4095)||(pa>>36)||(value&&(!remove||value!=(pa|attrs))))return PDX_DIRTY;
 }
 for(unsigned i=0;i<count;i++)
  __atomic_store_n(leaf+i,remove?0:(leaf_pa(m,i)|attrs),__ATOMIC_RELEASE);
 if(p->o.clean(p->o.ctx,leaf,count*8)){p->tables_dirty=1;pte_notify(0,3);return PDX_DIRTY;}
 if(remove){
  if(p->mapped_pages>=count){p->mapped_pages-=count;pte_notify(-(int64_t)count,0);}
  else {p->mapped_pages=0;p->tables_dirty=1;pte_notify(0,3);}
 }else{
  p->mapped_pages+=count;pte_notify((int64_t)count,0);
 }
 barrier();return 0;
}
static int invalidate(void *ctx,uint32_t cb,uint64_t va,uint64_t bytes){
 struct pdx_phys *p=ctx;
 if(cb!=p->t.cb||!bytes||((va|bytes)&4095)||p->changed!=3||take())return FAIL;
 unsigned b=0x80000+4096*cb;
 int rc=PDX_DIRTY;
 if(!ticket(p,CHECK)&&!healthy(p)&&!root_ok(p)&&
    !wr(p,APPS,b+0x618,0)&&!wr(p,APPS,b+0x7f0,0)){
  for(unsigned i=0;i<100000;i++){
   uint32_t status;
   if(rd(p,APPS,b+0x7f4,&status))break;
   if(!(status&1)){rc=healthy(p);break;}
  }
 }
 sm8550_apps_smmu_unlock();return rc;
}
