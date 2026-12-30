// Exclusive owner of the original descriptor retains it throughout recovery.
// Dead masks use pool indices. Hardware doorbells use entry numbers.
static uint32_t pdxDead, pdxTmBusy, pdxFault, pdxWriteFence;
static bool pdxUsable(const UfsSlot &s) {
  return s.bit && !gHost.poisoned &&
    !(__atomic_load_n(&pdxDead,__ATOMIC_ACQUIRE) & (1u << s.index)) &&
    !(read32(gHost.hc,0x58) & s.bit);
}

// The single TM descriptor occupies unused space after all 32 UTRDs.
// Leave both descriptor and task tag fenced if the TM engine stalls.
static_assert(kUcdOffset >= 4096 && kSlots <= 32, "check TM region");
static bool pdxAbort(const UfsSlot &s) {
  if (read32(gHost.hc,0x78)) return false;
  if (!(read32(gHost.hc,0x58) & s.bit)) {
    HardwareTransferPort late={s,0,0};
    return late.completedOcs()!=15;
  }
  if (s.ucd[0]!=1 || read32(gHost.hc,0x78)) return false;
  hostWrite(0x80,0);
  if (!hostWaitRegister(0x80,1,0) || read32(gHost.hc,0x78)) return false;
  uint8_t *tm=gHost.virt+2048;
  uint64_t pa=gHost.phys+2048;
  memset(tm,0,128);
  tm[3]=1; tm[8]=15;
  uint8_t *req=tm+16;
  req[0]=4; req[2]=s.ucd[2]; req[3]=32; req[5]=1; // ABORT TASK
  putBe32(req+12,req[2]); putBe32(req+16,s.entry);
  cacheCivac(tm,128);
  hostWrite(0x70,uint32_t(pa)); hostWrite(0x74,uint32_t(pa>>32));
  if (read32(gHost.hc,0x70)!=uint32_t(pa) || read32(gHost.hc,0x74)!=uint32_t(pa>>32)) return false;
  hostWrite(0x80,1);
  if (!hostWaitRegister(0x80,1,1) || !hostWaitRegister(0x30,4,4)) return false;
  hostWrite(0x78,1);
  if (!hostWaitRegister(0x78,1,0)) return false;
  cacheInvalidate(tm,128);
  const uint8_t *rsp=tm+48;
  hostWrite(0x20,0x200);
  if (tm[8] || rsp[0]!=0x24 || rsp[3]!=32 || rsp[6] || rsp[15]) return false;
  // UTRLCLR is active low. Never reset a sibling's transfer or its list.
  hostWrite(0x5c,~s.bit);
  return hostWaitRegister(0x58,s.bit,0);
}

static bool pdxRecover(const UfsSlot &s, unsigned direction) {
  const uint32_t mask=1u<<s.index;
  __atomic_fetch_or(&pdxDead,mask,__ATOMIC_ACQ_REL);
  // Only the RPMB adapter uses SECURITY PROTOCOL and READ DESC.
  const bool aux=(s.ucd[0]==1 && s.ucd[2]==0xc4) ||
                 (s.ucd[0]==0x16 && s.ucd[12]==1);
  bool ok=false;
  for(unsigned i=0;i<2 && !ok;i++) {
    if (__atomic_exchange_n(&pdxTmBusy,1,__ATOMIC_ACQUIRE)) { IODelay(100); continue; }
    ok=pdxAbort(s) && !(read32(gHost.hc,0x20)&kUfsFatalStatus)
       && (read32(gHost.hc,0x60)&1) && !(read32(gHost.hc,0x58)&s.bit);
    if (ok) {
      cacheInvalidate(s.ucd,kPrdtOffset);
      cacheInvalidate(s.data,kDataMax);
      __atomic_fetch_and(&gOutstanding,~s.bit,__ATOMIC_RELEASE);
      __atomic_fetch_and(&pdxDead,~mask,__ATOMIC_RELEASE);
    }
    __atomic_store_n(&pdxTmBusy,0,__ATOMIC_RELEASE);
  }
  if (!ok) {
    // An ambiguous write must not overtake a redo or a later store.
    if (!aux && direction==1) __atomic_store_n(&pdxWriteFence,1,__ATOMIC_RELEASE);
    const uint32_t code=(aux?0x5200u:0x5500u)|s.index;
    __atomic_store_n(&pdxFault,code,__ATOMIC_RELEASE);
    printf("PDX UFS quarantine code=%x\n",code);
  }
  return ok;
}
