from pathlib import Path

def patch(s):
    def edit(a,b,n=1):
        nonlocal s
        if s.count(a)!=n: raise RuntimeError("RootCommands drift: "+a)
        s=s.replace(a,b)
    at='// Issue the UPIU already'
    edit(at,Path(__file__).with_name('Recovery.inc').read_text()+'\n'+at)
    edit('if (end != UfsTransferEnd::Completed) {\n    // No cancel/reset/retry: the controller may still own the buffer, even\n    // with DB=0. Keep it allocated and prohibit all subsequent CPU writes.\n    gHost.poisoned = true;\n    gHost.ready = false;', '''if (end != UfsTransferEnd::Completed) {
    if (!pdxRecover(slot,direction)) return recordTransport(kIOReturnIOError,*ocs);''')
    edit('if (gHost.poisoned) return false;', 'if (!pdxUsable(slot)) return false;')
    edit('gRootDiagnostic.residual = loadBe32 (rsp + 12);','const uint32_t residual = loadBe32(rsp+12);\n  gRootDiagnostic.residual = residual;')
    edit('|| gRootDiagnostic.residual))','|| residual) && slot.ucd[16]!=3)')
    # Remove PRD generation entirely. Recovery can outlive caller pages.
    a=s.index('  if (!gZeroCopy ||')
    b=s.index('\n}',a)
    s=s[:a]+'  (void)buffer; (void)bytes; (void)prd; return 0; // staged DMA only'+s[b:]
    edit('2000000, &scsi','30000000, &scsi')
    edit('return ufsSlot (0);\n  }\n  IOLockLock','return *pooled ? ufsSlot(0) : UfsSlot{};\n  }\n  IOLockLock')
    edit('  unsigned index;\n  if (gSlotFree)', '''  unsigned index;
  if (!gSlotFree && !gSlotsBusy) { IOLockUnlock(gSlotLock); return {}; }
  if (gSlotFree)''')
    edit('    index = static_cast<unsigned> (waiter.slot);','''    if (waiter.slot==int(kSlots)) { IOLockUnlock(gSlotLock); return {}; }
    index = static_cast<unsigned> (waiter.slot);''')
    edit('  --gSlotsBusy;', '''  --gSlotsBusy;
  if (__atomic_load_n(&pdxDead,__ATOMIC_ACQUIRE)&(1u<<slot.index)) {
    if (!gSlotsBusy && !gSlotFree) {
      while (auto *w=gSlotWaitHead) {
        gSlotWaitHead=w->next;
        w->slot=int(kSlots);
        IOLockWakeup(gSlotLock,w,true);
      }
      gSlotWaitTail=nullptr;
    }
    IOLockUnlock(gSlotLock);
    return;
  }''')
    edit('if (gHostPanic) { gSlotFree |=','if (gHostPanic) { if (pdxUsable(slot)) gSlotFree |=')
    edit('  const UfsSlot slot = hostSlotTake (&pooled);','''  const UfsSlot slot = hostSlotTake (&pooled);
  if (!pdxUsable(slot) || !gHost.ready) {
    hostSlotGive(slot,pooled);
    return kIOReturnNotReady;
  }''',3)
    edit('  if (!prds) memcpy (slot.data, src, blocks * 4096U);','')
    edit('    status = hostScsiDir (slot, 0, cdb, 10, 1,','''    if (!pdxUsable(slot) || __atomic_load_n(&pdxWriteFence,__ATOMIC_ACQUIRE))
      { status=kIOReturnIOError; break; }
    // REQUEST SENSE shares this slot and may have overwritten the staged bytes.
    if (!prds) memcpy(slot.data,src,blocks*4096U);
    status = hostScsiDir (slot, 0, cdb, 10, 1,''')
    edit('static bool hostRetryable (IOReturn status, uint32_t scsi, unsigned attempt)\n{','''static int pdxSense(const uint8_t *p,unsigned n) {
  if (n<2) return -1;
  unsigned fmt=p[0]&0x7f;
  if ((fmt==0x70 || fmt==0x71) && n>=3) return p[2]&15;
  return (fmt==0x72 || fmt==0x73) ? (p[1]&15) : -1;
}
static bool hostRetryable (IOReturn status, uint32_t scsi, unsigned attempt,
                           const UfsSlot &slot,uint8_t lun)
{
  if (!pdxUsable(slot)) return false;
  if (status==kIOReturnTimeout) return attempt<2;
  if (status==kIOReturnNotReady && scsi==2 && attempt<2) {
    const uint8_t *r=slot.ucd+kRspOffset;
    const unsigned bytes=(unsigned(r[10])<<8)|r[11], n=(unsigned(r[32])<<8)|r[33];
    int key=(bytes>=n+2 && n<=kPrdtOffset-kRspOffset-34) ? pdxSense(r+34,n) : -1;
    if (key<0) {
      uint8_t cmd[6]={3,0,0,0,20,0};
      uint32_t st=0;
      if (hostScsiDir(slot,lun,cmd,6,2,20,5000000,&st)!=kIOReturnSuccess) return false;
      unsigned left=loadBe32(slot.ucd+kRspOffset+12);
      if (left>20) return false;
      key=pdxSense(slot.data,20-left);
    }
    return key==6 || (key==0 && !attempt);
  }''')
    for lun in ['lun','0','0']:
        s=s.replace('hostRetryable (status, scsi, attempt)','hostRetryable (status, scsi, attempt, slot, '+lun+')',1)
    return '#define PDX_RECOVERY_ACTIVE 1\n'+s
