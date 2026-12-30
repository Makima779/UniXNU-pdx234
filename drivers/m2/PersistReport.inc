
// NM-PERSIST-DPU4-G: read-only health report. Never prints media content or
// the UFS serial number. arg<0: summary. arg>=0: count non-zero blocks of the
// 64 MiB slice number arg of the store window.
extern "C" { extern volatile uint32_t native_data_persist_state,native_data_persist_header,native_data_persist_gpt,native_data_persist_gpt_after;
extern volatile uint64_t native_data_persist_errors,native_data_persist_writes,native_data_persist_present; }
extern "C" int pdx_f3_identity(uint8_t out[257],unsigned *used);
extern "C" unsigned pdx_persist_report(int arg,char *out,unsigned size)
{
  if(!out || size<64) return 0;
  int n;
  if(arg<0) {
    uint8_t *id=static_cast<uint8_t *>(IOMalloc(257));
    unsigned idn=0;
    const int ident=id && pdx_f3_identity(id,&idn)==0;
    if(id) { rpmbSecureZero(id,257); IOFree(id,257); }
    const unsigned gptNow=native_ufs_store_gpt_check();
    n=snprintf(out,size,"PERSIST mode=%u state=%u hdr=%u gpt=%u/%u/%u ready=%u first=%llu last=%llu image=%llu win=%llu+%llu wr=%llu err=%llu pres=%llu ident=%d poisoned=%u rd=%llu\n",
      storeMode(),native_data_persist_state,native_data_persist_header,native_data_persist_gpt,native_data_persist_gpt_after,gptNow,
      static_cast<unsigned>(storeReady),static_cast<unsigned long long>(gStoreGeometry.first),static_cast<unsigned long long>(gStoreGeometry.last),
      static_cast<unsigned long long>((gStoreGeometry.imageBytes+4095)/4096),static_cast<unsigned long long>(gStoreRegionFirst),
      static_cast<unsigned long long>(gStoreRegionBlocks),static_cast<unsigned long long>(native_data_persist_writes),
      static_cast<unsigned long long>(native_data_persist_errors),static_cast<unsigned long long>(native_data_persist_present),ident,
      static_cast<unsigned>(gHost.poisoned),static_cast<unsigned long long>(native_ufs_store_rd_ops));
  } else {
    enum : uint32_t { kSlice=16384, kRun=32 };
    // arg>=100000: slice of the free part of the partition (after the root image, before the reserve), for the check before a new slot.
    const bool part=arg>=100000;
    const uint64_t origin=gStoreGeometry.first+(gStoreGeometry.imageBytes+4095)/4096+1024;
    const uint64_t end=part?gStoreGeometry.last+1-reserveBlocks()-origin:gStoreRegionBlocks;
    const uint64_t base=static_cast<uint64_t>(part?arg-100000:arg)*kSlice;
    uint64_t done=0,bad=0,at=~0ULL;
    uint64_t *b=static_cast<uint64_t *>(IOMalloc(kRun*4096));
    int ok=b!=nullptr && storeReady && base<end;
    while(ok && done<kSlice && base+done<end) {
      uint64_t left=end-base-done;
      const uint32_t k=left<kRun?static_cast<uint32_t>(left):kRun;
      if(part?!AbsRead().read(origin+base+done,k,b):!native_ufs_store_read(base+done,k,b)) { ok=0; break; }
      for(uint32_t i=0;i<k;++i) {
        uint64_t any=0;
        for(unsigned j=0;j<512;++j) any|=b[i*512+j];
        if(any) { if(!bad) at=base+done+i; ++bad; }
      }
      done+=k;
    }
    if(b) IOFree(b,kRun*4096);
    n=snprintf(out,size,"PERSIST slice=%d ok=%d blocks=%llu nonzero=%llu firstbad=%lld of=%llu\n",arg,ok,static_cast<unsigned long long>(done),
      static_cast<unsigned long long>(bad),static_cast<long long>(at),static_cast<unsigned long long>(end));
  }
  return n<0?0:static_cast<unsigned>(n)<size?static_cast<unsigned>(n):size-1;
}
