def once(s,a,b):
    if s.count(a)!=1: raise ValueError('C49 drift: '+a)
    return s.replace(a,b)

def ufs(s):
    a=s.index('static unsigned storeMode (void)')
    z=s.index('// Returns 1 and the first absolute',a)
    s=s[:a]+'''static unsigned storeMode (void)
{
  uint32_t v=PDX_PERSIST;
  (void)PE_parse_boot_argn("pdx-persist", &v, sizeof(v));
  return pdxstore::mode(v);
}
struct AbsRead {
  bool read(uint64_t b,uint32_t n,void *p) { return hostRead4k(0,b,n,p)==kIOReturnSuccess; }
};
struct LogIO {
  bool read(uint64_t b,uint32_t n,void *p) { return AbsRead().read(gStoreRegionFirst+b,n,p); }
  bool write(uint64_t b,uint32_t n,const void *p) {
    return hostWrite4k(0,gStoreRegionFirst+b,n,p,true)==kIOReturnSuccess;
  }
};
static pdxstore::Journal redo;
static LogIO logIO;
static IOLock *redoLock;
static bool storeReady;
}
extern "C" unsigned native_ufs_store_mode (void) { return storeMode (); }
extern "C" unsigned native_ufs_store_gpt_check (void);

'''+s[z:]
    s=once(s,'  if (!storeMode ()) reason = "off";','''  if (!storeMode ()) reason = "off";
  else if (!blocks || blocks>0xffffffffULL-pdxstore::Journal::extra ||
           native_ufs_store_gpt_check()) reason = "geometry/GPT";''')
    a=s.index('    uint64_t partition = gStoreGeometry.last')
    z=s.index('  if (why) *why',a)
    s=s[:a]+'''    const uint64_t reserve=reserveBlocks(), span=blocks+pdxstore::Journal::extra;
    // Separate slots for 2 GiB and 16 GiB, both below the old 2 GiB overlay.
    const uint64_t small=524288+16+1, big=4194304+128+1;
    // 48 GiB (user approved 2026-12-26): one slot over all the older ones, right below the reserve.
    const uint64_t huge=12582912+384+1;
    const uint64_t skip=blocks==huge ? 0 : small+(blocks==big ? small+pdxstore::Journal::extra : 0);
    uint64_t first=gStoreGeometry.last+1-reserve-skip-span;
    if ((blocks!=small && blocks!=big && blocks!=huge) ||
        !pdxstore::layout(gStoreGeometry.first,gStoreGeometry.last,gStoreGeometry.imageBytes,reserve,span+skip,blocks==huge))
      reason="guard/quarter/reserve";
    else if (!(redoLock=IOLockAlloc()) || !(redo.head=(uint8_t *)IOMallocZero(4096*pdxstore::Journal::extra)))
      reason="redo allocation";
    else if (storeMode()==2 && !hostStoreOpen(first,span)) reason="window";
    else {
      redo.limit=blocks; redo.buf=redo.head+4096;
      gStoreRegionFirst=first;
      if (firstLba) *firstLba=first;
#if PDX_RESET
      // The 48 GiB slot's redo intent lies on leftovers of the retired 2 GiB slot. A window whose header block is all zero was never
      // initialized, so it has no transaction to replay: clear that one block. Provisioning build only.
      if (storeMode()==2 && blocks==huge && logIO.read(0,1,redo.head)) {
        unsigned i=0;
        while (i<4096 && !redo.head[i]) ++i;
        if (i==4096) (void)logIO.write(blocks+pdxstore::Journal::run,1,redo.head);
      }
#endif
      if (!redo.drain(logIO,storeMode()==2) || native_ufs_store_gpt_check()) reason="redo/GPT";
      else { gStoreRegionBlocks=blocks; storeReady=true; ok=1; }
    }
  }
'''+s[z:]
    a=s.index('  int ok = 1;',s.index('static int storeWrite ('))
    z=s.index('  storeAccount (',a)
    s=s[:a]+'''  (void)fua; // Always FUA, including the legacy cached entry point.
  IOLockLock(redoLock);
  int ok=storeReady && redo.save(logIO,rel,blocks,static_cast<const uint8_t *>(src));
  // pending is drained before reuse. Only GPT failure revokes the window.
  IOLockUnlock(redoLock);
'''+s[z:]
    s=once(s,'  const int ok = hostSyncCache () == kIOReturnSuccess;', '''  IOLockLock(redoLock);
  const int ok=storeReady && (!redo.pending || redo.drain(logIO,true)) &&
               hostSyncCache()==kIOReturnSuccess;
  IOLockUnlock(redoLock);''')
    a=s.index('  int ok = 1;',s.index('int native_ufs_store_read ('))
    z=s.index('  storeAccount (',a)
    s=s[:a]+'''  IOLockLock(redoLock);
  int ok=storeReady && (!redo.pending || redo.drain(logIO,storeMode()==2));
'''+s[a+len('  int ok = 1;'):z].replace('while (blocks)', 'while (ok && blocks)')+'  IOLockUnlock(redoLock);\n'+s[z:]
    a=s.index('  static uint8_t block[4096];',s.index('// Re-read the GPT'))
    z=s.index('\n}',a)
    s=s[:a]+'''  uint8_t *block=static_cast<uint8_t *>(IOMalloc(4096*5));
  if (!block) return 7;
  uint8_t *entries=block+4096;
  AbsRead io;
  unsigned rc=pdxstore::gpt(gStoreGeometry,io,block,entries);
  IOFree(block,4096*5);
  if (rc && redoLock) {
    IOLockLock(redoLock); storeReady=false; IOLockUnlock(redoLock);
  }
  return rc;'''+s[z:]
    return '#include "PersistGate.h"\n'+s

def ram(s):
    a=s.index('  // Called once, before the Data volume')
    z=s.index('  void attachStore()',a)
    s=s[:a]+'''  // Only the separate provisioning build may initialize a blank
  // header or discard this exact seed. Never erase foreign metadata.
  static bool discardRequested() {
    uint32_t reset=PDX_RESET;
    (void)PE_parse_boot_argn("pdx-reset",&reset,sizeof(reset));
    return PDX_RESET && reset==1;
  }
'''+s[z:]
    s=once(s,'if (!native_ufs_store_open(', 'if (native_data_persist_gpt || !native_ufs_store_open(')
    a=s.index('        if (result == persist::Open::Kept')
    z=s.index('        native_data_persist_header',a)
    s=s[:a]+s[z:]
    a=s.index('          struct Loader {')
    z=s.index('        if (direct && overlay.active',a)
    s=s[:a]+'''          // P1 inspects header/bitmap only; never replay a prefix into live RAM.
          native_data_persist_state=6;
          overlay.active=false;
        }
'''+s[z:]
    a=s.index('        if (direct && overlay.active')
    z=s.index('        if (direct) {',a)
    s=s[:a]+'        // FUA redo serializes each write. Never defer bitmap commits.\n'+s[z:]
    s=once(s,'native_data_persist_gpt_after = native_ufs_store_gpt_check();','''native_data_persist_gpt_after = native_ufs_store_gpt_check();
        if (native_data_persist_gpt_after || overlay.header==2 ||
            (mode==2 && !direct)) {
          direct=false; overlay.active=false; native_data_persist_state=4;
        }''')
    s=once(s,'bool ready=available();','''bool ready=available() && (!isBig || direct) &&
      (!(&native_ufs_store_mode) || native_ufs_store_mode()!=2 || direct);''')
    return '#include "PersistGate.h"\n'+s

def overlay(s):
    s=once(s,'if (header == 0 && reset && !ro)', 'if (header == 0 && reset && !ro && generation==PDX_RESET_GENERATION && generation<0xffffffffULL)')
    s=once(s,'#pragma once','#pragma once\n#include "PersistGate.h"')
    return once(s,'    if (!reset) return Open::Kept;', '''    if (!reset) return Open::Kept;
    if (header==1) {
      for (unsigned i=0;i<kBlock;++i) if (block[i]) return Open::Kept;
    } else if (checkHeader(block,pages,seed,nullptr)!=0) return Open::Kept;
    // Invalidate before clearing bits. A power cut yields a blank header,
    // never a valid old header with a partially reset bitmap.
    memset(block,0,kBlock);
    if (!ops.write(0,1,block) || !ops.sync()) return Open::Failed;''')

def shutdown(s):
    return once(s,'vfs_unmountall(TRUE);','''vfs_unmountall(TRUE);
            {
                extern unsigned native_ufs_store_mode(void);
                extern int native_ufs_store_sync(void);
                extern unsigned native_ufs_store_gpt_check(void);
                if (native_ufs_store_mode()==2 &&
                    (!native_ufs_store_sync() || native_ufs_store_gpt_check()))
                    printf("PDX Data final fence failed\\\\n");
            }''')
