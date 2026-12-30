"""Compile the actual staged map lifecycle and UFS policy allocation expressions."""
from pathlib import Path
import subprocess
import tempfile

src = Path(__file__).resolve().parents[1] / 'kernel/stage3/src'
reset = (src / 'BootReset.c').read_text()
ufs = (src / 'NativeUfs.cpp').read_text()
code = r'''
#include <stdint.h>
#include <assert.h>
#include <string.h>
#include <stdio.h>
typedef uintptr_t vm_offset_t, vm_size_t;
static size_t PAGE_SIZE;
#define round_page(n) (((n)+PAGE_SIZE-1)&~(PAGE_SIZE-1))
static int apid, fail, calls, live;
static uintptr_t base[4], len[4];
static _Alignas(16384) uint8_t region[4][32768];
struct br_arbiter { volatile uint32_t *core,*cnfg; int ee; };
struct br_found {int apid;};
enum { BR_OBS_APID_STRIDE=32, BR_CHNL_APID_STRIDE=4096 };
static int br_find(struct br_arbiter *a,struct br_found *f){
  assert((uintptr_t)a->cnfg==(uintptr_t)region[1]+(0xc42d000 % PAGE_SIZE));
  assert(len[1]==round_page(0xc42d000 % PAGE_SIZE + 16384));
  f->apid=apid;
  return fail==5;
}
static vm_offset_t ml_io_map_unmappable(vm_offset_t pa,vm_size_t n,uint32_t flags){
  int i=calls++;
  assert(i<4 && !(pa%PAGE_SIZE) && n && !(n%PAGE_SIZE) && flags==7);
  base[i]=pa; len[i]=n;
  if(fail==i+1)return 0;
  live|=1<<i;
  return (uintptr_t)region[i];
}
static void ml_io_unmap(vm_offset_t va,vm_size_t n){
  for(int i=0;i<calls;i++)if(va==(uintptr_t)region[i]){
    assert((live&(1<<i)) && len[i]==n && !(va%PAGE_SIZE));
    live&=~(1<<i);return;
  }
  assert(0);
}
'''
code += reset[reset.index('enum {SpmiCore'):reset.index('enum {PsciVersion')]
code += reset[reset.index('static volatile uint32_t *map('):reset.index('// The arbiter and the SDAM')]
code += 'static size_t policy(size_t manifestBytes){size_t verifiedStorageBytes;\n'
code += ufs[ufs.index('  vm_size_t tableBytes = round_page'):ufs.index('  gRootDiagnostic.stage = "policy allocation"', ufs.index('  vm_size_t tableBytes = round_page'))].replace('static_cast<vm_size_t> (manifestBytes)', 'manifestBytes').replace('    gRootDiagnostic.stage = "policy size overflow";','').replace('return false;', 'return 0;')
code += r'''
return verifiedStorageBytes;}
int main(void){
 for(PAGE_SIZE=4096;PAGE_SIZE<=16384;PAGE_SIZE*=4){
  assert(policy(UINT64_MAX)==0 && policy(UINT64_MAX-PAGE_SIZE+1)==0);
  for(int n=1;n<=65537;n++)assert(policy(n)==round_page(n)+PAGE_SIZE);
  for(apid=0;apid<1024;apid++)for(int wr=0;wr<=1;wr++)for(fail=0;fail<=5;fail++){
   struct reset_maps m; calls=0;
   int rc=open_maps(&m,wr);
   assert((rc==0)==(!fail || (!wr && fail==4)));
   if(!rc){
    assert(base[0]==SpmiCore && len[0]==round_page(SpmiCoreSize));
    assert(base[1]==SpmiCnfg-(SpmiCnfg%PAGE_SIZE));
    assert(base[2]==SpmiObsrvr && len[2]==round_page(32*(apid+1)));
    if(wr)assert(base[3]==SpmiChnls && len[3]==round_page(4096*(apid+1)));
   }
   unmap_all(&m);unmap_all(&m);assert(!live);
  }
  printf("PASS BootReset + UFS page=%zu\n",PAGE_SIZE);
 }
}
'''
with tempfile.TemporaryDirectory() as tmp:
    exe = Path(tmp) / 'early'
    for flags in (['-O2'], ['-O1', '-fsanitize=address,undefined', '-fno-sanitize-recover=all']):
        subprocess.run(['clang-21', '-std=c11', '-Wall', '-Werror', *flags, '-x', 'c', '-', '-o', exe],
                       text=True, input=code, check=True)
        subprocess.run([exe], check=True)
