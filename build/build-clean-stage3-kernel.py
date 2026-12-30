#!/usr/bin/env python3
"""Clean-room Stage 3 builder: Selected071 Sony UFS + VerifiedRoot + ArmCpu + BSD owner hooks + strict prelink + panic screen + seal."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import struct
import subprocess
import sys

CLEAN = Path(os.environ.get('PDX_CLEAN_ROOT', '${PDX_CLEAN_ROOT}'))
MAINLINE = CLEAN / 'src/UniXNU'
PDX_PUBLIC = Path(__file__).resolve().parent / "source"
SHENG = CLEAN / 'src/UniXNU-sheng'
SM8550 = CLEAN / 'src/UniXNU-sm8550-common'
SHENG_UFS = CLEAN / 'src/ShengUfs'
SEL = PDX_PUBLIC / 'package/selected071'
TREE = Path(os.environ['PDX_XNU_TREE']).resolve() if os.environ.get('PDX_XNU_TREE') else (
    MAINLINE / 'out/pdx234/ios-27.0.1-24A446-iphone14/pdx234_native27_probe/tree'
)
XNU_OBJ = TREE / 'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837'
KERNELCACHE = MAINLINE / 'out/ipsw/24A446/kernelcache.decompressed'
REFERENCE = Path(os.environ['PDX_REFERENCE']).resolve() if os.environ.get('PDX_REFERENCE') else (
    TREE / 'build/xnu/fileset-reference/mach.release.bcm2837.unstripped.noctf'
)
_PAGE_MODE_FILE = XNU_OBJ / '.page-size-mode'
IS_16K = (
    os.environ.get('PDX_16K') == '1'
    or (_PAGE_MODE_FILE.is_file() and _PAGE_MODE_FILE.read_text().strip() == '1')
)
PRELINK_DIR = CLEAN / 'out/strict-prelink/XnuPrelink'
# NM-CAM-C1a: virtual camera (UniXNUCam.dylib injected into cameracaptured). Off unless PDX_CAM_DYLIB is set.
CAM_DYLIB = Path(os.environ['PDX_CAM_DYLIB']) if os.environ.get('PDX_CAM_DYLIB') else None
# UC6: trim UniXNUCam.dylib injection from SpringBoard (4 camera MG keys migrated into UniXNUFP.dylib).
# Default 0 (disabled); included in kern_exec.o build cache.
UC6_TRIM_SB_CAM = os.environ.get('PDX_UC6_TRIM_SB_CAM', '0')
if UC6_TRIM_SB_CAM not in ('0', '1'):
    raise ValueError('PDX_UC6_TRIM_SB_CAM must be 0 or 1')
UC6_TRIM_SB_CAM = (UC6_TRIM_SB_CAM == '1')

OS_UUID = 'CA0FF65B-3E73-4D62-9000-EC719E1B6DB1'
SYSOS_UUID = '79A22534-CAB8-4277-A9A7-C5B9656E6C0A'
BLOCK_DESC_FLAGS = ['-Xclang', '-fptrauth-block-descriptor-pointers']

REGISTRATION_MACRO = 'OSDefineMetaClassAndAbstractStructors(IOBlockStorageDevice,IOService)'
LATE_REGISTRATION = '''
extern "C" const OSMetaClass *native_source_storage_parent(void);
OSDefineMetaClassWithInit(IOBlockStorageDevice, IOService, )
IOBlockStorageDevice::MetaClass::MetaClass()
    : OSMetaClass("UniXNUBlockStorageDevice", native_source_storage_parent(), sizeof(IOBlockStorageDevice)) {}
OSDefineAbstractStructors(IOBlockStorageDevice, IOService)
OSDefineOperatorMethods(IOBlockStorageDevice)
'''

def _replace_once(src: str, old: str, new: str, label: str) -> str:
    if src.count(old) != 1:
        raise RuntimeError(f'{label}: expected one match, found {src.count(old)}')
    return src.replace(old, new)


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()

def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

def load_obj_record(path: Path) -> dict:
    return json.loads(path.read_text().strip().rstrip(','))

def build_cmd_from_record(record: dict, src: Path, out_obj: Path, extra_includes: list[str],
                          replace_defines: dict[str, str], extra_flags: list[str],
                          prepend_flags: list[str] = None) -> list[str]:
    args = list(record['arguments'])
    orig_file = record['file']
    orig_out = record['output']
    new_args = []
    i = 0
    while i < len(args):
        tok = args[i]
        if tok == orig_file:
            new_args.append(str(src))
            i += 1
            continue
        if tok == '-o' and i + 1 < len(args) and args[i + 1] == orig_out:
            new_args.extend(['-o', str(out_obj)])
            i += 2
            continue
        if tok == '-D' and i + 1 < len(args):
            name = args[i + 1].split('=', 1)[0]
            if name in replace_defines:
                i += 2
                continue
        if tok.startswith('-D'):
            name = tok[2:].split('=', 1)[0]
            if name in replace_defines:
                i += 1
                continue
        if tok == '-Werror' or tok.startswith('-Werror='):
            i += 1
            continue
        if tok in ('-O2', '-Os'):
            if '-Oz' not in new_args:
                new_args.append('-Oz')
            i += 1
            continue
        if tok.startswith('-fsanitize'):
            i += 1
            continue
        new_args.append(tok)
        i += 1
    if prepend_flags:
        idx = next((j for j, t in enumerate(new_args) if t == '-I' or t.startswith('-I')), len(new_args))
        new_args[idx:idx] = list(prepend_flags)
    new_args.extend(extra_includes)
    for k, v in replace_defines.items():
        new_args.extend(['-D', f'{k}={v}' if v != '' else k])
    new_args.extend(extra_flags)
    if Path(src).name in ('AdspProbe.cpp', 'PdxFpF1Probe.cpp', 'PdxAudioProbe.cpp',
                          'PdxCamSensorProbe.cpp', 'PdxUsbDaemonProbe.c'):
        mode = os.environ.get('PDX_DEV_DIAG', '1')
        if mode not in ('0', '1'):
            raise ValueError('PDX_DEV_DIAG must be 0 or 1')
        new_args.append('-DPDX_DEV_DIAG=' + mode)
        if mode == '0':
            new_args.extend(['-Wno-unused-function', '-Wno-unused-variable'])
            if Path(src).name == 'PdxFpF1Probe.cpp':
                new_args.extend(['-mgeneral-regs-only', '-fstack-usage'])
    if Path(src).name in ('PdxAudioProbe.cpp', 'PdxCamSensorProbe.cpp', 'PdxCamLiveService.cpp'):
        new_args.extend(['-mgeneral-regs-only', '-fstack-usage'])
    if (not str(src).endswith(('.s', '.S')) and '-xassembler' not in new_args and
            '-fptrauth-block-descriptor-pointers' not in new_args):
        new_args.extend(BLOCK_DESC_FLAGS)
    if IS_16K and not str(src).endswith(('.s', '.S')) and '-xassembler' not in new_args:
        has_16k = any(
            t == '-DXNU_ARM64_16K_PAGES=1' or (t == '-D' and idx + 1 < len(new_args) and new_args[idx + 1] == 'XNU_ARM64_16K_PAGES=1')
            for idx, t in enumerate(new_args)
        )
        if not has_16k:
            new_args.append('-DXNU_ARM64_16K_PAGES=1')
        for tok in new_args:
            if 'out/pdx234/ios-27.0.1-24A446-iphone14/pdx234_native27_probe/tree' in tok:
                raise RuntimeError(f'16K build attempted to reference 4K XNU tree: {tok}')
    return new_args

def strip_mod_init(objcopy: Path, src_obj: Path, late_obj: Path, src_basename: str):
    subprocess.run([
        str(objcopy),
        '--remove-section=__DATA,__mod_init_func',
        f'--globalize-symbol=__GLOBAL__sub_I_{src_basename}',
        str(src_obj), str(late_obj)
    ], check=True)

def run_cmd(cmd: list[str], cwd: Path, log_path: Path, env=None):
    done = subprocess.run(cmd, cwd=str(cwd), env=env, capture_output=True, text=True, timeout=900)
    log_path.write_text((done.stdout or '') + (done.stderr or ''))
    if done.returncode != 0:
        raise RuntimeError(f'Command failed ({done.returncode}): {" ".join(str(x) for x in cmd[:8])}...\n{log_path.read_text()[-4000:]}')

# Only the instrumentation is optional. Keep policy, ABI fixes and grants.
HOT_DIAG = os.environ.get("PDX_HOTPATH_DIAG", os.environ.get("PDX_DEV_DIAG", "1"))
if HOT_DIAG not in ("0", "1"):
    raise ValueError("diagnostic switches must be 0 or 1")
HOT_DIAG = HOT_DIAG == "1"

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--out', type=Path, default=CLEAN / 'out/stage3-kernel')
    p.add_argument('--clean', action='store_true', help='Remove existing output dir first')
    p.add_argument('--data-uuid', default=None, help='APFS Data volume UUID (defaults to out/d27-data-seed/seed.json)')
    p.add_argument('--owner-trust', type=Path, default=None,
                   help='Owner trust bundle to include in the stage3 kernel')
    p.add_argument('--kernel-args', default='-v serial=3 cpus=1 debug=0x14e kt_fixed_zones=120 -no_slto_panic use_contiguous_hint=0 native-source-storage=1 native-ufs-root=1 native-ufs-diagnostics=1 log=1 storage-probe=1 disable-watchdogd=1 lite=1 data-persist=0 uefi-watchdog=0 no-lc=1 offline-mobile-graphics-load=1 offline-legacy-register=1 offline-legacy-gop=1 offline-legacy-unit-scale=2 offline-legacy-pm=1 offline-legacy-validate=1 offline-legacy-transfer=1 offline-legacy-cpu-present=1 offline-legacy-phase=4 vsync=60 vsync-fixed=1 aks=1 aks-sls=3 offline-key-events=1 log-display=1 log-gpu=1 log-sys=1 gpu-power=9 gpu-metal=1')
    p.add_argument('--compile-only', action='store_true')
    args = p.parse_args()

    out = args.out.resolve()
    if args.clean and out.exists():
        shutil.rmtree(out)
    for sub in ('headers', 'src', 'obj', 'storage', 'logs', 'prelink'):
        (out / sub).mkdir(parents=True, exist_ok=True)

    inline_asm = load_module('macho_asm', PDX_PUBLIC / 'scripts/ci/macho-inline-asm.py')
    block_audit = load_module('block_audit', PDX_PUBLIC / 'scripts/ci/audit-d27-block-interface.py')
    storage_meta = out / 'storage'

    print(f'Stage3 page mode: {"16K" if IS_16K else "4K"} | TREE={TREE} | REFERENCE={REFERENCE}', flush=True)
    if IS_16K and not (_PAGE_MODE_FILE.is_file() and _PAGE_MODE_FILE.read_text().strip() == '1'):
        raise RuntimeError(f'IS_16K enabled but {_PAGE_MODE_FILE} is not 1')
    c_rec = load_obj_record(XNU_OBJ / 'osfmk/DEVELOPMENT/startup.o.json')
    bsd_rec = load_obj_record(XNU_OBJ / 'bsd/DEVELOPMENT/bsd_init.o.json')
    cpp_rec = load_obj_record(XNU_OBJ / 'iokit/DEVELOPMENT/IOPlatformExpert.cpo.json')
    tools_bin = Path(cpp_rec['arguments'][0]).parent
    objcopy = tools_bin / 'llvm-objcopy' if (tools_bin / 'llvm-objcopy').is_file() else Path(shutil.which('llvm-objcopy'))
    ar = tools_bin / 'llvm-ar' if (tools_bin / 'llvm-ar').is_file() else Path(shutil.which('llvm-ar'))
    nm = tools_bin / 'llvm-nm' if (tools_bin / 'llvm-nm').is_file() else Path(shutil.which('llvm-nm'))

    # 1. Stage late-registration IOBlockStorageDevice.cpp + normalized sources
    src_dir = out / 'src'
    iobs_orig = (TREE / 'refer/IOStorageFamily/IOBlockStorageDevice.cpp').read_text()
    if iobs_orig.count(REGISTRATION_MACRO) != 1:
        raise RuntimeError('IOBlockStorageDevice.cpp registration macro mismatch')
    def _write_if_changed_early(dst_path: Path, content: str) -> Path:
        dst_path.parent.mkdir(parents=True, exist_ok=True)
        if not dst_path.is_file() or dst_path.read_text() != content:
            dst_path.write_text(content)
        return dst_path

    iobs_src = _write_if_changed_early(
        src_dir / 'IOBlockStorageDevice.cpp',
        _replace_once(iobs_orig, REGISTRATION_MACRO, LATE_REGISTRATION, 'late block storage registration'),
    )

    def copy_norm(src_path: Path, dst_name: str = None) -> Path:
        dst = src_dir / (dst_name or src_path.name)
        text, _ = inline_asm.normalize(src_path.read_text())
        if src_path == SHENG / 'package/BootReset.c':
            patch = Path(__file__).with_name('BootReset-pages.patch').resolve()
            text = subprocess.run(['patch', '-s', '--batch', '--fuzz=0', '-o', '-', '-r', '-', str(src_path)],
                                  input=patch.read_text(), text=True, check=True, stdout=subprocess.PIPE).stdout
        return _write_if_changed_early(dst, text)

    # Trusted key RootAnchor.c
    key_bytes = (CLEAN / 'out/d27-owner-policies/OS/trusted-key.bin').read_bytes()
    if len(key_bytes) != 395:
        raise ValueError(f'Unexpected trusted-key size: {len(key_bytes)}')
    root_anchor = _write_if_changed_early(
        src_dir / 'RootAnchor.c',
        '#include <stdint.h>\nconst uint8_t verified_root_key[395] = {' +
        ','.join(str(b) for b in key_bytes) + '};\n',
    )

    # Sony / BootLog weak fallbacks for unused subsystems in Stage 3
    weak_c = src_dir / 'SonyWeakDefaults.c'
    _write_if_changed_early(weak_c, '''#include <stdint.h>
#include <stddef.h>
typedef struct IOLock IOLock;
extern IOLock *IOLockAlloc(void);
extern void IOLockFree(IOLock *);
extern void IOLockLock(IOLock *);
extern void IOLockUnlock(IOLock *);

static IOLock *g_sony_cfg_lock = NULL;
__attribute__((weak)) int sony_shared_config_lock(void) {
    IOLock *cur = __atomic_load_n(&g_sony_cfg_lock, __ATOMIC_ACQUIRE);
    if (!cur) {
        IOLock *cand = IOLockAlloc();
        if (!cand) return 12;
        if (!__atomic_compare_exchange_n(&g_sony_cfg_lock, &cur, cand, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            IOLockFree(cand);
        } else {
            cur = cand;
        }
    }
    IOLockLock(cur);
    return 0;
}
__attribute__((weak)) void sony_shared_config_unlock(void) {
    IOLock *cur = __atomic_load_n(&g_sony_cfg_lock, __ATOMIC_ACQUIRE);
    if (cur) IOLockUnlock(cur);
}

void boot_progress_poll(void) {}
const char *boot_progress_tag(void) { return "pdx234-clean-stage3"; }
int sony069_wifi_verify_firmware(const char *n, const uint8_t *d, size_t s) { (void)n; return (d && s >= 4096) ? 0 : -1; }
void sheng_dump_user_backtrace(const char *tag) { (void)tag; }
void sheng_dump_user_strings(const char *tag) { (void)tag; }
void (*sheng_user_fault_hook)(int, const int64_t *, unsigned) = NULL;
void (*sheng_unnest_hook)(uint64_t, uint64_t) = NULL;
uint64_t sheng_sb_wait_tid = 0;
void (*sheng_sb_wait_hook)(unsigned, uint64_t, unsigned, int, uint32_t) = NULL;
''')

    # 2. Build Storage Reference object & check 190-slot PAC layout
    # Sony Stage 3 RootLayout.h overlay (heap gScratch + GPT partition label "unixnu")
    ufs_hdr_dir = out / 'headers/ufs'
    ufs_hdr_dir.mkdir(parents=True, exist_ok=True)
    rl_text = (SHENG_UFS / 'RootLayout.h').read_text()
    rl_old_scratch = 'static uint8_t gScratch[kDataMax];'
    rl_new_scratch = '''#if defined(SONY_UFS_HEAP_SCRATCH) && SONY_UFS_HEAP_SCRATCH
static uint8_t *gScratch = nullptr;
#else
static uint8_t gScratch[kDataMax];
#endif'''
    if rl_text.count(rl_old_scratch) != 1:
        raise RuntimeError('Unexpected gScratch in ShengUfs/RootLayout.h')
    rl_text = rl_text.replace(rl_old_scratch, rl_new_scratch)
    rl_old_wanted = 'static const char wanted[] = "userdata";'
    if rl_text.count(rl_old_wanted) != 1:
        raise RuntimeError('Unexpected wanted in ShengUfs/RootLayout.h')
    rl_text = rl_text.replace(rl_old_wanted, 'static const char wanted[] = "unixnu";')
    (ufs_hdr_dir / 'RootLayout.h').write_text(rl_text)

    import c41_hwm
    rc_text = (SHENG_UFS / 'RootCommands.h').read_text()
    recovery=os.environ.get("PDX_UFS_RECOVERY","0")
    if recovery not in ("0","1"): raise ValueError("PDX_UFS_RECOVERY")
    if recovery=="1":
        from ufs_v2.recovery import patch
        rc_text=patch(rc_text)
    rc_old_rd = '    status = hostScsiDir (slot, lun, cdb, 10, 2, blocks * 4096U, 1000000, &scsi, prds ? prd : nullptr, prds, prds ? dst : nullptr);'
    rc_new_rd = '    status = hostScsiDir (slot, lun, cdb, 10, 2, blocks * 4096U, 5000000, &scsi, prds ? prd : nullptr, prds, prds ? dst : nullptr);'
    if rc_text.count(rc_old_rd) != 1:
        raise RuntimeError('Unexpected hostScsiDir read call in ShengUfs/RootCommands.h')
    (ufs_hdr_dir / 'RootCommands.h').write_text(c41_hwm.ufs(rc_text.replace(rc_old_rd, rc_new_rd, 1)))

    storage_inc = [
        '-I', str(ufs_hdr_dir),
        '-I', str(TREE / 'build/storage-abi/include'),
        '-I', str(TREE / '.cache/xnu-work/osfmk'),
        '-I', str(MAINLINE / 'kits/VerifiedRoot/include'),
        '-I', str(MAINLINE / 'drivers/VirtioMmioBlock'),
        '-I', str(MAINLINE / 'drivers/RamBlock'),
        '-I', str(SHENG_UFS),
        '-I', str(PDX_PUBLIC / 'ci/ufs'),
        '-I', str(SEL / 'radio'),
        '-I', str(SHENG / 'package'),
    ]
    ref_obj = storage_meta / 'IOBlockStorageDevice.reference.o'
    ref_cmd = build_cmd_from_record(
        cpp_rec, TREE / 'refer/IOStorageFamily/IOBlockStorageDevice.cpp', ref_obj,
        storage_inc, {}, ['-Wno-missing-designated-field-initializers', '-Wno-unused-function', '-Wno-shadow-header'])
    run_cmd(ref_cmd, Path(cpp_rec['directory']), out / 'logs/iobs-ref.log')
    audit_json = storage_meta / 'interface-audit.json'
    iface = block_audit.audit(KERNELCACHE, ref_obj, PDX_PUBLIC / 'ci/XnuPrelink')
    audit_json.write_text(json.dumps(iface, indent=2) + '\n')
    print(f"IOBlockStorageDevice audit: class={iface['class']} slots={iface['method_slots']} pac={iface['pac_layout_matches']}", flush=True)

    # 2b. Prepare Stage 3 fault probe + sleh/systemcalls/kern_exit diagnostic sources
    fp_text = (SHENG / 'package/BootFaultProbe.c').read_text()
    fp_old_cap = """ uint64_t pc,lr,sp,fp,esr,far,slide,x[29];
};
static struct boot_fault_record faults[8];
static unsigned fault_lock,fault_count;"""
    fp_new_cap = """ uint64_t thr,pc,lr,sp,fp,esr,far,slide,x[29];
};
static struct boot_fault_record faults[16], first_pid1_fault;
static unsigned fault_lock,fault_count,pid1_abort_count;"""
    assert fp_text.count(fp_old_cap) == 1, 'Unexpected BootFaultProbe capture globals'
    fp_text = fp_text.replace(fp_old_cap, fp_new_cap, 1)

    fp_old_mid = """ f->valid=0;f->pid=proc_selfpid();proc_selfname(f->name,sizeof(f->name));"""
    fp_new_mid = """ f->valid=0;f->pid=proc_selfpid();f->thr=(uint64_t)current_thread();proc_selfname(f->name,sizeof(f->name));"""
    assert fp_text.count(fp_old_mid) == 1, 'Unexpected BootFaultProbe capture init'
    fp_text = fp_text.replace(fp_old_mid, fp_new_mid, 1)
    fp_text = fp_text.replace('&faults[fault_count++%8]', '&faults[fault_count++%16]', 1)
    fp_text = fp_text.replace('n<8 && n<fault_count', 'n<16 && n<fault_count', 1)
    fp_text = fp_text.replace('faults[(fault_count-1-n)%8]', 'faults[(fault_count-1-n)%16]', 1)

    fp_old_end = """ f->valid=1;
 __atomic_store_n(&fault_lock,0,__ATOMIC_RELEASE);"""
    fp_new_end = """ f->valid=1;
 if (f->pid == 1) {
  ++pid1_abort_count;
  if (!first_pid1_fault.valid) first_pid1_fault = *f;
 }
 __atomic_store_n(&fault_lock,0,__ATOMIC_RELEASE);"""
    assert fp_text.count(fp_old_end) == 1, 'Unexpected BootFaultProbe capture end'
    fp_text = fp_text.replace(fp_old_end, fp_new_end, 1)

    fp_append_fn = r"""

void stage3_append_fault_summary(int pid, char *out, unsigned long capacity) {
 struct boot_fault_record f={0}, f1={0};
 unsigned ab=0;
 uint64_t cur_thr=(uint64_t)current_thread();
 if(__atomic_exchange_n(&fault_lock,1,__ATOMIC_ACQUIRE))return;
 for(unsigned n=0;n<16 && n<fault_count;++n) {
  struct boot_fault_record *candidate=&faults[(fault_count-1-n)%16];
  if(candidate->valid && candidate->pid==pid){
   if(!f.valid)f=*candidate;
   if(candidate->thr==cur_thr){f=*candidate;break;}
  }
 }
 f1=first_pid1_fault;
 ab=pid1_abort_count;
 __atomic_store_n(&fault_lock,0,__ATOMIC_RELEASE);
 unsigned long used=strlen(out);
 if(used>=capacity)return;
 if(!f.valid && pid==proc_selfpid()) {
  arm_saved_state_t *state=find_user_regs(current_thread());
  if(state && is_saved_state64(state)) {
   f.valid=1;f.pid=pid;proc_selfname(f.name,sizeof(f.name));
   f.pc=(uint64_t)get_saved_state_pc(state);f.lr=(uint64_t)get_saved_state_lr(state);
   f.sp=(uint64_t)get_saved_state_sp(state);f.fp=(uint64_t)get_saved_state_fp(state);
   f.slide=current_task()->task_shared_region_slide;
   for(unsigned i=0;i<29;++i)f.x[i]=(uint64_t)get_saved_state_reg(state,i);
  }
 }
 if(!f.valid){snprintf(out+used,capacity-used,"\nEL0(ab=%u) unavailable",ab);return;}
 uint32_t insn=0;
 uint64_t frames[12]={0},frame=f.fp;
 int insn_err=-1,img_err=-1;unsigned depth=0;
 struct user64_dyld_all_image_infos info={0};
 struct user64_dyld_image_info img={0};char img_path[64]={0};
 if(pid==proc_selfpid()) {
  insn_err=copyin(f.pc,&insn,sizeof(insn));
  img_err=copyin(task_get_all_image_info_addr(current_task()),&info,sizeof(info));
  if(!img_err && info.infoArrayCount && info.infoArray) {
   unsigned long copied=0;
   img_err=copyin(info.infoArray,&img,sizeof(img));
   if(!img_err && copyinstr(img.imageFilePath,img_path,sizeof(img_path),&copied))img_path[0]=0;
  }
  for(;depth<6 && frame && !(frame&15);++depth) {
   uint64_t pair[2];
   if(copyin(frame,pair,sizeof(pair)))break;
   frames[depth*2]=pair[0];frames[depth*2+1]=pair[1];
   if(pair[0]<=frame || pair[0]-frame>1048576){++depth;break;}
   frame=pair[0];
  }
 }
 if(!strcmp(f.name,"CommCenter")){
  extern void bb_fault62(int,unsigned long long,unsigned long long,unsigned long long,unsigned long long,unsigned long long,unsigned long long);
  #define UNSLIDE62(v) (((v)&0xfffffffffULL)>f.slide?((v)&0xfffffffffULL)-f.slide:0ULL)
  bb_fault62(pid,(unsigned long long)f.x[0],UNSLIDE62(f.pc),UNSLIDE62(f.lr),UNSLIDE62(frames[1]),UNSLIDE62(frames[3]),UNSLIDE62(frames[5]));
  #undef UNSLIDE62
 }
 char rsn[180]={0};
 if((ab==0 || pid!=1) && pid==proc_selfpid()) boot_progress_exit_reason(pid,6,rsn,sizeof(rsn));
 snprintf(out+used,capacity-used,
  "\nEL0(ab=%u) PC=%llx LR=%llx SP=%llx FP=%llx"
  "\nESR=%llx FAR=%llx +sr=%llx INSN=%x(e%d)"
  "\nx0=%llx x1=%llx x2=%llx x3=%llx x20=%llx x21=%llx"
  "\nubt=%u %llx %llx %llx %llx %llx %llx"
  "\nimg0=%llx(e%d) %.56s%s%.160s",
  ab,f.pc,f.lr,f.sp,f.fp,
  f.esr,f.far,f.slide,insn,insn_err,
  f.x[0],f.x[1],f.x[2],f.x[3],f.x[20],f.x[21],
  depth,frames[1],frames[3],frames[5],frames[7],frames[9],frames[11],
  img.imageLoadAddress,img_err,img_path,rsn[0]?"\nrsn=":"",rsn);
 used=strlen(out);
 if(pid==1 && used<capacity && f1.valid && (f1.pc!=f.pc || f1.far!=f.far || f1.esr!=f.esr)) {
  snprintf(out+used,capacity-used,"\nF1 PC=%llx LR=%llx ESR=%llx FAR=%llx",f1.pc,f1.lr,f1.esr,f1.far);
 }
}
"""
    stage3_fault_probe_c = src_dir / 'BootFaultProbe.c'
    stage3_fault_probe_c.write_text(fp_text + fp_append_fn)

    sleh_text = (TREE / '.cache/xnu-work/osfmk/arm64/sleh.c').read_text()
    sleh_old_hdr = '#include <kern/boot_progress.h>'
    sleh_new_hdr = '''#include <kern/boot_progress.h>
#undef boot_progress_user_breakpoint
#undef boot_progress_user_abort
extern void boot_progress_user_breakpoint(void *, unsigned);
extern void boot_progress_user_abort(void *, unsigned, uint64_t);'''
    assert sleh_text.count(sleh_old_hdr) == 1, 'Unexpected sleh.c header'
    stage3_sleh_c = src_dir / 'sleh.c'
    stage3_sleh_c.write_text(c41_hwm.exception_entries(sleh_text.replace(sleh_old_hdr, sleh_new_hdr, 1)))

    sys_text = (SEL / 'native/systemcalls.c').read_text()
    sys_norm, _ = inline_asm.normalize(sys_text)
    sys_old_glob = 'unsigned pdx_launchd_last_code, pdx_launchd_last_error, pdx_launchd_repeat;'
    sys_new_glob = '''unsigned pdx_launchd_last_code, pdx_launchd_last_error, pdx_launchd_repeat;
volatile uint64_t pdx_launchd_syscalls;'''
    assert sys_norm.count(sys_old_glob) == 1, 'Unexpected systemcalls.c globals'
    sys_norm = sys_norm.replace(sys_old_glob, sys_new_glob, 1)
    sys_old_pid1 = '	if (pid == 1) {'
    sys_new_pid1 = '''	if (pid == 1) {
		__atomic_fetch_add(&pdx_launchd_syscalls, 1ULL, __ATOMIC_RELAXED);'''
    assert sys_norm.count(sys_old_pid1) == 1, 'Unexpected systemcalls.c pid == 1'
    sys_norm = sys_norm.replace(sys_old_pid1, sys_new_pid1, 1)
    sys_old_err = '\tif (pid == 1 && error) pdx_launchd_error(code, error, uthread->uu_arg[0]);'
    sys_new_err = r'''	if (pid == 1 && error) {
		if (code == 5 || code == 398 || code == 338 || code == 340 || code == 33) {
			char pbuf[48] = {0}, lbuf[80]; size_t got = 0;
			if (!copyinstr(uthread->uu_arg[0], pbuf, sizeof(pbuf), &got)) {
				int ln = snprintf(lbuf, sizeof(lbuf), "%u:%d(%s) ", code, error, pbuf);
				if (ln > 0 && ln < (int)sizeof(lbuf) && !__atomic_exchange_n(&pdx_launchd_guard, 1u, __ATOMIC_ACQUIRE)) {
					pdx_launchd_last_code = code; pdx_launchd_last_error = (unsigned)error; pdx_launchd_repeat = 1;
					pdx_launchd_append(pdx_launchd_errors, sizeof(pdx_launchd_errors), lbuf, (unsigned)ln);
					__atomic_store_n(&pdx_launchd_guard, 0u, __ATOMIC_RELEASE);
				}
			} else {
				pdx_launchd_error(code, error, uthread->uu_arg[0]);
			}
		} else if (code == 202 && uthread->uu_arg[1] > 0 && uthread->uu_arg[1] <= 8) {
			int mib[4] = {0}; unsigned cnt = uthread->uu_arg[1] > 4 ? 4 : (unsigned)uthread->uu_arg[1];
			char lbuf[64];
			if (!copyin(uthread->uu_arg[0], mib, cnt * sizeof(int))) {
				int ln = snprintf(lbuf, sizeof(lbuf), "202:%d(%d.%d.%d.%d/%u) ", error, mib[0], cnt>1?mib[1]:0, cnt>2?mib[2]:0, cnt>3?mib[3]:0, (unsigned)uthread->uu_arg[1]);
				if (ln > 0 && ln < (int)sizeof(lbuf) && !__atomic_exchange_n(&pdx_launchd_guard, 1u, __ATOMIC_ACQUIRE)) {
					pdx_launchd_last_code = code; pdx_launchd_last_error = (unsigned)error; pdx_launchd_repeat = 1;
					pdx_launchd_append(pdx_launchd_errors, sizeof(pdx_launchd_errors), lbuf, (unsigned)ln);
					__atomic_store_n(&pdx_launchd_guard, 0u, __ATOMIC_RELEASE);
				}
			} else {
				pdx_launchd_error(code, error, uthread->uu_arg[0]);
			}
		} else {
			pdx_launchd_error(code, error, uthread->uu_arg[0]);
		}
	}
	if (code == 381 && error == 0 && uthread->uu_arg[1] == 90) {
		extern int pdx_layout_enabled(void);
		extern int pdx_layout_pid_match(int pid);
		extern volatile unsigned pdx_layout_amfi_cnt;
		extern int pdx_fp_ui_enabled(void);
		extern int pdx_fp_pid_match(int pid);
		int is_cc130b = !strcmp(proc->p_comm, "CommCenter");
		int is_lay78 = (!is_cc130b && pdx_layout_enabled() && pdx_layout_pid_match(proc_pid(proc)));
		int is_fp3a  = (!is_cc130b && !is_lay78 && pdx_fp_ui_enabled() && pdx_fp_pid_match(proc_pid(proc)));
		if (is_cc130b || is_lay78 || is_fp3a) {
			char pol130b[5] = {0};
			struct { uint64_t in_f; user_addr_t out_p; } amfi130b = {0, 0};
			uint64_t out_f130b = 0;
			if (!copyin(uthread->uu_arg[0], pol130b, sizeof(pol130b)) &&
			    !memcmp(pol130b, "AMFI", 5) &&
			    uthread->uu_arg[2] &&
			    !copyin(uthread->uu_arg[2], &amfi130b, sizeof(amfi130b)) &&
			    amfi130b.out_p &&
			    !copyin(amfi130b.out_p, &out_f130b, sizeof(out_f130b))) {
				out_f130b |= 0x63ULL;
				if (!copyout(&out_f130b, amfi130b.out_p, sizeof(out_f130b))) {
					if (is_cc130b) {
						extern volatile unsigned pdx_cc_amfi130b;
						__atomic_fetch_add(&pdx_cc_amfi130b, 1u, __ATOMIC_RELAXED);
					} else {
						__atomic_fetch_add(&pdx_layout_amfi_cnt, 1u, __ATOMIC_RELAXED);
					}
				}
			}
		}
	}'''
    if CAM_DYLIB:  # NM-CAM-C1e: AMFI dyld policy allow-list for the camera processes
        _c1e_old = '\t\tif (is_cc130b || is_lay78 || is_fp3a) {\n'
        _c1e_new = (
            '\t\textern int pdx_cam_enabled(void);\n'
            '\t\tint is_cam1e = (!is_cc130b && !is_lay78 && !is_fp3a && pdx_cam_enabled() &&\n'
            '\t\t    (!strcmp(proc->p_comm, "cameracaptured") || !strcmp(proc->p_comm, "Camera")));\n'
            '\t\tif (is_cc130b || is_lay78 || is_fp3a || is_cam1e) {\n')
        assert sys_new_err.count(_c1e_old) == 1, 'c1e amfi anchor'
        sys_new_err = sys_new_err.replace(_c1e_old, _c1e_new, 1)
        _c1e_old2 = '\t\t\t\t\t} else {\n\t\t\t\t\t\t__atomic_fetch_add(&pdx_layout_amfi_cnt, 1u, __ATOMIC_RELAXED);\n'
        _c1e_new2 = ('\t\t\t\t\t} else {\n'
                     '\t\t\t\t\t\tif (is_cam1e) printf("[pdx-cam] c1e amfi allow %s pid=%d\\n", proc->p_comm, proc_pid(proc));\n'
                     '\t\t\t\t\t\t__atomic_fetch_add(&pdx_layout_amfi_cnt, 1u, __ATOMIC_RELAXED);\n')
        assert sys_new_err.count(_c1e_old2) == 1, 'c1e amfi cnt anchor'
        sys_new_err = sys_new_err.replace(_c1e_old2, _c1e_new2, 1)
    assert sys_norm.count(sys_old_err) == 1, 'Unexpected systemcalls.c error hook'
    stage3_systemcalls_c = src_dir / 'systemcalls.c'
    stage3_systemcalls_c.write_text(sys_norm.replace(sys_old_err, sys_new_err, 1))

    ke_text = (SEL / 'native/kern_exit.c').read_text()
    ke_norm, _ = inline_asm.normalize(ke_text)
    ke_old = """	if (p == initproc) {
		if (strnstr(p->p_name, "preinit", sizeof(p->p_name))) {
			prefix_str = "LTE preinit process exited";
		} else if (initproc_spawned) {
			prefix_str = "initproc exited";
		} else {
			prefix_str = "initproc failed to start";
		}
	} else {"""
    ke_new = r"""	extern void stage3_append_fault_summary(int, char *, unsigned long);
	extern char pdx_launchd_errors[257], pdx_launchd_text[769], pdx_launchd_before[1537], pdx_launchd_send[1025];
	extern unsigned pdx_launchd_last_code, pdx_launchd_last_error, pdx_launchd_repeat;
	extern volatile uint64_t pdx_launchd_syscalls;
	char stage3_diag_buf[1400];
	if (p == initproc) {
		if (strnstr(p->p_name, "preinit", sizeof(p->p_name))) {
			prefix_str = "LTE preinit process exited";
		} else if (initproc_spawned) {
			prefix_str = "initproc exited";
		} else {
			prefix_str = "initproc failed to start";
		}
		snprintf(stage3_diag_buf, sizeof(stage3_diag_buf), "%s", prefix_str);
		stage3_append_fault_summary(proc_getpid(p), stage3_diag_buf, sizeof(stage3_diag_buf));
		size_t diag_used = strlen(stage3_diag_buf);
		if (diag_used + 32 < sizeof(stage3_diag_buf)) {
			const char *etxt = pdx_launchd_errors;
			size_t elen = strnlen(etxt, 256);
			if (elen > 180) etxt += elen - 180;
			const char *ltxt = pdx_launchd_text[0] ? pdx_launchd_text : pdx_launchd_before;
			size_t lcap = pdx_launchd_text[0] ? 768 : 1536;
			size_t llen = strnlen(ltxt, lcap);
			if (llen > 140) ltxt += llen - 140;
			const char *stxt = pdx_launchd_send;
			size_t slen = strnlen(stxt, 1024);
			if (slen > 100) stxt += slen - 100;
			snprintf(stage3_diag_buf + diag_used, sizeof(stage3_diag_buf) - diag_used,
			    "\nsysc=%llu last=%u:%u(x%u) err=%s\nlog=%s%s%s",
			    (unsigned long long)pdx_launchd_syscalls,
			    pdx_launchd_last_code, pdx_launchd_last_error, pdx_launchd_repeat,
			    etxt, ltxt, stxt[0] ? "\nsnd=" : "", stxt);
		}
		printf("[stage3-initproc-exit] %s\n", stage3_diag_buf);
		prefix_str = stage3_diag_buf;
	} else {"""
    assert ke_norm.count(ke_old) == 1, 'Unexpected kern_exit.c initproc block'
    ke_norm = ke_norm.replace(ke_old, ke_new, 1)
    ke_exit_old = """\t/* Bring-up: why the home-screen processes exit (the abort message travels in the exit reason). */
\tif (!strcmp(p->p_name, "chronod") || !strcmp(p->p_name, "backboardd") || !strcmp(p->p_name, "SpringBoard")) {"""
    ke_exit_new = r"""	/* Stage 3: capture EL0 backtrace + Swift/abort context for any user crash signal (ILL/TRAP/ABRT/BUS/SEGV). */
	{
		unsigned sig_nr = (unsigned)(WTERMSIG(rv));
		if (p != initproc && (sig_nr == 4 || sig_nr == 5 || sig_nr == 6 || sig_nr == 10 || sig_nr == 11)) {
			extern void stage3_append_fault_summary(int, char *, unsigned long);
			char pfault[768];
			snprintf(pfault, sizeof(pfault), "[stage3-proc-fault] %s[%d] rv=0x%x sig=%u",
			    p->p_name, proc_getpid(p), rv, sig_nr);
			stage3_append_fault_summary(proc_getpid(p), pfault, sizeof(pfault));
			printf("%s\n", pfault);
		}
	}
	/* Bring-up: why the home-screen processes exit (the abort message travels in the exit reason). */
	if (!strcmp(p->p_name, "chronod") || !strcmp(p->p_name, "backboardd") || !strcmp(p->p_name, "SpringBoard") || !strcmp(p->p_name, "devicerecoverytool")) {"""
    assert ke_norm.count(ke_exit_old) == 1, 'Unexpected kern_exit.c sheng-exit block'

    # NM-R31: system-wide user-space health ledger (failed paths, process exits, per-process CPU).
    health_decl = """/* NM-R31 */
extern void native_health_exit(proc_t, int);
"""
    health_c = r"""
/* NM-R31 health ledger. Always on from boot; dumped over USB by "HEALTH PATHS|EXITS|CPU <start>". */
#include <sys/bsdtask_info.h>
#define NH_PATHS 8192
#define NH_EXITS 192
struct nh_path { uint32_t count, hash, err; uint16_t code; char name[18]; char path[160]; };
struct nh_exit { uint32_t exits, crashes, ns; int rv, pid; uint64_t code, first_us, last_us; char name[34]; };
#ifndef PDX_NO_PATH_LEDGER
static struct nh_path nh_paths[NH_PATHS];
#endif
static struct nh_exit nh_exits[NH_EXITS];
static uint32_t nh_lock_word, nh_path_drop, nh_exit_drop;
extern char *proc_name_address(void *);

static bool
nh_lock(void)
{
	for (unsigned i = 0; i < 4000; i++) {
		if (!__atomic_exchange_n(&nh_lock_word, 1u, __ATOMIC_ACQUIRE)) {
			return true;
		}
	}
	return false;
}

static void
nh_unlock(void)
{
	__atomic_store_n(&nh_lock_word, 0u, __ATOMIC_RELEASE);
}

static uint64_t
nh_us(uint64_t abs)
{
	uint64_t ns = 0;
	absolutetime_to_nanoseconds(abs, &ns);
	return ns / 1000;
}

/* NM-R33 c1: shader-cache miss proxy. Only failing path syscalls on NativeAdrenoMetal cache paths are kept;
 * class 0 /Library air-v3, 1 /var/tmp air-v3, 2 NativeAdrenoMetalV2-air-cache, 3 other .nmir3/air-cache. */
#define NH_CACHE 48
struct nh_cache { char name[18]; uint32_t n[4]; uint64_t first_us, last_us; };
static struct nh_cache nh_caches[NH_CACHE];
static uint32_t nh_cache_drop;
#ifndef PDX_NO_PATH_LEDGER
static bool
nh_has(const char *s, const char *k)
{
	for (; *s; s++) {
		unsigned i = 0;
		while (k[i] && s[i] == k[i]) {
			i++;
		}
		if (!k[i]) {
			return true;
		}
	}
	return false;
}

void native_health_path(void *, int, uint64_t, uint32_t);
void
native_health_path(void *p, int code, uint64_t uptr, uint32_t err)
{
	char path[160];
	size_t got = 0;
	bzero(path, sizeof(path));
	int e = copyinstr((user_addr_t)uptr, path, sizeof(path), &got);
	if (e != 0 && e != ENAMETOOLONG) {
		return;
	}
	path[sizeof(path) - 1] = 0;
	unsigned cls = nh_has(path, "NativeAdrenoMetalV2-air-cache") ? 2 :
	    nh_has(path, "air-v3") ? (strncmp(path, "/Library/", 9) ? 1 : 0) :
	    (nh_has(path, ".nmir3") || nh_has(path, "air-cache")) ? 3 : 4;
	if (cls > 3) {
		return;
	}
	char name[18];
	bzero(name, sizeof(name));
	strlcpy(name, proc_name_address(p), sizeof(name));
	{
		uint64_t now = nh_us(mach_absolute_time());
		if (!nh_lock()) {
			__atomic_fetch_add(&nh_cache_drop, 1u, __ATOMIC_RELAXED);
			return;
		}
		unsigned c;
		for (c = 0; c < NH_CACHE; c++) {
			struct nh_cache *s = &nh_caches[c];
			if (!s->name[0]) {
				memcpy(s->name, name, sizeof(name));
				s->first_us = now;
			} else if (strncmp(s->name, name, sizeof(name))) {
				continue;
			}
			s->n[cls]++;
			s->last_us = now;
			break;
		}
		if (c == NH_CACHE) {
			nh_cache_drop++;
		}
		nh_unlock();
	}
	uint32_t h = 2166136261u;
	for (unsigned i = 0; i < sizeof(name) && name[i]; i++) {
		h = (h ^ (uint8_t)name[i]) * 16777619u;
	}
	for (unsigned i = 0; i < sizeof(path) && path[i]; i++) {
		h = (h ^ (uint8_t)path[i]) * 16777619u;
	}
	h = (h ^ (uint32_t)code) * 16777619u;
	if (!nh_lock()) {
		__atomic_fetch_add(&nh_path_drop, 1u, __ATOMIC_RELAXED);
		return;
	}
	unsigned k;
	for (k = 0; k < 16; k++) {
		struct nh_path *s = &nh_paths[(h + k) % NH_PATHS];
		if (!s->count) {
			s->hash = h;
			s->code = (uint16_t)code;
			memcpy(s->name, name, sizeof(name));
			memcpy(s->path, path, sizeof(path));
		} else if (s->hash != h || s->code != (uint16_t)code || strncmp(s->name, name, sizeof(name)) ||
		    strncmp(s->path, path, sizeof(path))) {
			continue;
		}
		s->count++;
		s->err = err;
		break;
	}
	if (k == 16) {
		nh_path_drop++;
	}
	nh_unlock();
}
#endif

void
native_health_exit(proc_t p, int rv)
{
	char name[34];
	bzero(name, sizeof(name));
	strlcpy(name, p->p_name[0] ? p->p_name : p->p_comm, sizeof(name));
	uint32_t ns = 0;
	uint64_t code = 0;
	if (p->p_exit_reason != OS_REASON_NULL) {
		ns = p->p_exit_reason->osr_namespace;
		code = p->p_exit_reason->osr_code;
	}
	uint64_t now = nh_us(mach_absolute_time());
	if (!nh_lock()) {
		__atomic_fetch_add(&nh_exit_drop, 1u, __ATOMIC_RELAXED);
		return;
	}
	unsigned i;
	for (i = 0; i < NH_EXITS; i++) {
		struct nh_exit *s = &nh_exits[i];
		if (!s->exits) {
			memcpy(s->name, name, sizeof(name));
			s->first_us = now;
		} else if (strncmp(s->name, name, sizeof(name))) {
			continue;
		}
		s->exits++;
		if (WIFSIGNALED(rv)) {
			s->crashes++;
		}
		s->rv = rv;
		s->pid = proc_getpid(p);
		s->ns = ns;
		s->code = code;
		s->last_us = now;
		break;
	}
	if (i == NH_EXITS) {
		nh_exit_drop++;
	}
	nh_unlock();
}

struct nh_out { char *buf; unsigned cap, len, index, start, next; };

static int
nh_cpu_row(proc_t p, void *arg)
{
	struct nh_out *o = (struct nh_out *)arg;
	unsigned index = o->index++;
	if (index < o->start || o->next) {
		return PROC_RETURNED;
	}
	if (o->len + 160 >= o->cap) {
		o->next = index;
		return PROC_RETURNED;
	}
	struct proc_taskinfo_internal ti;
	bzero(&ti, sizeof(ti));
	fill_taskprocinfo(proc_task(p), &ti);
	o->len += (unsigned)scnprintf(o->buf + o->len, o->cap - o->len, "C\t%d\t%s\t%llu\t%llu\t%d\n", proc_getpid(p),
	    p->p_name[0] ? p->p_name : p->p_comm, (unsigned long long)nh_us(ti.pti_total_user),
	    (unsigned long long)nh_us(ti.pti_total_system), ti.pti_threadnum);
	return PROC_RETURNED;
}

// HEALTH IO: bytes this process sent to the disk / dirtied since it started. Read only.
extern volatile uint32_t pdx_io_ring[32], pdx_io_head;
static int
nh_io_row(proc_t p, void *arg)
{
	struct nh_out *o = (struct nh_out *)arg;
	unsigned index = o->index++;
	if (index < o->start || o->next) {
		return PROC_RETURNED;
	}
	if (o->len + 160 >= o->cap) {
		o->next = index;
		return PROC_RETURNED;
	}
	rusage_info_current ri;
	bzero(&ri, sizeof(ri));
	gather_rusage_info(p, &ri, RUSAGE_INFO_CURRENT);
	o->len += (unsigned)scnprintf(o->buf + o->len, o->cap - o->len, "I\t%d\t%s\t%llu\t%llu\n", proc_getpid(p),
	    p->p_name[0] ? p->p_name : p->p_comm, ri.ri_diskio_byteswritten, ri.ri_logical_writes);
	return PROC_RETURNED;
}

unsigned native_health_dump(const char *, unsigned, char *, unsigned);
unsigned
native_health_dump(const char *what, unsigned start, char *buf, unsigned cap)
{
	struct nh_out o = { .buf = buf, .cap = cap, .start = start };
	o.len = (unsigned)scnprintf(buf, cap, "HEALTH %s uptime_us=%llu path_drop=%u exit_drop=%u\n", what,
	    (unsigned long long)nh_us(mach_absolute_time()), nh_path_drop, nh_exit_drop);
	if (!strcmp(what, "RESET")) {
		if (nh_lock()) {
#ifndef PDX_NO_PATH_LEDGER
			memset(nh_paths, 0, sizeof(nh_paths));
#endif
			nh_path_drop = 0;
			nh_unlock();
		}
	} else if (!strcmp(what, "CPU")) {
		proc_iterate(PROC_ALLPROCLIST, nh_cpu_row, &o, NULL, NULL);
	} else if (!strcmp(what, "IO")) {
		for (unsigned i = 0; i < 32 && !start; i++) {
			const uint32_t v = pdx_io_ring[(pdx_io_head + i) % 32];
			o.len += (unsigned)scnprintf(buf + o.len, cap - o.len, "%u+%u ", v >> 8, v & 255);
		}
		proc_iterate(PROC_ALLPROCLIST, nh_io_row, &o, NULL, NULL);
	} else if (!strcmp(what, "CACHE")) {
		o.len += (unsigned)scnprintf(buf + o.len, cap - o.len, "cache_drop=%u\n", nh_cache_drop);
		for (unsigned i = 0; i < NH_CACHE; i++) {
			struct nh_cache *s = &nh_caches[i];
			if (s->name[0] && o.len + 160 < cap) {
				o.len += (unsigned)scnprintf(buf + o.len, cap - o.len, "C\t%s\t%u\t%u\t%u\t%u\t%llu\t%llu\n",
				    s->name, s->n[0], s->n[1], s->n[2], s->n[3],
				    (unsigned long long)s->first_us, (unsigned long long)s->last_us);
			}
		}
	} else if (!strcmp(what, "PATHS")) {
#ifndef PDX_NO_PATH_LEDGER
		for (unsigned i = start; i < NH_PATHS; i++) {
			if (o.len + 256 >= cap) {
				o.next = i;
				break;
			}
			struct nh_path *s = &nh_paths[i];
			if (s->count) {
				o.len += (unsigned)scnprintf(buf + o.len, cap - o.len, "P\t%u\t%s\t%u\t%u\t%.159s\n",
				    s->count, s->name, s->code, s->err, s->path);
			}
		}
#endif
	} else if (!strcmp(what, "EXITS")) {
		for (unsigned i = start; i < NH_EXITS; i++) {
			if (o.len + 160 >= cap) {
				o.next = i;
				break;
			}
			struct nh_exit *s = &nh_exits[i];
			if (s->exits) {
				o.len += (unsigned)scnprintf(buf + o.len, cap - o.len, "E\t%s\t%u\t%u\t%d\t%u\t%llu\t%d\t%llu\t%llu\n",
				    s->name, s->exits, s->crashes, s->rv, s->ns, (unsigned long long)s->code, s->pid,
				    (unsigned long long)s->first_us, (unsigned long long)s->last_us);
			}
		}
	}
	o.len += (unsigned)scnprintf(buf + o.len, cap - o.len, "next=%u\n", o.next);
	return o.len;
}
"""
    ke_exit_new = '\tnative_health_exit(p, rv);\n' + ke_exit_new
    ke_final = ke_norm.replace(ke_exit_old, ke_exit_new, 1)
    ke_final = ke_final.replace("\tnative_health_exit(p, rv);", "\tnative_health_exit(p, rv);\n" + '    if(!strcmp(p->p_comm,"CommCenter") || !strcmp(p->p_name,"CommCenter")){\n        extern void bb_exit62(int,int,unsigned,unsigned long long,const char *,unsigned);\n        os_reason_t why62=p->p_exit_reason;\n        const char *desc62=NULL;\n        unsigned size62=0;\n        if(why62 && why62->osr_kcd_buf && why62->osr_bufsize){\n            kcdata_iter_t it62=kcdata_iter(why62->osr_kcd_buf,why62->osr_bufsize);\n            if(kcdata_iter_valid(it62) && kcdata_iter_type(it62)==KCDATA_BUFFER_BEGIN_OS_REASON){\n                it62=kcdata_iter_find_type(it62,EXIT_REASON_USER_DESC);\n                if(kcdata_iter_valid(it62)){\n                    desc62=kcdata_iter_payload(it62);size62=kcdata_iter_size(it62);\n                }\n            }\n        }\n        bb_exit62(proc_getpid(p),rv,why62?why62->osr_namespace:0,why62?why62->osr_code:0,desc62,size62);\n    }\n', 1)
    ke_hdr = '#include <sys/syscall.h>\n'
    assert ke_final.count(ke_hdr) == 1, 'Unexpected kern_exit.c include block'
    ke_final = ke_final.replace(ke_hdr, ke_hdr + health_decl, 1)
    # NM-R56: read-only file export (USB FLS/FGET) for pulling the runtime shader cache (.nmir3) off the device.
    fs_c = r"""
#include <sys/dirent.h>
#include <sys/uio.h>

unsigned native_fs_ls(const char *, unsigned, char *, unsigned);
unsigned
native_fs_ls(const char *path, unsigned start, char *buf, unsigned cap)
{
	static uint8_t fs_ents[16384];
	unsigned len = (unsigned)scnprintf(buf, cap, "FLS %s\n", path);
	unsigned next = 0, index = 0;
	vfs_context_t ctx = vfs_context_kernel();
	vnode_t vp = NULLVP;
	int error = vnode_open(path, FREAD, 0, 0, &vp, ctx);
	if (!error && vnode_vtype(vp) != VDIR) {
		error = ENOTDIR;
	}
	off_t offset = 0;
	for (int eof = 0; !error && !eof && !next;) {
		uio_t uio = uio_create(1, offset, UIO_SYSSPACE, UIO_READ);
		if (!uio) {
			error = ENOMEM;
			break;
		}
		uio_addiov(uio, CAST_USER_ADDR_T(fs_ents), sizeof(fs_ents));
		int count = 0;
		error = vnode_readdir64(vp, uio, VNODE_READDIR_EXTENDED, &eof, &count, ctx);
		uint32_t filled = (uint32_t)sizeof(fs_ents) - (uint32_t)uio_resid(uio);
		offset = uio_offset(uio);
		uio_free(uio);
		if (error || !filled) {
			break;
		}
		for (uint32_t at = 0; at + offsetof(struct direntry, d_name) < filled;) {
			struct direntry *e = (struct direntry *)(fs_ents + at);
			if (!e->d_reclen || at + e->d_reclen > filled) {
				error = EINVAL;
				break;
			}
			at += e->d_reclen;
			if (!e->d_ino || !strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) {
				continue;
			}
			unsigned i = index++;
			if (i < start) {
				continue;
			}
			if (len + 300 >= cap) {
				next = i;
				break;
			}
			len += (unsigned)scnprintf(buf + len, cap - len, "%u\t%s\n", (unsigned)e->d_type, e->d_name);
		}
	}
	if (vp) {
		vnode_close(vp, FREAD, ctx);
	}
	len += (unsigned)scnprintf(buf + len, cap - len, "err=%d next=%u\n", error, next);
	return len;
}

int native_fs_read(const char *, uint64_t, char *, unsigned, unsigned *, uint64_t *);
int
native_fs_read(const char *path, uint64_t off, char *buf, unsigned cap, unsigned *out_len, uint64_t *out_size)
{
	*out_len = 0;
	*out_size = 0;
	vfs_context_t ctx = vfs_context_kernel();
	vnode_t vp = NULLVP;
	int error = vnode_open(path, FREAD, 0, 0, &vp, ctx);
	if (!error) {
		struct vnode_attr va;
		VATTR_INIT(&va);
		VATTR_WANTED(&va, va_data_size);
		error = vnode_getattr(vp, &va, ctx);
		if (!error && vnode_vtype(vp) != VREG) {
			error = EISDIR;
		}
		if (!error) {
			uint64_t size = va.va_data_size;
			*out_size = size;
			unsigned n = off >= size ? 0 : (size - off > cap ? cap : (unsigned)(size - off));
			if (n) {
				int resid = 0;
				error = vn_rdwr(UIO_READ, vp, (caddr_t)buf, (int)n, (off_t)off, UIO_SYSSPACE, IO_NOAUTH,
				    vfs_context_ucred(ctx), &resid, vfs_context_proc(ctx));
				if (!error) {
					*out_len = n - (unsigned)resid;
				}
			}
		}
	}
	if (vp) {
		vnode_close(vp, FREAD, ctx);
	}
	return error;
}

int native_fs_write_autolock(uint32_t enabled);
static int native_fs_write_flag(const char *path, uint32_t enabled);
int
native_fs_write_autolock(uint32_t enabled)
{
	return native_fs_write_flag("/private/var/tmp/pdx_autolock_state", enabled);
}
static int
native_fs_write_flag(const char *path, uint32_t enabled)
{
	char buf[2] = { enabled ? '1' : '0', '\n' };
	vfs_context_t ctx = vfs_context_kernel();
	vnode_t vp = NULLVP;
	int error = vnode_open(path, O_CREAT | O_TRUNC | FWRITE | O_NOFOLLOW, 0644, 0, &vp, ctx);
	if (!error) {
		int resid = 0;
		error = vn_rdwr(UIO_WRITE, vp, (caddr_t)buf, 2, 0, UIO_SYSSPACE, IO_NOAUTH | IO_UNIT,
		    vfs_context_ucred(ctx), &resid, vfs_context_proc(ctx));
		if (!error && resid) {
			error = EIO;
		}
		if (!error) {
			struct vnode_attr va;
			VATTR_INIT(&va);
			VATTR_SET(&va, va_mode, 0644);
			VATTR_SET(&va, va_data_size, 2);
			error = vnode_setattr(vp, &va, ctx);
		}
		int ce = vnode_close(vp, FWRITE, ctx);
		if (!error) {
			error = ce;
		}
	}
	return error;
}
"""
    stage3_kern_exit_c = src_dir / 'kern_exit.c'
    r69_c = (Path(__file__).resolve().parent / 'stage3_r69_lsdw.c').read_text()  # NM-R69 c1
    if not HOT_DIAG:
        r69_c = ""
        health_c = "#define PDX_NO_PATH_LEDGER 1\n" + health_c
    stage3_kern_exit_c.write_text(ke_final + health_c + fs_c + r69_c)

    stage3_debug_c = src_dir / 'debug.c'
    dbg_text = (SEL / 'native/debug.c').read_text().replace('\r\n', '\n')
    dbg_helper = (
        '\n#include <kern/processor.h>\n'
        '#include <kern/recount.h>\n'
        'uint64_t sheng_cpu_idle_mach(int cpu);\n'
        'uint64_t sheng_cpu_idle_mach(int cpu) {\n'
        '    processor_t p = cpu_to_processor(cpu);\n'
        '    if (p == PROCESSOR_NULL) return 0;\n'
        '    struct recount_usage usage = {};\n'
        '    uint64_t idle = 0;\n'
        '    recount_processor_usage(&p->pr_recount, &usage, &idle);\n'
        '    return idle;\n'
        '}\n'
    )
    stage3_debug_c.write_text(c41_hwm.diagnostics(dbg_text + dbg_helper))

    # 3. Compile libShengSourceStorage.a members
    policy_defs = {
        'SONY_UFS_HEAP_SCRATCH': '1',
        'NATIVE_UFS_SOURCE_API': '1',
        'NATIVE_VERIFIED_BLOCK': '1',
        'NATIVE_VERIFIED_BLOCK_MULTI_POLICY': '1',
        'NATIVE_VERIFIED_POLICY_HANDOFF': '1',
        'NATIVE_BOOT_PROCESS_CAPTURE': '1',
        'XNU_SOURCE_STORAGE_TABLES': '"userdata"',
    }
    bsd_inc = ['-I', str(SEL / 'radio')]
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import stage3_display_builder
    import stage3_gpu_builder
    import stage3_touch_builder
    import stage3_usb_builder
    objcopy_bin = tools_bin / 'llvm-objcopy' if (tools_bin / 'llvm-objcopy').is_file() else Path(shutil.which('llvm-objcopy'))
    lib_display = stage3_display_builder.build_display_and_keystore_archive(
        mainline=MAINLINE,
        sheng=SHENG,
        sel=SEL,
        pdx_public=PDX_PUBLIC,
        tree=TREE,
        kc_path=KERNELCACHE,
        prelink_dir=CLEAN / 'out/strict-prelink/XnuPrelink',
        out_dir=out / 'display',
        log_dir=out / 'logs',
        c_rec=c_rec,
        cpp_rec=cpp_rec,
        live_dtb=CLEAN / 'inputs/dtb/live.dtb',
        ar_bin=ar,
        objcopy_bin=objcopy_bin,
        build_cmd_from_record=build_cmd_from_record,
        strip_mod_init=strip_mod_init,
        run_cmd=run_cmd,
    )
    lib_gpu, lib_acc = stage3_gpu_builder.build_adreno740_archives(
        mainline=MAINLINE,
        # Keep the r8b builder's pinned, read-only Adreno source input.
        adreno_source=Path(os.environ['PDX_GPU_REF']) if os.environ.get('PDX_GPU_REF') else ((Path(__file__).resolve().parent.parent / 'drivers/adreno740') if (Path(__file__).resolve().parent.parent / 'drivers/adreno740').is_dir() else Path('${PDX_RUNS_DIR}/nm-r7/reference/Adreno740')),
        sheng=SHENG,
        sm8550=SM8550,
        tree=TREE,
        kc_path=KERNELCACHE,
        prelink_dir=CLEAN / 'out/strict-prelink/XnuPrelink',
        live_dtb=CLEAN / 'inputs/dtb/live.dtb',
        firmware_dir=CLEAN / 'inputs/vendor-firmware/vendor/firmware',
        out_dir=out / 'gpu',
        log_dir=out / 'logs',
        c_rec=c_rec,
        cpp_rec=cpp_rec,
        ar_bin=ar,
        objcopy_bin=objcopy_bin,
        inline_asm=inline_asm,
        build_cmd_from_record=build_cmd_from_record,
        strip_mod_init=strip_mod_init,
        run_cmd=run_cmd,
    )
    lib_touch = stage3_touch_builder.build_sony_touch_archive(
        sel=SEL,
        pdx_public=PDX_PUBLIC,
        tree=TREE,
        kc_path=KERNELCACHE,
        prelink_dir=CLEAN / 'out/strict-prelink/XnuPrelink',
        out_dir=out / 'touch',
        log_dir=out / 'logs',
        c_rec=c_rec,
        cpp_rec=cpp_rec,
        ar_bin=ar,
        objcopy_bin=objcopy_bin,
        build_cmd_from_record=build_cmd_from_record,
        strip_mod_init=strip_mod_init,
        run_cmd=run_cmd,
    )
    lib_usb = stage3_usb_builder.build_pdx_usb_archive(
        sheng=SHENG,
        tree=TREE,
        kc_path=KERNELCACHE,
        prelink_dir=CLEAN / 'out/strict-prelink/XnuPrelink',
        out_dir=out / 'usb',
        log_dir=out / 'logs',
        c_rec=c_rec,
        cpp_rec=cpp_rec,
        ar_bin=ar,
        objcopy_bin=objcopy_bin,
        build_cmd_from_record=build_cmd_from_record,
        strip_mod_init=strip_mod_init,
        run_cmd=run_cmd,
    )

    # Only the 24A446 placeholders verified against external object references.
    zero_names = set("""boot_diag_alloc boot_diag_errors boot_diag_files boot_diag_skipped
boot_progress_banner_rows boot_progress_banner_text boot_progress_page_text
ml_outside_memory_refused native_adreno_fault_owner native_adreno_fault_place native_backlight_request
native_backlight_stats native_battery_raw native_bluetooth_boot_rx native_bluetooth_boot_rx_length
native_bluetooth_boot_state native_bluetooth_boot_tail native_bluetooth_boot_tail_length native_bluetooth_boot_text
native_bluetooth_boot_text_length native_bluetooth_ibs native_bluetooth_processes
native_bluetooth_stats native_charger_pmic native_charger_stats
native_dpu_more native_dpu_pipes native_dpu_stats native_gpu_addon5_stage
native_gpu_addon5_status native_hid_input_props native_hid_input_registry native_keyboard_accel
native_keyboard_hid_stats native_keyboard_stats native_keyboard_touch_range
native_pmic_rtc native_pmic_rtc_offset native_qrtr_stats native_qrtr_text
native_swipe_stats native_touch_cost native_touch_doze native_touch_extent
native_touch_hid_multi native_touch_hold native_touch_irq_stats native_touch_jitter
native_touch_spi_wait native_touch_stroke_count native_touch_strokes native_wifi_cfg
native_wifi_chip native_wifi_dump native_wifi_ep native_wifi_ev
native_wifi_ldo native_wifi_mhi native_wifi_mhi_ms native_wifi_note
native_wifi_note_n native_wifi_pmic native_wifi_pon native_wifi_stats
native_wifi_text native_wifi_text_n qbt_transport_activity sheng_edge_cross_type_steals
sheng_edge_idle_beside_excess sheng_edge_idle_beside_queued sheng_exc_count sheng_exc_ring

sheng_prof_cpu sheng_prof_head sheng_prof_ring sheng_sigp_recovered
""".split())

    # Prune symbols now provided by NativeRamBlock.cpp, kern_exec.c, libNativeLegacyDisplay, libAdreno740, libSonyTouch, and libQcomDwc3
    bld_path = src_dir / 'BootLogDefaults.c'
    if bld_path.is_file():
        defined_c_syms = set()
        for arc in (lib_display, lib_gpu, lib_acc, lib_touch, lib_usb):
            nm_out = subprocess.check_output([str(nm), '--defined-only', str(arc)], text=True)
            for ln in nm_out.splitlines():
                parts = ln.strip().split()
                if len(parts) >= 3 and parts[1] in ('T', 'D', 'S', 'B', 'C', 'R') and parts[2].startswith('_'):
                    defined_c_syms.add(parts[2][1:])
        bld_orig = bld_path.read_text()
        pruned_syms = (
            r'native_data_\w+|'
            r'native_cryptex_os_(?:stage|status)|'
            r'native_gpu_addon(?:2|3)?_(?:stage|status)|'
            r'native_gpu_addon_(?:error|failed|files|same|written)|'
            r'native_gestalt_cache_status|native_ls_store_status|'
            r'cs_native4k_(?:chunk_ticks|chunks_made|digest_(?:bytes|cpu|wall)|record_ticks)|'
            r'native_staged_apps_(?:dirs|error|failed|files|mib|path|stage)|native_staged_union_(?:stage|status)|native_touch_edge_(?:install|stats)|native_iokit_busy_text|native_legacy_\w+|native_gop_wait_\w+'
        )
        bld_filt = re.sub(rf'^[^\n]*\b(?:{pruned_syms})\b[^\n]*\n', '', bld_orig, flags=re.M)
        if defined_c_syms:
            kept_lines = []
            for ln in bld_filt.splitlines(keepends=True):
                m_def = re.match(r'^.*?\(\*\s*([A-Za-z_]\w*)\s*\)|^.*?\b([A-Za-z_]\w*)\s*(?:\[[^\]]*\])*\s*(?:=|\()', ln)
                sym_name = (m_def.group(1) or m_def.group(2)) if m_def else None
                if sym_name and sym_name in defined_c_syms:
                    continue
                kept_lines.append(ln)
            bld_filt = ''.join(kept_lines)
        def fold_default(m):
            return '' if m[1] in zero_names else m[0]
        bld_filt = re.sub(r'^.*?\b(\w+)(?:\[[^\]]*\])* = \{0\};$', fold_default, bld_filt, flags=re.M)
        if bld_filt != bld_orig:
            bld_path.write_text(bld_filt)

    def write_if_changed(dst_path: Path, text: str) -> Path:
        dst_path.parent.mkdir(parents=True, exist_ok=True)
        if not dst_path.is_file() or dst_path.read_text() != text:
            dst_path.write_text(text)
        return dst_path

    def replace_once(src: str, old: str, new: str, label: str) -> str:
        cnt = src.count(old)
        if cnt != 1:
            raise RuntimeError(f'Expected 1 occurrence of {label}, got {cnt}')
        return src.replace(old, new, 1)

    ram_orig_cpp = copy_norm(MAINLINE / 'drivers/RamBlock/NativeRamBlock.cpp', 'NativeRamBlock.orig.cpp')
    ram_text = ram_orig_cpp.read_text()
    # PersistOverlayStack.h is generated. The storage cache checks only the .cpp.
    if not c41_hwm.enabled:
        ram_text = '// PDX daily overlay without stack instrumentation\n' + ram_text
    ram_text = replace_once(
        ram_text,
        'volatile uint32_t native_ram_block_ready = 0;\n',
        'volatile uint32_t native_ram_block_ready = 0;\n'
        'char native_ram_block_diag[256] = "init";\n',
        'NativeRamBlock diag buffer')
    old_select_vol = """static int selectVolumeSeed(const char *uuid, dev_t *device, char *path, size_t size,
    uint64_t *seedBase,uint64_t *seedBytes,uint8_t seedDigest[32])
{
  if (!uuid || strlen(uuid) != 36 || !device || !path || size < 6) return 0;
  *device = NODEV;
  path[0] = 0;
  OSDictionary *matching = IOService::serviceMatching("IOMedia");
  OSDictionary *properties = OSDictionary::withCapacity(1);
  OSString *wanted = OSString::withCString(uuid);
  if (!matching || !properties || !wanted) {
    OSSafeReleaseNULL(wanted); OSSafeReleaseNULL(properties); OSSafeReleaseNULL(matching);
    return 0;
  }
  bool ready = properties->setObject("UUID", wanted) && matching->setObject("IOPropertyMatch", properties);
  wanted->release(); properties->release();
  OSIterator *iterator = ready ? IOService::getMatchingServices(matching) : nullptr;
  matching->release();
  if (!iterator) return 0;
  bool selected = false;
  unsigned matches = 0;
  dev_t candidate = NODEV;
  char candidatePath[64] = {};
  uint64_t base=0,bytes=0;uint8_t hash[32]={};
  while (OSObject *object = iterator->getNextObject()) {
    IOService *media = OSDynamicCast(IOService, object);
    if (!media) continue;
    if (++matches != 1) { selected = false; break; }
    OSString *identity = OSDynamicCast(OSString, media->getProperty("UUID"));
    OSString *name = OSDynamicCast(OSString, media->getProperty(kIOBSDNameKey));
    OSNumber *mjr = OSDynamicCast(OSNumber, media->getProperty(kIOBSDMajorKey));
    OSNumber *mnr = OSDynamicCast(OSNumber, media->getProperty(kIOBSDMinorKey));
    if (!identity || strcmp(identity->getCStringNoCopy(), uuid) || !name || !mjr || !mnr ||
        !name->getLength() || name->getLength() >= sizeof(candidatePath) - 6 || name->getLength() >= size - 6 ||
        mjr->unsigned64BitValue() > 255 || mnr->unsigned64BitValue() > 0xffffff) continue;
    unsigned depth = 0;
    for (IOService *provider = media; provider && depth++ < 64; provider = provider->getProvider()) {
      NativeRamBlock *ram = OSDynamicCast(NativeRamBlock, provider);
      if (!ram) continue;
      ram->attachStore();
      if (!ram->seedInfo(&base,&bytes,hash)) continue;
      candidate = static_cast<dev_t>(makedev(mjr->unsigned32BitValue(), mnr->unsigned32BitValue()));
      snprintf(candidatePath, sizeof(candidatePath), "/dev/%s", name->getCStringNoCopy());
      selected = true;
      break;
    }
  }
  iterator->release();
  if (!selected || matches != 1) return 0;
  *device = candidate;
  strlcpy(path, candidatePath, size);
  if(seedBase)*seedBase=base;
  if(seedBytes)*seedBytes=bytes;
  if(seedDigest)memcpy(seedDigest,hash,32);
  return 1;
}"""
    new_select_vol = """static int selectVolumeSeed(const char *uuid, dev_t *device, char *path, size_t size,
    uint64_t *seedBase,uint64_t *seedBytes,uint8_t seedDigest[32])
{
  if (!uuid || strlen(uuid) != 36 || !device || !path || size < 6) {
    snprintf(native_ram_block_diag, sizeof(native_ram_block_diag), "badarg");
    return 0;
  }
  *device = NODEV;
  path[0] = 0;
  OSDictionary *matching = IOService::serviceMatching("IOMedia");
  OSDictionary *properties = OSDictionary::withCapacity(1);
  OSString *wanted = OSString::withCString(uuid);
  if (!matching || !properties || !wanted) {
    OSSafeReleaseNULL(wanted); OSSafeReleaseNULL(properties); OSSafeReleaseNULL(matching);
    snprintf(native_ram_block_diag, sizeof(native_ram_block_diag), "nomem");
    return 0;
  }
  bool ready = properties->setObject("UUID", wanted) && matching->setObject("IOPropertyMatch", properties);
  wanted->release(); properties->release();
  if (!ready) {
    matching->release();
    snprintf(native_ram_block_diag, sizeof(native_ram_block_diag), "nomatch");
    return 0;
  }
  // Asynchronous IOKit matching (NativeRamBlock -> IOBlockStorageDriver -> IOMedia -> APFS -> BSDClient)
  // can still be in flight on 1 CPU when load_init_program reaches native_owner_data_prepare.
  IOService *waited = IOService::waitForMatchingService(matching, 6000000000ULL);
  bool foundUuid = waited != nullptr;
  OSSafeReleaseNULL(waited);
  bool selected = false;
  unsigned matches = 0;
  unsigned lastAttempts = 0;
  unsigned lastUuidHits = 0;
  unsigned lastMissingBsd = 0;
  unsigned lastNoRamAncestor = 0;
  dev_t candidate = NODEV;
  char candidatePath[64] = {};
  uint64_t base=0,bytes=0;uint8_t hash[32]={};
  const unsigned maxAttempts = foundUuid ? 60 : 6;
  for (unsigned attempt = 0; attempt < maxAttempts; ++attempt) {
    OSIterator *iterator = IOService::getMatchingServices(matching);
    selected = false;
    matches = 0;
    lastUuidHits = 0;
    lastMissingBsd = 0;
    lastNoRamAncestor = 0;
    if (iterator) {
      while (OSObject *object = iterator->getNextObject()) {
        IOService *media = OSDynamicCast(IOService, object);
        if (!media) continue;
        ++lastUuidHits;
        if (++matches != 1) { selected = false; break; }
        OSString *identity = OSDynamicCast(OSString, media->getProperty("UUID"));
        OSString *name = OSDynamicCast(OSString, media->getProperty(kIOBSDNameKey));
        OSNumber *mjr = OSDynamicCast(OSNumber, media->getProperty(kIOBSDMajorKey));
        OSNumber *mnr = OSDynamicCast(OSNumber, media->getProperty(kIOBSDMinorKey));
        if (!identity || strcmp(identity->getCStringNoCopy(), uuid) || !name || !mjr || !mnr ||
            !name->getLength() || name->getLength() >= sizeof(candidatePath) - 6 || name->getLength() >= size - 6 ||
            mjr->unsigned64BitValue() > 255 || mnr->unsigned64BitValue() > 0xffffff) {
          ++lastMissingBsd;
          continue;
        }
        bool hasRam = false;
        unsigned depth = 0;
        for (IOService *provider = media; provider && depth++ < 64; provider = provider->getProvider()) {
          NativeRamBlock *ram = OSDynamicCast(NativeRamBlock, provider);
          if (!ram) continue;
          hasRam = true;
          ram->attachStore();
          if (!ram->seedInfo(&base,&bytes,hash)) continue;
          candidate = static_cast<dev_t>(makedev(mjr->unsigned32BitValue(), mnr->unsigned32BitValue()));
          snprintf(candidatePath, sizeof(candidatePath), "/dev/%s", name->getCStringNoCopy());
          selected = true;
          break;
        }
        if (!hasRam) ++lastNoRamAncestor;
      }
      iterator->release();
    }
    lastAttempts = attempt + 1;
    if (selected && matches == 1) break;
    IOSleep(50);
  }
  matching->release();
  if (!selected || matches != 1) {
    uint64_t pk_pa = 0, pk_sz = 0, rd_sz = 0;
    int has_map = 0, has_pk = 0, has_rd = 0;
    if (IORegistryEntry *map = IORegistryEntry::fromPath("/chosen/memory-map", gIODTPlane)) {
      has_map = 1;
      if (OSData *pk = OSDynamicCast(OSData, map->getProperty("PackedRAMDisk"))) {
        has_pk = 1;
        if (pk->getLength() == 16) {
          memcpy(&pk_pa, pk->getBytesNoCopy(), 8);
          memcpy(&pk_sz, static_cast<const uint8_t *>(pk->getBytesNoCopy()) + 8, 8);
        }
      }
      if (OSData *rd = OSDynamicCast(OSData, map->getProperty("RAMDisk"))) {
        has_rd = 1;
        if (rd->getLength() == 16) {
          memcpy(&rd_sz, static_cast<const uint8_t *>(rd->getBytesNoCopy()) + 8, 8);
        }
      }
      map->release();
    }
    int pos = snprintf(native_ram_block_diag, sizeof(native_ram_block_diag),
        "r=%u b=%llx rd=%llu f=%llu w=%u a=%u h=%u nb=%u nr=%u m=%d/%d(%llx,%llu)/%d(%llu)",
        native_ram_block_ready, (unsigned long long)native_ram_block_bytes,
        (unsigned long long)native_ram_block_reads,
        (unsigned long long)native_ram_block_failures, foundUuid ? 1u : 0u, lastAttempts,
        lastUuidHits, lastMissingBsd, lastNoRamAncestor, has_map, has_pk,
        (unsigned long long)pk_pa, (unsigned long long)pk_sz, has_rd, (unsigned long long)rd_sz);
    if (pos > 0 && static_cast<size_t>(pos) + 12 < sizeof(native_ram_block_diag)) {
      if (OSDictionary *allMedia = IOService::serviceMatching("IOMedia")) {
        if (OSIterator *it = IOService::getMatchingServices(allMedia)) {
          strlcat(native_ram_block_diag, " M=", sizeof(native_ram_block_diag));
          unsigned shown = 0;
          while (OSObject *obj = it->getNextObject()) {
            IOService *m = OSDynamicCast(IOService, obj);
            if (!m) continue;
            if (shown++ >= 6) { strlcat(native_ram_block_diag, "+", sizeof(native_ram_block_diag)); break; }
            OSString *bn = OSDynamicCast(OSString, m->getProperty(kIOBSDNameKey));
            OSString *uu = OSDynamicCast(OSString, m->getProperty("UUID"));
            OSString *ch = OSDynamicCast(OSString, m->getProperty("Content Hint"));
            IOService *pv = m->getProvider();
            const char *pn = pv ? pv->getMetaClass()->getClassName() : "-";
            char item[64];
            snprintf(item, sizeof(item), "%s(p%.8s,u%.8s,h%.8s);",
                bn ? bn->getCStringNoCopy() : "?", pn,
                uu ? uu->getCStringNoCopy() : "-",
                ch ? ch->getCStringNoCopy() : "-");
            strlcat(native_ram_block_diag, item, sizeof(native_ram_block_diag));
          }
          it->release();
        }
        allMedia->release();
      }
    }
    return 0;
  }
  snprintf(native_ram_block_diag, sizeof(native_ram_block_diag), "ok:%s", candidatePath);
  *device = candidate;
  strlcpy(path, candidatePath, size);
  if(seedBase)*seedBase=base;
  if(seedBytes)*seedBytes=bytes;
  if(seedDigest)memcpy(seedDigest,hash,32);
  return 1;
}"""
    ram_text = replace_once(ram_text, old_select_vol, new_select_vol, 'NativeRamBlock selectVolumeSeed')
    old_open = '''        persist::Open result = overlayBits && stage ? overlay.open(ops, pages, seedHash, mode == 1, overlayBits, discardRequested())
                                                          : persist::Open::Failed;
        native_data_persist_header = static_cast<uint32_t>(overlay.header);'''
    new_open = '''        persist::Open result = overlayBits && stage ? overlay.open(ops, pages, seedHash, mode == 1, overlayBits, discardRequested())
                                                          : persist::Open::Failed;
        if (result == persist::Open::Kept && (overlay.header == 1 || overlay.header == 3) && mode == 2) {
          IOLog("NativeRamBlock: blank UFS store window (header=1), auto-initializing persistent overlay\\n");
          result = overlay.open(ops, pages, seedHash, false, overlayBits, true);
        }
        native_data_persist_header = static_cast<uint32_t>(overlay.header);'''
    ram_text = replace_once(ram_text, old_open, new_open, 'NativeRamBlock auto-init blank UFS store')
    from c41_stack import stack_storage
    ram_text = stack_storage(ram_text, MAINLINE, src_dir, write_if_changed)
    from m2 import persist
    m2_dir=Path(__file__).resolve().parent/'m2'
    gate=write_if_changed(src_dir/'PersistGate.h',(m2_dir/'PersistGate.h').read_text())
    oh=src_dir/'PersistOverlayStack.h'
    write_if_changed(oh,persist.overlay(oh.read_text()))
    ram_text=persist.ram(ram_text)
    ram_text=replace_once(ram_text,'  if (write) { takeRange(first, last); IORWLockRead(flushRw); }\n',
        '  if (write) { takeRange(first, last); IORWLockRead(flushRw);\n'
        '    pdx_io_ring[__atomic_fetch_add(&pdx_io_head,1,__ATOMIC_RELAXED)%32]=\n'
        '      static_cast<uint32_t>(first<<8|(last-first>254?255:last-first+1)); }\n','persist write ring')
    ram_text=replace_once(ram_text,'IOReturn NativeRamBlock::directReadWrite(',
        '// last 32 data-volume writes: page<<8|pages, for HEALTH IO\n'
        'extern "C" { volatile uint32_t pdx_io_ring[32],pdx_io_head; }\n'
        'IOReturn NativeRamBlock::directReadWrite(','persist write ring storage')
    stage3_ramblock_cpp = write_if_changed(src_dir / 'NativeRamBlock.cpp', ram_text)

    bwp_orig_c = copy_norm(SEL / 'native/BootWatchdogPolicy.c', 'BootWatchdogPolicy.orig.c')
    bwp_text = replace_once(
        bwp_orig_c.read_text(),
        '#include <pexpert/pexpert.h>\n',
        '#include <pexpert/pexpert.h>\n#include <sys/sysctl.h>\n#include <sys/lockdown_mode.h>\n',
        'BootWatchdogPolicy headers')
    bwp_text = replace_once(
        bwp_text,
        'static char policy[2048],jobs[200],enable_jobs[200];\n',
        'SYSCTL_DECL(_security_mac);\n'
        'SYSCTL_INT(_security_mac, OID_AUTO, lockdown_mode_state_public,\n'
        '    CTLFLAG_RD | CTLFLAG_LOCKED, &lockdown_mode_state, 0,\n'
        '    "Lockdown Mode state (public)");\n'
        'static char policy[2048],jobs[200],enable_jobs[200];\n',
        'BootWatchdogPolicy lockdown_mode_state_public sysctl')
    from m2 import freezer
    freeze=os.environ.get("PDX_FREEZER","0")
    if freeze not in ("0","1"): raise ValueError("PDX_FREEZER")
    if freeze=="1": bwp_text=freezer.policy(bwp_text)
    if IS_16K:
        bwp_text = replace_once(bwp_text, ' cs-lazy=1', '', 'BootWatchdogPolicy strip 4K cs-lazy=1')
    stage3_bwp_c = write_if_changed(src_dir / 'BootWatchdogPolicy.c', bwp_text)

    ufs_orig_cpp = copy_norm(SEL / 'owners/NativeUfs.cpp', 'NativeUfs.orig.cpp')
    ufs_text = replace_once(
        ufs_orig_cpp.read_text(),
        'extern "C" volatile uint32_t native_ufs_extra_stream;\n',
        'extern "C" volatile uint32_t native_ufs_extra_stream;\n'
        'extern "C" volatile uint32_t native_touch_smmu_state = 0;\n',
        'NativeUfs native_touch_smmu_state decl')
    ufs_text = replace_once(
        ufs_text,
        'static void smmuBypassStream (uint16_t stream, OSSharedPtr<IOMemoryMap> &keep, uint32_t *report,\n'
        '                              uint64_t dma, uint64_t bytes)\n',
        'static uint32_t mapSharedBypassStream (uintptr_t smmu, uint16_t stream, uint32_t ufsBank)\n'
        '{\n'
        '  if (!smmu) return 0xdead0001U;\n'
        '  const uint32_t idr0 = read32 (smmu, 0x20), idr1 = read32 (smmu, 0x24);\n'
        '  unsigned count = idr0 & 255U;\n'
        '  if (count > 128U) count = 128U;\n'
        '  const unsigned banks = idr1 & 255U;\n'
        '  const unsigned pages = 1U << (((idr1 >> 28) & 7U) + 1U);\n'
        '  if (!count || ufsBank >= banks || (pages + banks) * 4096U > 0xd0000U) return 0xdead0002U;\n'
        '  const uintptr_t cb = smmu + (pages + ufsBank) * 4096U;\n'
        '  if (read32 (cb, 0x0) != 0 || read32 (smmu, 0x1000 + 4 * ufsBank) != 0x10000U || (read32 (smmu, 0x1800 + 4 * ufsBank) & 1U) == 0)\n'
        '    return 0xdead0003U;\n'
        '  unsigned slot = 0xffffffffU, freeSlot = 0xffffffffU, matches = 0;\n'
        '  uint32_t foundMask = 0, foundS2cr = 0;\n'
        '  for (unsigned i = 0; i < count; ++i) {\n'
        '    const uint32_t smr = read32 (smmu, 0x800 + 4 * i);\n'
        '    if (!(smr & 0x80000000U)) { if (freeSlot == 0xffffffffU) freeSlot = i; continue; }\n'
        '    const uint32_t mask = (smr >> 16) & 0x7fffU;\n'
        '    if (((smr ^ stream) & 0xffffU & ~mask) == 0) {\n'
        '      ++matches; slot = i; foundMask = mask; foundS2cr = read32 (smmu, 0xc00 + 4 * i);\n'
        '    }\n'
        '  }\n'
        '  if (matches > 1 || (matches == 1 && foundMask != 0)) return 0xdead0004U;\n'
        '  if (matches == 1) {\n'
        '    if (foundS2cr == ufsBank) return 0x80000000U | (ufsBank << 16) | slot;\n'
        '    write32 (smmu, 0xc00 + 4 * slot, ufsBank);\n'
        '    __asm__ volatile ("dsb sy" ::: "memory");\n'
        '    if (read32 (smmu, 0xc00 + 4 * slot) != ufsBank) return 0xdead0005U;\n'
        '    return 0x80000000U | (ufsBank << 16) | slot;\n'
        '  }\n'
        '  if (freeSlot == 0xffffffffU) return 0xdead0006U;\n'
        '  write32 (smmu, 0xc00 + 4 * freeSlot, ufsBank);\n'
        '  __asm__ volatile ("dsb sy" ::: "memory");\n'
        '  if (read32 (smmu, 0xc00 + 4 * freeSlot) != ufsBank) return 0xdead0007U;\n'
        '  write32 (smmu, 0x800 + 4 * freeSlot, 0x80000000U | stream);\n'
        '  __asm__ volatile ("dsb sy" ::: "memory");\n'
        '  if (read32 (smmu, 0x800 + 4 * freeSlot) != (0x80000000U | stream) || read32 (smmu, 0xc00 + 4 * freeSlot) != ufsBank)\n'
        '    return 0xdead0008U;\n'
        '  return 0x80000000U | (ufsBank << 16) | freeSlot;\n'
        '}\n'
        'static void smmuBypassStream (uint16_t stream, OSSharedPtr<IOMemoryMap> &keep, uint32_t *report,\n'
        '                              uint64_t dma, uint64_t bytes)\n',
        'NativeUfs mapSharedBypassStream')
    ufs_text = replace_once(
        ufs_text,
        '  smmuBypassStream (0x60, gHost.smmuMap, report, gHost.phys, gHost.dmaBytes);\n'
        '  gHost.smmu = gHost.smmuMap->getVirtualAddress ();\n',
        '  smmuBypassStream (0x60, gHost.smmuMap, report, gHost.phys, gHost.dmaBytes);\n'
        '  gHost.smmu = gHost.smmuMap->getVirtualAddress ();\n'
        '  native_touch_smmu_state = mapSharedBypassStream (gHost.smmu, 0xa3U, report[0] >> 16);\n',
        'NativeUfs map touch sid 0xa3')
    ufs_text = replace_once(
        ufs_text,
        '  if (false && PE_parse_boot_argn ("wifi", &wifi, sizeof (wifi)) && wifi >= 2) { /* SID1401 owned by Sony069 provider */\n',
        '  if (PE_parse_boot_argn ("wifi", &wifi, sizeof (wifi)) && wifi >= 4) { /* SID1401 enabled for Phase 4 MHI DMA */\n',
        'NativeUfs enable SID1401 for wifi>=4')
    ufs_text = replace_once(ufs_text, '  if (dpu >= 2 || scanout) {', '  // Sony stage 1 requires slot, producer fence and TE latch qualification.\n  // Keep this path read-only until that qualification is complete.\n  scanout = 0;\n  if (dpu >= 2 || scanout) {', "Sony DPU safety 1")
    ufs_text = replace_once(ufs_text, '  native_ufs_dpu_state = 0x80000000U | bank;', '  __atomic_store_n (&native_ufs_dpu_state, 0x80000000U | bank, __ATOMIC_RELEASE);', "Sony DPU safety 2")
    ufs_text = replace_once(ufs_text, 'extern "C" uint32_t native_ufs_dpu_map (unsigned slot, const uint64_t *pages, unsigned count)', 'extern "C" bool native_ufs_dpu_ready (void)\n{\n  const uint32_t state = __atomic_load_n (&native_ufs_dpu_state, __ATOMIC_ACQUIRE);\n  return (state & 0xffffff00U) == 0x80000000U && gDpuTables && gDpuCb && gDpuLock &&\n         (read32 (gDpuCb, 0x0) & 1U) && !(read32 (gDpuCb, 0x58) & kDpuFaults);\n}\n\nextern "C" uint32_t native_ufs_dpu_map (unsigned slot, const uint64_t *pages, unsigned count)', "Sony DPU safety 3")
    ufs_text = replace_once(ufs_text, '  if (!gDpuTables || slot >= kDpuSlots || count > kDpuSlotBytes / 4096) return 0;', '  if (!native_ufs_dpu_ready () || !pages || !count || slot >= kDpuSlots || count > kDpuSlotBytes / 4096) return 0;', "Sony DPU safety 4")
    ufs_text += '// Fixed read-only report over the existing APPS SMMU mapping.\nextern "C" unsigned pdx_cb5_report(char *out,unsigned capacity)\n{\n  const uintptr_t base=gHost.smmu;\n  if (!base || !gHost.smmuMap || !out || !capacity) return 0;\n  const uint32_t id0=read32(base,0x20), id1=read32(base,0x24), cr0=read32(base,0);\n  const unsigned groups=id0&255u, banks=id1&255u, pages=1u<<(((id1>>28)&7u)+1u);\n  if (!groups || groups>128 || banks<=5 || (pages+banks)*4096u>gHost.smmuMap->getLength()) return 0;\n  const bool exid=(id0&(1u<<8))&&(cr0&(1u<<3));\n  const uint32_t sidMask=exid?0xffffu:0x7fffu;\n  const uintptr_t cb=base+(pages+5u)*4096u;\n  const uint32_t fsr=read32(cb,0x58);\n  unsigned used=0, valid=0, matches=0;\n  auto append=[&](const char *fmt,auto... values){\n      if(used>=capacity-1)return;\n      const int n=snprintf(out+used,capacity-used,fmt,values...);\n      if(n>0)used+=(unsigned)n<capacity-used?(unsigned)n:capacity-used-1;\n  };\n  append("CB5 idr0=%08x idr1=%08x cr0=%08x exid=%u groups=%u banks=%u cbar=%08x cba2r=%08x sctlr=%08x fsr=%08x fault=%08x gfsr=%08x\\n",\n      id0,id1,cr0,(unsigned)exid,groups,banks,read32(base,0x1014),read32(base,0x1814),read32(cb,0),fsr,fsr&kDpuFaults,read32(base,0x48));\n  for(unsigned n=0;n<groups;++n){\n      const uint32_t smr=read32(base,0x800+4*n),s2cr=read32(base,0xc00+4*n);\n      if(!(exid?(s2cr&(1u<<10)):(smr&(1u<<31))))continue;\n      ++valid;\n      if((s2cr&255u)!=5 || ((s2cr>>16)&3u)!=0)continue;\n      ++matches;\n      append("group=%u smr=%08x s2cr=%08x sid=%04x mask=%04x\\n",n,smr,s2cr,smr&sidMask,(smr>>16)&sidMask);\n  }\n  append("scanned=%u valid=%u cb5_rules=%u\\n",groups,valid,matches);\n  return used;\n}\n'
    ufs_text += '\n' + Path(__file__).with_name('r119-cb5.cpp.inc').read_text()
    hw_keys=os.getenv('PDX_F3B_HW_KEYS','0')
    if hw_keys not in ('0','1'): raise ValueError('PDX_F3B_HW_KEYS')
    auto_secret=os.getenv('PDX_F3B_AUTO_SECRET','0')
    if auto_secret not in ('0','1') or (auto_secret=='1' and hw_keys!='1'):
        raise ValueError('PDX_F3B_AUTO_SECRET requires HW_KEYS and 0 or 1')
    if hw_keys=='1':
        if os.getenv('PDX_F3B')!='1' or os.getenv('PDX_PERSIST')!='2':
            raise ValueError('HW keys require PDX_F3B=1 PDX_PERSIST=2')
        ufs_text+='\n#define PDX_F3B_HW_KEYS 1\n'
    ufs_text += '\n' + (Path(__file__).resolve().parent / 'pdxpower' / 'PdxUfsRpmb.inc').read_text()
    if int(os.environ.get('PDX_PERSIST','0')): ufs_text += '\n' + (Path(__file__).resolve().parent / 'm2' / 'PersistReport.inc').read_text()
    else: ufs_text += '\nextern "C" unsigned pdx_persist_report(int, char *, unsigned) { return 0; }\n'
    stage3_ufs_cpp = write_if_changed(src_dir / 'NativeUfs.cpp', persist.ufs(c41_hwm.with_ufs(ufs_text, ufs_hdr_dir / 'RootCommands.h')))

    bootlog_orig_c = copy_norm(SEL / 'native/BootLog.c', 'BootLog.orig.c')
    bootlog_text = bootlog_orig_c.read_text()
    usb_block_old = (
        '  if (&native_battery_stats && native_battery_stats[0]) {\n'
        '    char row[200];\n'
        '    if (&native_usb_stats) {'
    )
    usb_block_end = (
        '      at = put(out, at, cap, row, sizeof row);\n'
        '    }\n'
        '    snprintf(row, sizeof row, "[battery]'
    )
    if bootlog_text.count(usb_block_old) != 1 or bootlog_text.count(usb_block_end) != 1:
        raise RuntimeError('Unexpected BootLog.c USB block anchor')
    u0 = bootlog_text.index(usb_block_old)
    u1 = bootlog_text.index(usb_block_end) + len('      at = put(out, at, cap, row, sizeof row);\n    }\n')
    usb_inner = bootlog_text[u0 + len('  if (&native_battery_stats && native_battery_stats[0]) {\n    char row[200];\n'):u1]
    usb_standalone = usb_inner.replace(
        '    if (&native_usb_stats) {\n',
        '  if (&native_usb_stats && (native_usb_stats[0] || native_usb_stats[19])) {\n    char row[200];\n',
        1,
    )
    bootlog_text = (
        bootlog_text[:u0]
        + usb_standalone
        + '  if (&native_battery_stats && native_battery_stats[0]) {\n    char row[200];\n'
        + bootlog_text[u1:]
    )
    # Keep BootLog's zero semantics, including indexed reads, without writable tables.
    def local_zero(m):
        if m[2] not in zero_names:
            return m[0]
        return 'static const '+m[1].replace('volatile ', '')+m[2]+m[3]+' = {0};'
    bootlog_text = re.sub(r'^extern (.*?\s+)(\w+)((?:\[[^\]]*\])*) __attribute__\(\(weak_import\)\);$',local_zero,bootlog_text,flags=re.M)
    if IS_16K:
        cs4k_start = '  // Code signatures with 16 KiB hash pages prepared for the 4 KiB kernel:'
        cs4k_end = '  if (log_display_on && &native_legacy_swap_rejected_count && native_legacy_swap_rejected_count) {'
        if bootlog_text.count(cs4k_start) != 1 or bootlog_text.count(cs4k_end) != 1:
            raise RuntimeError('Unexpected BootLog.c cs_native4k block anchor')
        bootlog_text = bootlog_text[:bootlog_text.index(cs4k_start)] + bootlog_text[bootlog_text.index(cs4k_end):]
    stage3_bootlog_c = write_if_changed(src_dir / 'BootLog.c', c41_hwm.bootlog(bootlog_text))

    storage_sources = [
        (iobs_src, True, 'cpp'),
        (stage3_ufs_cpp, True, 'cpp'),
        (Path(__file__).parent / 'pdx4/Sysctl.c', False, 'bsd'),
        (stage3_ramblock_cpp, True, 'cpp'),
        (copy_norm(SHENG / 'package/SourceStorage.cpp'), False, 'cpp'),
        (copy_norm(SHENG / 'package/SourceRootPolicies.cpp'), False, 'cpp'),
        (copy_norm(SHENG / 'package/SourceRootBinding.cpp'), False, 'cpp'),
        (copy_norm(SHENG / 'package/BootReset.c'), False, 'c'),
        (copy_norm(SHENG / 'package/BootProcessProbe.c'), False, 'c'),
        (copy_norm(SHENG / 'package/BootProcessWorker.c'), False, 'c'),
        (copy_norm(SHENG / 'package/BootUiTraceProbe.c'), False, 'c'),
        (stage3_fault_probe_c, False, 'c'),
        (stage3_bootlog_c, False, 'c'),
        (stage3_bwp_c, False, 'bsd'),
        (write_if_changed(src_dir / 'WifiFirmware.c', _replace_once((SEL / 'radio/WifiFirmware.c').read_text(), '"m3.bin")', '"m3.bin") && strcmp(name,"board-2.bin")', 'WifiFirmware board-2.bin')), False, 'bsd'),
        (copy_norm(SEL / 'radio/BluetoothFirmware.c'), False, 'bsd'),
        (copy_norm(MAINLINE / 'kits/VerifiedRoot/src/verified_root.c'), False, 'c'),
        (copy_norm(MAINLINE / 'kits/VerifiedRoot/adapters/xnu_crypto.c'), False, 'c'),
        (root_anchor, False, 'c'),
        (weak_c, False, 'c'),
    ]
    if bld_path.is_file():
        storage_sources.append((bld_path, False, 'c'))

    storage_objs = []
    for s_path, late_init, mode in storage_sources:
        obj_final = storage_meta / (s_path.stem + ('.late.o' if late_init else '.o'))
        if s_path.name != 'BootLog.c' and s_path not in (stage3_ufs_cpp,stage3_ramblock_cpp) and obj_final.is_file() and obj_final.stat().st_mtime >= s_path.stat().st_mtime:
            storage_objs.append(obj_final)
            print(f'  cached {obj_final.name}', flush=True)
            continue
        rec = bsd_rec if mode == 'bsd' else (c_rec if mode == 'c' else cpp_rec)
        inc = bsd_inc if mode == 'bsd' else storage_inc
        obj = storage_meta / (s_path.stem + '.o')
        extra = ['-Wno-missing-designated-field-initializers', '-Wno-unused-parameter',
                 '-Wno-unused-function', '-Wno-sign-conversion', '-Wno-format', '-Wno-shadow-header']
        if s_path.name in ('BootLog.c', 'NativeUfs.cpp'):
            extra += ['-mgeneral-regs-only', '-fstack-usage']
        if s_path in (stage3_ufs_cpp,stage3_ramblock_cpp):
            extra += ['-mgeneral-regs-only','-fstack-usage']
            for key in ('PDX_PERSIST','PDX_RESET','PDX_RESET_GENERATION'):
                extra.append('-D'+key+'='+str(int(os.environ.get(key,'0'))))
        if s_path==stage3_bwp_c and freeze=='1': extra+=['-fstack-usage','-mgeneral-regs-only']
        if s_path.name=='Sysctl.c': extra += ['-mgeneral-regs-only','-fstack-usage']
        if s_path == weak_c and '-fstack-usage' not in extra:
            extra.extend(['-fstack-usage', '-mgeneral-regs-only'])
        cmd = build_cmd_from_record(rec, s_path, obj, inc, policy_defs, extra)
        run_cmd(cmd, Path(rec['directory']), out / 'logs' / f'compile-{s_path.stem}.log')
        if late_init:
            late = storage_meta / (s_path.stem + '.late.o')
            strip_mod_init(objcopy, obj, late, s_path.name)
            obj = late
        storage_objs.append(obj)
        print(f'  compiled {obj.name}', flush=True)

    # Verify vtable PAC layout on IOBlockStorageDevice & NativeUfsBlock & NativeRamBlock
    orig_rows = iface['methods']
    for vname, obj_file in [
        ('__ZTV20IOBlockStorageDevice', storage_meta / 'IOBlockStorageDevice.late.o'),
        ('__ZTV14NativeUfsBlock', storage_meta / 'NativeUfs.late.o'),
        ('__ZTV14NativeRamBlock', storage_meta / 'NativeRamBlock.late.o'),
    ]:
        rows = block_audit.object_vtable(obj_file.read_bytes(), vname)
        if len(rows) < len(orig_rows):
            raise ValueError(f'{vname} shorter than IOBlockStorageDevice ({len(rows)} < {len(orig_rows)})')
        for e, a in zip(orig_rows, rows[:len(orig_rows)]):
            if tuple(e['pac']) != tuple(a['pac']):
                raise ValueError(f'{vname} PAC mismatch at slot {e["slot"]}: {e["pac"]} != {a["pac"]}')
        print(f'  verified {vname} PAC vtable ({len(rows)} slots)', flush=True)

    lib_storage = storage_meta / 'libShengSourceStorage.a'
    if lib_storage.exists():
        lib_storage.unlink()
    subprocess.run([str(ar), 'rcs', str(lib_storage), *(str(o) for o in storage_objs)], check=True)
    print(f'Built {lib_storage} ({lib_storage.stat().st_size} bytes)', flush=True)

    # 4. Build Selected071 ArmCpu -> libArmCpu.a
    arm_cmd_raw = json.loads((TREE / 'build/armcpu/compile-command.json').read_text())
    armcpu_src = copy_norm(SEL / 'owners/ArmCpu.cpp', 'ArmCpu.cpp')
    armcpu_obj = out / 'obj/ArmCpu.o'
    lib_armcpu = out / 'obj/libArmCpu.a'
    arm_stamp_p = out / 'obj/libArmCpu.stamp.json'
    arm_stamp_val = json.dumps({'tree': str(TREE), 'is_16k': IS_16K, 'src_sha': sha(armcpu_src)}, sort_keys=True)
    if lib_armcpu.is_file() and armcpu_obj.is_file() and arm_stamp_p.is_file() and arm_stamp_p.read_text() == arm_stamp_val:
        print(f'Cached {lib_armcpu}', flush=True)
    else:
        arm_cmd = []
        i = 0
        while i < len(arm_cmd_raw):
            t = arm_cmd_raw[i]
            if t.endswith('/ArmCpu.cpp'):
                arm_cmd.append(str(armcpu_src))
                i += 1
            elif t in ('-O2', '-Os'):
                if '-Oz' not in arm_cmd:
                    arm_cmd.append('-Oz')
                i += 1
            elif t == '-o' and i + 1 < len(arm_cmd_raw):
                arm_cmd.extend(['-o', str(armcpu_obj)])
                i += 2
            else:
                arm_cmd.append(t)
                i += 1
        arm_cmd.extend(['-I', str(MAINLINE / 'drivers/ArmCpu'), '-Wno-unused-function', '-Wno-shadow-header', '-Wno-missing-designated-field-initializers', '-Wno-unused-but-set-global'])
        if IS_16K:
            if not any(t == '-DXNU_ARM64_16K_PAGES=1' or (t == '-D' and idx + 1 < len(arm_cmd) and arm_cmd[idx + 1] == 'XNU_ARM64_16K_PAGES=1') for idx, t in enumerate(arm_cmd)):
                arm_cmd.append('-DXNU_ARM64_16K_PAGES=1')
        run_cmd(arm_cmd, Path(cpp_rec['directory']), out / 'logs/compile-ArmCpu.log')
        if lib_armcpu.exists():
            lib_armcpu.unlink()
        subprocess.run([str(ar), 'rcs', str(lib_armcpu), str(armcpu_obj)], check=True)
        arm_stamp_p.write_text(arm_stamp_val)
        print(f'Built {lib_armcpu} ({lib_armcpu.stat().st_size} bytes)', flush=True)

    # 5. Recompile updated XNU objects cleanly into out/obj/
    data_uuid = args.data_uuid
    if not data_uuid:
        seed_json = CLEAN / 'out/d27-data-seed/seed.json'
        if not seed_json.is_file():
            raise FileNotFoundError(f'Missing Data seed metadata: {seed_json}')
        data_uuid = json.loads(seed_json.read_text())['volume_uuid']
    data_uuid = data_uuid.strip().upper()
    print(f'Data volume UUID: {data_uuid}', flush=True)
    owner_hdr = src_dir / 'owner-data-volume.h'
    owner_hdr_text = (
        f'#define XNU_OWNER_ROOT_VOLUME_UUID "{OS_UUID}"\n'
        f'#define XNU_OWNER_CACHE_VOLUME_UUID "{SYSOS_UUID}"\n'
        f'#define XNU_OWNER_DATA_VOLUME_UUID "{data_uuid}"\n'
    )
    owner_hdr.write_text(owner_hdr_text)

    assert_data_dir = out / 'headers/assert_data'
    (assert_data_dir / 'kern').mkdir(parents=True, exist_ok=True)
    orig_assert_h = (TREE / '.cache/xnu-work/osfmk/kern/assert.h').read_text()
    old_seg = '#define MACH_ASSERT_SEGSECT         "__DATA_CONST,__assert"'
    if old_seg not in orig_assert_h:
        raise RuntimeError('Unexpected MACH_ASSERT_SEGSECT in osfmk/kern/assert.h')
    (assert_data_dir / 'kern/assert.h').write_text(
        orig_assert_h.replace(old_seg, '#define MACH_ASSERT_SEGSECT         "__DATA,__data"', 1)
    )

    kern_exec_orig = copy_norm(Path(load_obj_record(XNU_OBJ / 'bsd/DEVELOPMENT/kern_exec.o.json')['file']), 'kern_exec.orig.c')
    ke_text = kern_exec_orig.read_text()
    ke_text = replace_once(
        ke_text,
        'extern int native_ram_block_volume_seed(const char *, dev_t *, char *, size_t, uint64_t *, uint64_t *, uint8_t *);\n',
        'extern int native_ram_block_volume_seed(const char *, dev_t *, char *, size_t, uint64_t *, uint64_t *, uint8_t *);\n'
        'extern char native_ram_block_diag[256];\n',
        'kern_exec native_ram_block_diag decl')
    ke_text = replace_once(
        ke_text,
        '\tif (data_error) panic("offline scratch Data mount failed: %d", data_error);\n',
        '\tif (data_error) panic("offline scratch Data mount failed: %d (st=%d %s)", data_error, native_owner_data_stage, native_ram_block_diag);\n',
        'kern_exec data_error panic diag')
    ke_text = replace_once(
        ke_text,
        'static int\n'
        'native_owner_data_prepare(proc_t p, user_addr_t scratch)\n',
        'volatile int native_staged_union_stage = 0;\n'
        'volatile int native_staged_union_status = -1;\n'
        'static void\n'
        'native_staged_apps_union(proc_t p, user_addr_t scratch)\n'
        '{\n'
        '\tuint32_t enabled = 0;\n'
        '\tif (!PE_parse_boot_argn("owner-staged-apps", &enabled, sizeof(enabled)) || enabled != 1) {\n'
        '\t\treturn;\n'
        '\t}\n'
        '\tstatic const char source[] = "/private/var/staged_system_apps", point[] = "/Applications";\n'
        '\tnative_gpu_addon_mount(p, scratch, 0x800, source, sizeof(source), point, sizeof(point),\n'
        '\t    "/Applications/Preferences.app/Info.plist", "/Applications/Weather.app/Info.plist",\n'
        '\t    &native_staged_union_stage, &native_staged_union_status);\n'
        '}\n'
        'static int\n'
        'native_owner_data_prepare(proc_t p, user_addr_t scratch)\n',
        'kern_exec native_staged_apps_union decl')
    ke_text = replace_once(
        ke_text,
        '\tnative_owner_data_stage = 2;\n'
        '\terror = mount(p, &request, &result);\n',
        '\t/* still the OS volume /private/var */\n'
        '\tnative_staged_apps_union(p, scratch);\n'
        '\tnative_owner_data_stage = 2;\n'
        '\terror = mount(p, &request, &result);\n',
        'kern_exec native_staged_apps_union call')
    ke_text = replace_once(
        ke_text,
        'static void\n'
        'native_gpu_addon_prepare(proc_t p, user_addr_t scratch)\n'
        '{\n'
        '\tuint32_t enabled = 0;\n'
        '\tif (!PE_parse_boot_argn("gpu-addon", &enabled, sizeof(enabled)) || enabled != 1) {\n'
        '\t\treturn;\n'
        '\t}\n'
        '\tnative_gpu_addon_install(p, scratch);\n',
        'extern const uint8_t stage3_xpc_launchd_z[];\n'
        'extern const uint64_t stage3_xpc_launchd_z_len;\n'
        'extern const uint64_t stage3_xpc_launchd_raw_len;\n'
        'extern const uint8_t stage3_xpc_launchd_sig_z[];\n'
        'extern const uint64_t stage3_xpc_launchd_sig_z_len;\n'
        'extern const uint64_t stage3_xpc_launchd_sig_raw_len;\n'
        'extern const uint8_t stage3_backlight_dylib_z[];\n'
        'extern const uint64_t stage3_backlight_dylib_z_len;\n'
        'extern const uint64_t stage3_backlight_dylib_raw_len;\n'
        'extern const uint8_t stage3_bb_dylib_z[];\n'
        'extern const uint64_t stage3_bb_dylib_z_len;\n'
        'extern const uint64_t stage3_bb_dylib_raw_len;\n'
        'extern const uint8_t stage3_layout_dylib_z[];\n'
        'extern const uint64_t stage3_layout_dylib_z_len;\n'
        'extern const uint64_t stage3_layout_dylib_raw_len;\n'
        'extern const uint8_t stage3_fp_dylib_z[];\n'
        'extern const uint64_t stage3_fp_dylib_z_len;\n'
        'extern const uint64_t stage3_fp_dylib_raw_len;\n'
        'extern const uint8_t stage3_bkdm1_dylib_z[];\n'
        'extern const uint64_t stage3_bkdm1_dylib_z_len;\n'
        'extern const uint64_t stage3_bkdm1_dylib_raw_len;\n'
        'volatile int native_fp_dylib_status = -1, native_bkdm1_dylib_status = -1;\n'
        '#define PDX_LAYOUT_PID_RING 256\n'
        'static volatile int pdx_layout_pids[PDX_LAYOUT_PID_RING];\n'
        'static volatile unsigned pdx_layout_pid_idx = 0;\n'
        'volatile unsigned pdx_layout_env_cnt = 0;\n'
        'volatile unsigned pdx_layout_amfi_cnt = 0;\n'
        'int pdx_layout_enabled(void);\n'
        'int pdx_layout_enabled(void) {\n'
        '\tuint32_t v = 1;\n'
        '\tif (PE_parse_boot_argn("pdx-layout", &v, sizeof(v))) return v != 0;\n'
        '\treturn 1;\n'
        '}\n'
        'static int pdx_layout_has_sub(const char *hay, const char *ndl) {\n'
        '\tif (!hay || !ndl || !ndl[0]) return 0;\n'
        '\tfor (const char *h = hay; *h; h++) {\n'
        '\t\tconst char *a = h, *b = ndl;\n'
        '\t\twhile (*a && *b && *a == *b) { a++; b++; }\n'
        '\t\tif (!*b) return 1;\n'
        '\t}\n'
        '\treturn 0;\n'
        '}\n'
        'int pdx_layout_match_path(const char *path);\n'
        'int pdx_layout_match_path(const char *path) {\n'
        '\tif (!path || path[0] != \'/\') return 0;\n'
        '\tif (!pdx_layout_has_sub(path, ".app/")) return 0;\n'
        '\tif (pdx_layout_has_sub(path, ".appex/")) return 0;\n'
        '\tif (pdx_layout_has_sub(path, "/PlugIns/")) return 0;\n'
        '\tif (pdx_layout_has_sub(path, "/XPCServices/")) return 0;\n'
        '\treturn 1;\n'
        '}\n'
        'void pdx_layout_pid_record(int pid);\n'
        'void pdx_layout_pid_record(int pid) {\n'
        '\tif (pid <= 1) return;\n'
        '\tunsigned idx = __atomic_fetch_add(&pdx_layout_pid_idx, 1u, __ATOMIC_RELAXED) & (PDX_LAYOUT_PID_RING - 1u);\n'
        '\t__atomic_store_n(&pdx_layout_pids[idx], pid, __ATOMIC_RELEASE);\n'
        '}\n'
        'int pdx_layout_pid_match(int pid);\n'
        'int pdx_layout_pid_match(int pid) {\n'
        '\tif (pid <= 1) return 0;\n'
        '\tfor (unsigned i = 0; i < PDX_LAYOUT_PID_RING; i++) {\n'
        '\t\tif (__atomic_load_n(&pdx_layout_pids[i], __ATOMIC_ACQUIRE) == pid) return 1;\n'
        '\t}\n'
        '\treturn 0;\n'
        '}\n'
        '#define PDX_FP_PID_RING 64\n'
        'static volatile int pdx_fp_pids[PDX_FP_PID_RING];\n'
        'static volatile unsigned pdx_fp_pid_idx = 0;\n'
        'volatile unsigned pdx_fp_env_cnt = 0;\n'
        'int pdx_fp_ui_enabled(void);\n'
        'int pdx_fp_ui_enabled(void) {\n'
        '\tuint32_t v = 1;\n'
        '\tif (PE_parse_boot_argn("pdx-fp-ui", &v, sizeof(v))) return v != 0;\n'
        '\treturn 1;\n'
        '}\n'
        'int pdx_fp_match_path(const char *path);\n'
        'int pdx_fp_match_path(const char *path) {\n'
        '\tif (!path || path[0] != \'/\') return 0;\n'
        '\tif (!strcmp(path, "/System/Library/CoreServices/SpringBoard.app/SpringBoard")) return 1;\n'
        '\tif (!strcmp(path, "/System/Library/Frameworks/LocalAuthentication.framework/Support/coreauthd")) return 1;\n'
        '\tif (!strcmp(path, "/usr/libexec/biometrickitd")) return 1;\n'
        '\tif (pdx_layout_has_sub(path, "/LocalAuthenticationUIService.app/LocalAuthenticationUIService")) return 1;\n'
        '\tif (pdx_layout_has_sub(path, "/Preferences.app/Preferences")) return 1;\n'
        '\treturn 0;\n'
        '}\n'
        'void pdx_fp_pid_record(int pid);\n'
        'void pdx_fp_pid_record(int pid) {\n'
        '\tif (pid <= 1) return;\n'
        '\tunsigned idx = __atomic_fetch_add(&pdx_fp_pid_idx, 1u, __ATOMIC_RELAXED) & (PDX_FP_PID_RING - 1u);\n'
        '\t__atomic_store_n(&pdx_fp_pids[idx], pid, __ATOMIC_RELEASE);\n'
        '}\n'
        'int pdx_fp_pid_match(int pid);\n'
        'int pdx_fp_pid_match(int pid) {\n'
        '\tif (pid <= 1) return 0;\n'
        '\tfor (unsigned i = 0; i < PDX_FP_PID_RING; i++) {\n'
        '\t\tif (__atomic_load_n(&pdx_fp_pids[i], __ATOMIC_ACQUIRE) == pid) return 1;\n'
        '\t}\n'
        '\treturn 0;\n'
        '}\n'
        'extern const uint8_t stage3_backboardd_z[];\n'
        'extern const uint64_t stage3_backboardd_z_len;\n'
        'extern const uint64_t stage3_backboardd_raw_len;\n'
        'volatile int native_xpc_cache_stage = 0, native_xpc_cache_status = -1;\n'
        'volatile int native_h8_stage = 0, native_h8_status = -1, native_cam_uhd = 1;\n'
        'volatile int native_bl_lib_stage = 0, native_bl_lib_status = -1;\n'
        'volatile int native_bb_union_stage = 0, native_bb_union_status = -1;\n'
        'static int\n'
        'native_stage3_write_zblob(proc_t p, user_addr_t scratch, const char *dest, const uint8_t *zdata,\n'
        '    uint64_t zlen, uint64_t rawlen, int mode, vfs_context_t ctx)\n'
        '{\n'
        '\tif (!rawlen || !zlen) return EINVAL;\n'
        '\tuint8_t *raw = kalloc_data(rawlen, Z_WAITOK);\n'
        '\tif (!raw) return ENOMEM;\n'
        '\tint err = native_gpu_addon_inflate(zdata, zlen, raw, rawlen);\n'
        '\tif (!err) {\n'
        '\t\terr = native_gpu_addon_write(dest, raw, rawlen, mode, ctx);\n'
        '\t\tif (err == ENOENT && !(err = native_gpu_addon_parents(p, scratch, dest))) {\n'
        '\t\t\terr = native_gpu_addon_write(dest, raw, rawlen, mode, ctx);\n'
        '\t\t}\n'
        '\t}\n'
        '\tkfree_data(raw, rawlen);\n'
        '\treturn err == -1 ? 0 : err;   /* -1: a kept Data volume already holds this very file */\n'
        '}\n'
        'extern const uint8_t stage3_hotd_z[];\n'
        'extern const uint64_t stage3_hotd_z_len, stage3_hotd_raw_len;\n'
        'extern const uint8_t stage3_video_z[];\n'
        'extern const uint64_t stage3_video_z_len, stage3_video_raw_len;\n'
        'extern int pdx_vpu_off(void);\n'
        'volatile int native_video_status = -1;\n'
        'extern const uint8_t stage3_iris_enc_z[], stage3_iris_dec_z[];\n'
        'extern const uint64_t stage3_iris_enc_z_len, stage3_iris_enc_raw_len, stage3_iris_dec_z_len, stage3_iris_dec_raw_len;\n'
        'int native_vpu_inflate(const uint8_t *z, uint64_t zlen, uint8_t *raw, uint64_t rawlen);\n'
        'int native_vpu_inflate(const uint8_t *z, uint64_t zlen, uint8_t *raw, uint64_t rawlen) { return native_gpu_addon_inflate(z, zlen, raw, rawlen); }\n'
        'int native_vpu_job(const char *line, unsigned length);\n'
        'int native_vpu_job(const char *line, unsigned length) {\n'
        '\tconst bool run = length > 1 && line[0] == \'@\';   /* NM-MEGA: "VPU RUN @..." goes to pdx-run (sysctl reads, pdx-gnssd) */\n'
        '\tint e = native_gpu_addon_write(run ? "/private/var/tmp/pdxrun.req" : "/private/var/tmp/iris.req", (const uint8_t *)line + run, length - run, 0600, vfs_context_kernel());\n'
        '\treturn e < 0 ? 0 : e;\n'
        '}\n'
        'static void\n'
        'native_stage3_disable_launch_daemons(proc_t p, user_addr_t scratch)\n'
        '{\n'
        '\tchar jobs[200] = {};\n'
        '\tif (!PE_parse_boot_arg_str("disable-jobs", jobs, sizeof(jobs))) {\n'
        '\t\treturn;\n'
        '\t}\n'
        '\t/* iOS 27 launchd reads /System/Library/xpc/launchd.plist + detached .sig validated\n'
        '\t * against trustcache CDHash. Patch both /LaunchDaemons and /xpc/launchd.plist{,.sig}. */\n'
        '\tstatic const char target[] = "com.apple.cameracaptured";\n'
        '\tconst char *hit = strnstr(jobs, target, sizeof(jobs));\n'
        '\tif (!hit || (hit != jobs && hit[-1] != \',\')) {\n'
        '\t\treturn;\n'
        '\t}\n'
        '\tchar endc = hit[sizeof(target) - 1];\n'
        '\tif (endc != 0 && endc != \',\') {\n'
        '\t\treturn;\n'
        '\t}\n'
        '\tstatic const char path[] = "/private/var/ngpu/daemons/com.apple.cameracaptured.plist";\n'
        '\tstatic const char plist[] =\n'
        '\t    "<?xml version=\\"1.0\\" encoding=\\"UTF-8\\"?>\\n"\n'
        '\t    "<!DOCTYPE plist PUBLIC \\"-//Apple//DTD PLIST 1.0//EN\\" \\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\\">\\n"\n'
        '\t    "<plist version=\\"1.0\\"><dict>"\n'
        '\t    "<key>DisableAllowed</key><true/>"\n'
        '\t    "<key>Disabled</key><true/>"\n'
        '\t    "<key>KeepAlive</key><false/>"\n'
        '\t    "<key>Label</key><string>com.apple.cameracaptured</string>"\n'
        '\t    "<key>ProgramArguments</key><array><string>/usr/bin/true</string></array>"\n'
        '\t    "<key>RunAtLoad</key><false/>"\n'
        '\t    "</dict></plist>\\n";\n'
        '\tvfs_context_t ctx = vfs_context_current();\n'
        '\tint err = native_gpu_addon_write(path, (const uint8_t *)plist, sizeof(plist) - 1, 0644, ctx);\n'
        '\tif (err == ENOENT && !(err = native_gpu_addon_parents(p, scratch, path))) {\n'
        '\t\terr = native_gpu_addon_write(path, (const uint8_t *)plist, sizeof(plist) - 1, 0644, ctx);\n'
        '\t}\n'
        '\tint xerr = native_stage3_write_zblob(p, scratch, "/private/var/ngpu/xpc/launchd.plist",\n'
        '\t    stage3_xpc_launchd_z, stage3_xpc_launchd_z_len, stage3_xpc_launchd_raw_len, 0644, ctx);\n'
        '\tint serr = native_stage3_write_zblob(p, scratch, "/private/var/ngpu/xpc/launchd.plist.sig",\n'
        '\t    stage3_xpc_launchd_sig_z, stage3_xpc_launchd_sig_z_len, stage3_xpc_launchd_sig_raw_len, 0644, ctx);\n'
        '\tint berr = native_stage3_write_zblob(p, scratch, "/private/var/ngpu/display-lib/UniXNUBacklight.dylib",\n'
        '\t    stage3_backlight_dylib_z, stage3_backlight_dylib_z_len, stage3_backlight_dylib_raw_len, 0755, ctx);\n'
        '\tint uerr = native_stage3_write_zblob(p, scratch, "/private/var/ngpu/display-lib/UniXNUBB.dylib",\n'
        '\t    stage3_bb_dylib_z, stage3_bb_dylib_z_len, stage3_bb_dylib_raw_len, 0755, ctx);\n'
        '\t(void)uerr;\n'
        '\tint lerr = native_stage3_write_zblob(p, scratch, "/private/var/ngpu/display-lib/UniXNULayout.dylib",\n'
        '\t    stage3_layout_dylib_z, stage3_layout_dylib_z_len, stage3_layout_dylib_raw_len, 0755, ctx);\n'
        '\t(void)lerr;\n'
        '\tint fperr = native_stage3_write_zblob(p, scratch, "/private/var/ngpu/display-lib/UniXNUFP.dylib",\n'
        '\t    stage3_fp_dylib_z, stage3_fp_dylib_z_len, stage3_fp_dylib_raw_len, 0755, ctx);\n'
        '\tnative_fp_dylib_status = fperr;\n'
        '\tint bkerr = native_stage3_write_zblob(p, scratch, "/private/var/ngpu/display-lib/libBKDM1.dylib",\n'
        '\t    stage3_bkdm1_dylib_z, stage3_bkdm1_dylib_z_len, stage3_bkdm1_dylib_raw_len, 0755, ctx);\n'
        '\tnative_bkdm1_dylib_status = bkerr;\n'
        '\tif (fperr != 0 || bkerr != 0) {\n'
        '\t\tprintf("[pdx-fp] stage3 dylib deploy err fp=%d bkdm1=%d\\n", fperr, bkerr);\n'
        '\t}\n'
        '\t{\n'
        '\t\tif (!pdx_fp_ui_enabled()) {\n'
        '\t\t\tstatic const char fp_path[] = "/private/var/tmp/pdx_fp_ui_state";\n'
        '\t\t\tstatic const uint8_t fp_off[2] = { \'0\', \'\\n\' };\n'
        '\t\t\tint ferr = native_gpu_addon_write(fp_path, fp_off, 2, 0644, ctx);\n'
        '\t\t\tif (ferr == ENOENT && !(ferr = native_gpu_addon_parents(p, scratch, fp_path))) {\n'
        '\t\t\t\tferr = native_gpu_addon_write(fp_path, fp_off, 2, 0644, ctx);\n'
        '\t\t\t}\n'
        '\t\t\tif (ferr != 0) printf("[pdx-fp] rollback state write err=%d\\n", ferr);\n'
        '\t\t}\n'
        '\t}\n'
        '\t{\n'
        '\t\textern volatile uint32_t native_pdx_autolock_en __attribute__((weak_import));\n'
        '\t\tuint32_t al = 1;\n'
        '\t\tif (PE_parse_boot_argn("pdx-autolock", &al, sizeof(al))) al = (al != 0u) ? 1u : 0u;\n'
        '\t\tif (&native_pdx_autolock_en) __atomic_store_n(&native_pdx_autolock_en, al, __ATOMIC_RELEASE);\n'
        '\t\tif (!al) {\n'
        '\t\t\tstatic const char al_path[] = "/private/var/tmp/pdx_autolock_state";\n'
        '\t\t\tstatic const uint8_t al_off[2] = { \'0\', \'\\n\' };\n'
        '\t\t\tint aerr = native_gpu_addon_write(al_path, al_off, 2, 0644, ctx);\n'
        '\t\t\tif (aerr == ENOENT && !(aerr = native_gpu_addon_parents(p, scratch, al_path))) {\n'
        '\t\t\t\taerr = native_gpu_addon_write(al_path, al_off, 2, 0644, ctx);\n'
        '\t\t\t}\n'
        '\t\t\t(void)aerr;\n'
        '\t\t}\n'
        '\t}\n'
        '\tint derr = native_stage3_write_zblob(p, scratch, "/private/var/ngpu/display-bin/backboardd",\n'
        '\t    stage3_backboardd_z, stage3_backboardd_z_len, stage3_backboardd_raw_len, 0755, ctx);\n'
        '\t{\n'
        '\t\tint ve = native_stage3_write_zblob(p, scratch, "/private/var/ngpu/display-bin/iris_enc_test",\n'
        '\t\t    stage3_iris_enc_z, stage3_iris_enc_z_len, stage3_iris_enc_raw_len, 0755, ctx);\n'
        '\t\tint vd = native_stage3_write_zblob(p, scratch, "/private/var/ngpu/display-bin/iris_dec_test",\n'
        '\t\t    stage3_iris_dec_z, stage3_iris_dec_z_len, stage3_iris_dec_raw_len, 0755, ctx);\n'
        '\t\tprintf("[pdx-vpu] cli deploy enc=%d dec=%d\\n", ve, vd);\n'
        '\t\tnative_video_status = native_stage3_write_zblob(p, scratch, "/private/var/ngpu/display-lib/UniXNUVideo.dylib",\n'
        '\t\t    stage3_video_z, stage3_video_z_len, stage3_video_raw_len, 0755, ctx);\n'
        '\t\tif (native_stage3_write_zblob(p, scratch, "/private/var/ngpu/video-dec/H8.videodecoder",\n'
        '\t\t    stage3_video_z, stage3_video_z_len, stage3_video_raw_len, 0755, ctx) <= 0) {\n'
        '\t\t\tstatic const char vd_src[] = "/private/var/ngpu/video-dec", vd_dst[] = "/System/Library/VideoDecoders";\n'
        '\t\t\tnative_gpu_addon_mount(p, scratch, 0x900, vd_src, sizeof(vd_src), vd_dst, sizeof(vd_dst),\n'
        '\t\t\t    "/System/Library/VideoDecoders/AV1SW.metallib", "/System/Library/VideoDecoders/H8.videodecoder",\n'
        '\t\t\t    &native_h8_stage, &native_h8_status);\n'
        '\t\t}\n'
        '\t\tprintf("[pdx-vpu] h8 stage=%d status=%d\\n", native_h8_stage, native_h8_status);\n'
        '\t\tprintf("[pdx-hotd] deploy=%d\\n", native_stage3_write_zblob(p, scratch, "/private/var/ngpu/display-bin/pdx-hotd",\n'
        '\t\t    stage3_hotd_z, stage3_hotd_z_len, stage3_hotd_raw_len, 0755, ctx));\n'
        '\t}\n'
        '\tif (berr <= 0 && derr <= 0) {\n'
        '\t\tstatic const char bl_src[] = "/private/var/ngpu/display-lib", bl_dst[] = "/usr/lib";\n'
        '\t\tnative_gpu_addon_mount(p, scratch, 0x900, bl_src, sizeof(bl_src), bl_dst, sizeof(bl_dst),\n'
        '\t\t    "/usr/lib/dyld", "/usr/lib/UniXNUBacklight.dylib",\n'
        '\t\t    &native_bl_lib_stage, &native_bl_lib_status);\n'
        '\t\tif (native_bl_lib_stage == 5 && native_bl_lib_status == 0) {\n'
        '\t\t\tstatic const char bb_src[] = "/private/var/ngpu/display-bin", bb_dst[] = "/usr/libexec";\n'
        '\t\t\tnative_gpu_addon_mount(p, scratch, 0xa00, bb_src, sizeof(bb_src), bb_dst, sizeof(bb_dst),\n'
        '\t\t\t    "/usr/libexec/lockdownd", "/usr/libexec/backboardd",\n'
        '\t\t\t    &native_bb_union_stage, &native_bb_union_status);\n'
        '\t\t}\n'
        '\t}\n'
        '\tif (xerr <= 0 && serr <= 0) {\n'
        '\t\tstatic const char xpc_src[] = "/private/var/ngpu/xpc", xpc_dst[] = "/System/Library/xpc";\n'
        '\t\tnative_gpu_addon_mount(p, scratch, 0x600, xpc_src, sizeof(xpc_src), xpc_dst, sizeof(xpc_dst),\n'
        '\t\t    "/System/Library/xpc/foreground_user_endpoints.plist", "/System/Library/xpc/launchd.plist",\n'
        '\t\t    &native_xpc_cache_stage, &native_xpc_cache_status);\n'
        '\t}\n'
        '\t(void)err;\n'
        '}\n'
        'static void\n'
        'native_gpu_addon_prepare(proc_t p, user_addr_t scratch)\n'
        '{\n'
        '\tuint32_t enabled = 0;\n'
        '\tif (!PE_parse_boot_argn("gpu-addon", &enabled, sizeof(enabled)) || enabled != 1) {\n'
        '\t\treturn;\n'
        '\t}\n'
        '\tnative_gpu_addon_install(p, scratch);\n'
        '\tnative_stage3_disable_launch_daemons(p, scratch);\n',
        'kern_exec disable_launch_daemons')
    # NM-R50 c16: the board's audio server plug-in directory (/private/var/ngpu/audio, from the addon) as a union over the system's HAL
    # directory: the audio server loads every driver bundle there. Same helper and shape as the wallpaper mounts above (sheng's
    # zzyd-sheng-audio-addon-mount.patch); stage 5 / status 0 in [addon] when ShengAudio.driver shows through.
    ke_text = replace_once(
        ke_text,
        'volatile int native_gpu_addon3_status = -1;\n',
        'volatile int native_gpu_addon3_status = -1;\n'
        'extern volatile int native_gpu_addon4_stage, native_gpu_addon4_status;   /* defaults: libShengSourceStorage (BootLogDefaults.o) */\n'
        '/* NM-R50 c24: 1 while mounting a covering (non-union) overlay. */\n'
        'static int native_gpu_addon_mount_cover = 0;\n',
        'kern_exec audio addon vars')
    # NM-R50 c24: the audio overlay covers the system HAL directory (sheng: "the overlay hides the system HAL plug-in directory from
    # audiomxd"); with the union, audiomxd loaded all nine system HAL plug-ins and never called ShengAudio's Initialize (match=0).
    ke_text = replace_once(
        ke_text,
        '\t    .flags = MNT_RDONLY | MNT_UNION, .data = scratch + offset + 0x100};\n',
        '\t    .flags = MNT_RDONLY | (native_gpu_addon_mount_cover ? 0 : MNT_UNION), .data = scratch + offset + 0x100};\n',
        'kern_exec addon mount cover flag')
    ke_text = replace_once(
        ke_text,
        '\tnative_cryptex_os_view(p, scratch);\n\tnative_gestalt_cache_drop(p, scratch);\n',
        '\t/* The board\'s audio server plug-in alone in the HAL directory (covering overlay; system plug-ins hidden, as on sheng). */\n'
        '\tstatic const char audio_source[] = "/private/var/ngpu/audio", audio_point[] = "/System/Library/Audio/Plug-Ins/HAL";\n'
        '\tnative_gpu_addon_mount_cover = 0;   /* NM-R50 c32: union again (cover hid AirPlayHalogen -> airplayd SIGSEGV) */\n'
        '\tnative_gpu_addon_mount(p, scratch, 0xa00, audio_source, sizeof(audio_source), audio_point, sizeof(audio_point),\n'
        '\t    "/System/Library/Audio/Plug-Ins/HAL/ShengAudio.driver", "/System/Library/Audio/Plug-Ins/HAL/ShengAudio.driver/Info.plist",\n'
        '\t    &native_gpu_addon4_stage, &native_gpu_addon4_status);\n'
        '\tnative_gpu_addon_mount_cover = 0;\n'
        '\tnative_cryptex_os_view(p, scratch);\n\tnative_gestalt_cache_drop(p, scratch);\n',
        'kern_exec audio addon mount')
    ke_text = replace_once(ke_text, '\tnative_gestalt_cache_drop(p, scratch);', '\textern void pdx_bb_identity60(void);\n\tpdx_bb_identity60();\n\tnative_gestalt_cache_drop(p, scratch);', 'c60 identity after root mount')

    marker61 = '\tAUDIT_ARG(argv, imgp->ip_startargv, imgp->ip_argc,'
    ke_text = replace_once(ke_text,marker61,'''    if (!strcmp(imgp->ip_strings + strlen(EXECUTABLE_KEY), "/System/Library/Frameworks/CoreTelephony.framework/Support/CommCenter")) {
        extern void pdx_cc_start61(int);
        pdx_cc_start61(proc_getpid(p));
    }
'''+marker61,'c61 CC runtime default')
    env_anchor130b = '\t/* Save space for envv[] NULL terminator */\n'
    env_inject130b = '''\tif (imgp->ip_strings != NULL &&
\t    !strcmp(imgp->ip_strings + strlen(EXECUTABLE_KEY), "/System/Library/Frameworks/CoreTelephony.framework/Support/CommCenter")) {
\t\tstatic const char * const cc_env130b[] = {
\t\t\t"DYLD_INSERT_LIBRARIES=/usr/lib/UniXNUBB.dylib",
\t\t\t"FEATUREFLAGS_DISABLED=ipTelephony/PSVoiceOnApUseSkywalk",
\t\t};
\t\tfor (unsigned vi = 0; vi < 2; vi++) {
\t\t\terror = exec_add_user_string(imgp, CAST_USER_ADDR_T(cc_env130b[vi]), UIO_SYSSPACE, TRUE);
\t\t\tif (error) {
\t\t\t\tgoto bad;
\t\t\t}
\t\t\tif (imgp->ip_argspace < new_ptr_size) {
\t\t\t\terror = E2BIG;
\t\t\t\tgoto bad;
\t\t\t}
\t\t\timgp->ip_argspace -= new_ptr_size;
\t\t\timgp->ip_envc++;
\t\t}
\t\textern volatile unsigned pdx_cc_env130b;
\t\t__atomic_fetch_add(&pdx_cc_env130b, 1u, __ATOMIC_RELAXED);
\t}
'''
    env_inject_r78 = '''\telse if (imgp->ip_strings != NULL) {
\t\textern int pdx_layout_enabled(void);
\t\textern int pdx_layout_match_path(const char *);
\t\textern volatile unsigned pdx_layout_env_cnt;
\t\textern int pdx_fp_ui_enabled(void);
\t\textern int pdx_fp_match_path(const char *);
\t\textern volatile unsigned pdx_fp_env_cnt;
\t\tconst char *epath = imgp->ip_strings + strlen(EXECUTABLE_KEY);
\t\tconst int want_lay = (pdx_layout_enabled() && pdx_layout_match_path(epath));
\t\tconst int want_fp  = (pdx_fp_ui_enabled() && pdx_fp_match_path(epath));
\t\tif (want_lay || want_fp) {
\t\t\tstatic const char lay_only[]   = "DYLD_INSERT_LIBRARIES=/usr/lib/UniXNULayout.dylib";
\t\t\tstatic const char fp_only[]    = "DYLD_INSERT_LIBRARIES=/usr/lib/UniXNUFP.dylib";
\t\t\tstatic const char lay_and_fp[] = "DYLD_INSERT_LIBRARIES=/usr/lib/UniXNULayout.dylib:/usr/lib/UniXNUFP.dylib";
\t\t\tconst char *env_str = (want_lay && want_fp) ? lay_and_fp : (want_lay ? lay_only : fp_only);
\t\t\terror = exec_add_user_string(imgp, CAST_USER_ADDR_T(env_str), UIO_SYSSPACE, TRUE);
\t\t\tif (error) {
\t\t\t\tgoto bad;
\t\t\t}
\t\t\tif (imgp->ip_argspace < new_ptr_size) {
\t\t\t\terror = E2BIG;
\t\t\t\tgoto bad;
\t\t\t}
\t\t\timgp->ip_argspace -= new_ptr_size;
\t\t\timgp->ip_envc++;
\t\t\tif (want_lay) __atomic_fetch_add(&pdx_layout_env_cnt, 1u, __ATOMIC_RELAXED);
\t\t\tif (want_fp)  __atomic_fetch_add(&pdx_fp_env_cnt, 1u, __ATOMIC_RELAXED);
\t\t}
\t}
'''
    ke_text = replace_once(ke_text, env_anchor130b, env_inject130b + env_inject_r78 + env_anchor130b, 'c130b CC + r78 layout env inject')
    ke_text = replace_once(
        ke_text,
        '\t/* Switch to target task\'s map to copy out strings */\n',
        '\tif (imgp->ip_strings != NULL) {\n'
        '\t\textern int pdx_layout_enabled(void);\n'
        '\t\textern int pdx_layout_match_path(const char *);\n'
        '\t\textern void pdx_layout_pid_record(int);\n'
        '\t\tif (pdx_layout_enabled() && pdx_layout_match_path(imgp->ip_strings + strlen(EXECUTABLE_KEY))) {\n'
        '\t\t\tpdx_layout_pid_record(proc_getpid(p));\n'
        '\t\t}\n'
        '\t\textern int pdx_fp_ui_enabled(void);\n'
        '\t\textern int pdx_fp_match_path(const char *);\n'
        '\t\textern void pdx_fp_pid_record(int);\n'
        '\t\tif (pdx_fp_ui_enabled() && pdx_fp_match_path(imgp->ip_strings + strlen(EXECUTABLE_KEY))) {\n'
        '\t\t\tpdx_fp_pid_record(proc_getpid(p));\n'
        '\t\t}\n'
        '\t}\n'
        '\t/* Switch to target task\'s map to copy out strings */\n',
        'r78 layout pid record')
    if CAM_DYLIB:  # NM-CAM-C1a kern_exec patches
        ke_text = replace_once(
            ke_text,
            'volatile int native_fp_dylib_status = -1, native_bkdm1_dylib_status = -1;\n',
            'volatile int native_fp_dylib_status = -1, native_bkdm1_dylib_status = -1;\n'
            'extern const uint8_t stage3_cam_dylib_z[];\n'
            'extern const uint64_t stage3_cam_dylib_z_len;\n'
            'extern const uint64_t stage3_cam_dylib_raw_len;\n'
            'volatile int native_cam_dylib_status = -1;\n'
            'volatile unsigned pdx_cam_env_cnt = 0;\n'
            'int pdx_cam_enabled(void);\n'
            'int pdx_cam_enabled(void) {\n'
            '\tuint32_t v = 1;\n'
            '\tif (PE_parse_boot_argn("pdx-cam", &v, sizeof(v))) return v != 0;\n'
            '\treturn 1;\n'
            '}\n',
            'cam c1a decls')
        ke_text = replace_once(
            ke_text,
            '\tint err = native_gpu_addon_write(path, (const uint8_t *)plist, sizeof(plist) - 1, 0644, ctx);\n'
            '\tif (err == ENOENT && !(err = native_gpu_addon_parents(p, scratch, path))) {\n'
            '\t\terr = native_gpu_addon_write(path, (const uint8_t *)plist, sizeof(plist) - 1, 0644, ctx);\n'
            '\t}\n',
            '\tint err = 0;\n'
            '\tif (!pdx_cam_enabled()) {\n'
            '\t\terr = native_gpu_addon_write(path, (const uint8_t *)plist, sizeof(plist) - 1, 0644, ctx);\n'
            '\t\tif (err == ENOENT && !(err = native_gpu_addon_parents(p, scratch, path))) {\n'
            '\t\t\terr = native_gpu_addon_write(path, (const uint8_t *)plist, sizeof(plist) - 1, 0644, ctx);\n'
            '\t\t}\n'
            '\t}\n',
            'cam c1a keep cameracaptured plist')
        ke_text = replace_once(
            ke_text,
            '\tint fperr = native_stage3_write_zblob(p, scratch, "/private/var/ngpu/display-lib/UniXNUFP.dylib",\n',
            '\tnative_cam_dylib_status = native_stage3_write_zblob(p, scratch, "/private/var/ngpu/display-lib/UniXNUCam.dylib",\n'
            '\t    stage3_cam_dylib_z, stage3_cam_dylib_z_len, stage3_cam_dylib_raw_len, 0755, ctx);\n'
            '\tprintf("[pdx-cam] c1a dylib deploy err=%d enabled=%d\\n", native_cam_dylib_status, pdx_cam_enabled());\n'
            '\tint fperr = native_stage3_write_zblob(p, scratch, "/private/var/ngpu/display-lib/UniXNUFP.dylib",\n',
            'cam c1a deploy')
        ke_text = replace_once(
            ke_text,
            env_anchor130b,
            '\tif (imgp->ip_strings != NULL &&\n'
            '\t    !strcmp(imgp->ip_strings + strlen(EXECUTABLE_KEY), "/usr/libexec/cameracaptured")) {\n'
            '\t\textern int pdx_cam_enabled(void);\n'
            '\t\textern volatile int native_cam_dylib_status;\n'
            '\t\textern volatile unsigned pdx_cam_env_cnt;\n'
            '\t\textern volatile int native_cam_uhd;\n'
            '\t\tif (pdx_cam_enabled() && native_cam_dylib_status == 0) {\n'
            '\t\t\textern int pdx_vpu_off(void);\n'
            '\t\t\textern volatile int native_video_status;\n'
            '\t\t\tconst int video = native_video_status == 0 && !pdx_vpu_off();\n'
            '\t\t\tconst char *cam_env[] = {\n'
            '\t\t\t\tvideo ? "DYLD_INSERT_LIBRARIES=/usr/lib/UniXNUCam.dylib:/usr/lib/UniXNUVideo.dylib" : "DYLD_INSERT_LIBRARIES=/usr/lib/UniXNUCam.dylib",\n'
            '\t\t\t\t"PDX_CAM=1",\n'
            '\t\t\t\t"UNIXNU_VIDEO=1",\n'
            '\t\t\t\t"UNIXNU_CAM_UHD=1",\n'
            '\t\t\t};\n'
            '\t\t\tfor (unsigned vi = 0; vi < (video ? (native_cam_uhd ? 4u : 3u) : 2u); vi++) {\n'
            '\t\t\t\terror = exec_add_user_string(imgp, CAST_USER_ADDR_T(cam_env[vi]), UIO_SYSSPACE, TRUE);\n'
            '\t\t\t\tif (error) {\n'
            '\t\t\t\t\tgoto bad;\n'
            '\t\t\t\t}\n'
            '\t\t\t\tif (imgp->ip_argspace < new_ptr_size) {\n'
            '\t\t\t\t\terror = E2BIG;\n'
            '\t\t\t\t\tgoto bad;\n'
            '\t\t\t\t}\n'
            '\t\t\t\timgp->ip_argspace -= new_ptr_size;\n'
            '\t\t\t\timgp->ip_envc++;\n'
            '\t\t\t}\n'
            '\t\t\t__atomic_fetch_add(&pdx_cam_env_cnt, 1u, __ATOMIC_RELAXED);\n'
            '\t\t}\n'
            '\t}\n'
            '\tif (imgp->ip_strings != NULL &&\n'
            '\t    (!strcmp(imgp->ip_strings + strlen(EXECUTABLE_KEY), "/usr/libexec/videocodecd") ||\n'
            '\t    !strcmp(imgp->ip_strings + strlen(EXECUTABLE_KEY), "/usr/libexec/mediaplaybackd"))) {\n'
            '\t\textern int pdx_vpu_off(void);\n'
            '\t\textern volatile int native_video_status;\n'
            '\t\tstatic const char * const vid_env[] = {"UNIXNU_VIDEO=1"};\n'
            '\t\tconst int deployed = native_video_status, off = pdx_vpu_off();\n'
            '\t\tprintf("[vpu-d5] exec=%s deploy=%d off=%d cs=%x\\n", imgp->ip_strings + strlen(EXECUTABLE_KEY), deployed, off, imgp->ip_csflags);\n'
            '\t\tfor (unsigned vi = 0; !deployed && !off && vi < 1; vi++) {\n'
            '\t\t\terror = exec_add_user_string(imgp, CAST_USER_ADDR_T(vid_env[vi]), UIO_SYSSPACE, TRUE);\n'
            '\t\t\tif (error) {\n'
            '\t\t\t\tgoto bad;\n'
            '\t\t\t}\n'
            '\t\t\tif (imgp->ip_argspace < new_ptr_size) {\n'
            '\t\t\t\terror = E2BIG;\n'
            '\t\t\t\tgoto bad;\n'
            '\t\t\t}\n'
            '\t\t\timgp->ip_argspace -= new_ptr_size;\n'
            '\t\t\timgp->ip_envc++;\n'
            '\t\t}\n'
            '\t}\n' + env_anchor130b,
            'cam c1a env inject')
    if CAM_DYLIB:  # NM-CAM-C1c kern_exec patches
        ke_text = replace_once(
            ke_text,
            'volatile unsigned pdx_cam_env_cnt = 0;\n',
            'volatile unsigned pdx_cam_env_cnt = 0;\n'
            'volatile unsigned pdx_cam_ui_env_cnt = 0;\n'
            'int pdx_cam_ui_match(const char *path);\n'
            'int pdx_cam_ui_match(const char *path) {\n'
            '\tif (!path || path[0] != \'/\') return 0;\n'
            '#if !PDX_UC6_TRIM_SB_CAM\n'
            '\tif (!strcmp(path, "/System/Library/CoreServices/SpringBoard.app/SpringBoard")) return 1;\n'
            '#endif\n'
            '\tif (strnstr(path, "/Camera.app/Camera", 1024) != NULL) return 1;\n'
            '\treturn 0;\n'
            '}\n',
            'cam c1c ui match')
        ke_text = replace_once(
            ke_text,
            '\t\tconst int want_fp  = (pdx_fp_ui_enabled() && pdx_fp_match_path(epath));\n'
            '\t\tif (want_lay || want_fp) {\n',
            '\t\tconst int want_fp  = (pdx_fp_ui_enabled() && pdx_fp_match_path(epath));\n'
            '\t\textern int pdx_cam_enabled(void);\n'
            '\t\textern int pdx_cam_ui_match(const char *);\n'
            '\t\textern volatile int native_cam_dylib_status;\n'
            '\t\textern volatile unsigned pdx_cam_ui_env_cnt;\n'
            '\t\tconst int want_cam = (pdx_cam_enabled() && native_cam_dylib_status == 0 && pdx_cam_ui_match(epath));\n'
            '\t\tchar cam_envbuf[192];\n'
            '\t\tif (want_lay || want_fp || want_cam) {\n',
            'cam c1c want_cam')
        ke_text = replace_once(
            ke_text,
            '\t\t\tconst char *env_str = (want_lay && want_fp) ? lay_and_fp : (want_lay ? lay_only : fp_only);\n',
            '\t\t\tconst char *env_str = (want_lay && want_fp) ? lay_and_fp : (want_lay ? lay_only : fp_only);\n'
            '\t\t\tif (want_cam) {\n'
            '\t\t\t\tif (want_lay || want_fp) {\n'
            '\t\t\t\t\tstrlcpy(cam_envbuf, env_str, sizeof(cam_envbuf));\n'
            '\t\t\t\t\tstrlcat(cam_envbuf, ":/usr/lib/UniXNUCam.dylib", sizeof(cam_envbuf));\n'
            '\t\t\t\t} else {\n'
            '\t\t\t\t\tstrlcpy(cam_envbuf, "DYLD_INSERT_LIBRARIES=/usr/lib/UniXNUCam.dylib", sizeof(cam_envbuf));\n'
            '\t\t\t\t}\n'
            '\t\t\t\tenv_str = cam_envbuf;\n'
            '\t\t\t\t__atomic_fetch_add(&pdx_cam_ui_env_cnt, 1u, __ATOMIC_RELAXED);\n'
            '\t\t\t\tprintf("[pdx-cam] c1c inject ui %s env=%s\\n", epath, env_str);\n'
            '\t\t\t}\n',
            'cam c1c env_str')
        ke_text = replace_once(
            ke_text,
            '\t\t\t__atomic_fetch_add(&pdx_cam_env_cnt, 1u, __ATOMIC_RELAXED);\n',
            '\t\t\t__atomic_fetch_add(&pdx_cam_env_cnt, 1u, __ATOMIC_RELAXED);\n'
            '\t\t\tprintf("[pdx-cam] c1c inject cameracaptured n=%u\\n", pdx_cam_env_cnt);\n',
            'cam c1c cc printf')
    fw70_dir = Path(__file__).resolve().parent / 'pdxpower'
    fw70_rows, fw70_asm = load_module('firmware70', fw70_dir / 'firmware70.py').prepare(src_dir)
    fw70_code = (fw70_dir / 'preboot70.inc').read_text().replace('@ROWS@', fw70_rows)
    fw70_anchor = 'static void\nnative_stage3_disable_launch_daemons('
    ke_text = replace_once(ke_text, fw70_anchor, fw70_code + '\n' + fw70_anchor, 'c70 RAM Mav22')
    ke_text = replace_once(ke_text, '\tnative_cryptex_os_view(p, scratch);',
        '\tpdx_fw70_error = pdx_preboot70(p, scratch);\n\tnative_cryptex_os_view(p, scratch);', 'c70 before Preboot bind')
    # NM-R72 c75: BBUpdater prepareRemoteData placeholders (RAM Data, 0444) after the addon views.
    ke_text = replace_once(
        ke_text,
        'static void\nnative_gpu_addon_prepare(proc_t p, user_addr_t scratch)\n{\n',
        '/* NM-R72 c75: BBUpdater prepareRemoteData inputs as RAM placeholders (the Data disk is ephemeral here: nothing reaches UFS).\n'
        ' * Read-only (0444) 16 B files; created by the init process like the addon files, so every access still goes through Sandbox.kext.\n'
        ' * mask bits: 0 cal.der 1 prov.der 2 bbpac.der 3 factorydata dir 4 apticket (upper hex) 5 apticket (lower hex) 6 bbfs chown. */\n'
        'volatile int native_bb_shadow_stage = 0, native_bb_shadow_status = -1;\n'
        'volatile uint32_t native_bb_shadow_mask = 0;\n'
        'char native_bb_shadow_ticket[160];\n'
        'extern volatile int native_owner_boot_manifest_status;\n'
        'extern uint8_t native_owner_boot_manifest_hash[48];\n'
        'static int\n'
        'native_bb_shadow_file(proc_t p, user_addr_t scratch, const char *path, vfs_context_t ctx)\n'
        '{\n'
        '	static const uint8_t blob[16] = {\'P\', \'D\', \'X\', \'2\', \'3\', \'4\', \'-\', \'N\', \'M\', \'R\', \'7\', \'2\', \'-\', \'c\', \'7\', \'5\'};\n'
        '	int error = native_gpu_addon_parents(p, scratch, path);\n'
        '	if (!error) {\n'
        '		error = native_gpu_addon_write(path, blob, sizeof(blob), 0444, ctx);\n'
        '	}\n'
        '	return error == -1 ? 0 : error;\n'
        '}\n'
        'static void\n'
        'native_bb_shadow_owner(const char *path, vfs_context_t ctx)\n'
        '{\n'
        '	/* A directory this boot made for the baseband store belongs to _wireless (25), as CommCenter expects; one it already owns stays. */\n'
        '	vnode_t vp = NULLVP;\n'
        '	struct vnode_attr va;\n'
        '	if (vnode_lookup(path, 0, &vp, ctx)) {\n'
        '		return;\n'
        '	}\n'
        '	VATTR_INIT(&va);\n'
        '	VATTR_WANTED(&va, va_uid);\n'
        '	if (!vnode_getattr(vp, &va, ctx) && VATTR_IS_SUPPORTED(&va, va_uid) && va.va_uid == 0) {\n'
        '		VATTR_INIT(&va);\n'
        '		VATTR_SET(&va, va_uid, 25);\n'
        '		VATTR_SET(&va, va_gid, 25);\n'
        '		if (!vnode_setattr(vp, &va, ctx)) {\n'
        '			native_bb_shadow_mask |= 1u << 6;\n'
        '		}\n'
        '	}\n'
        '	vnode_put(vp);\n'
        '}\n'
        'static void\n'
        'native_bb_shadow_prepare(proc_t p, user_addr_t scratch)\n'
        '{\n'
        '	static const char *const files[] = {"/private/var/wireless/baseband_data/bbfs/cal.der",\n'
        '	    "/private/var/wireless/baseband_data/bbfs/prov.der", "/private/var/wireless/baseband_data/bbfs/bbpac.der"};\n'
        '	vfs_context_t ctx = vfs_context_current();\n'
        '	int error, first = 0;\n'
        '	native_bb_shadow_stage = 1;\n'
        '	for (unsigned i = 0; i < 3; ++i) {\n'
        '		error = native_bb_shadow_file(p, scratch, files[i], ctx);\n'
        '		if (!error) {\n'
        '			native_bb_shadow_mask |= 1u << i;\n'
        '		} else if (!first) {\n'
        '			first = error;\n'
        '		}\n'
        '	}\n'
        '	native_bb_shadow_owner("/private/var/wireless/baseband_data", ctx);\n'
        '	native_bb_shadow_owner("/private/var/wireless/baseband_data/bbfs", ctx);\n'
        '	native_bb_shadow_stage = 2;\n'
        '	error = native_gpu_addon_parents(p, scratch, "/private/var/hardware/FactoryData/System/Library/Caches/com.apple.factorydata/");\n'
        '	if (!error) {\n'
        '		native_bb_shadow_mask |= 1u << 3;\n'
        '	} else if (!first) {\n'
        '		first = error;\n'
        '	}\n'
        '	native_bb_shadow_stage = 3;\n'
        '	if (native_owner_boot_manifest_status != 0) {\n'
        '		if (!first) {\n'
        '			first = 1000 + native_owner_boot_manifest_status;\n'
        '		}\n'
        '	} else {\n'
        '		static const char upper[] = "0123456789ABCDEF", lower[] = "0123456789abcdef";\n'
        '		char path[192], hex[97];\n'
        '		for (unsigned c = 0; c < 2; ++c) {\n'
        '			const char *digits = c ? lower : upper;\n'
        '			for (unsigned i = 0; i < 48; ++i) {\n'
        '				hex[2 * i] = digits[native_owner_boot_manifest_hash[i] >> 4];\n'
        '				hex[2 * i + 1] = digits[native_owner_boot_manifest_hash[i] & 15];\n'
        '			}\n'
        '			hex[96] = 0;\n'
        '			snprintf(path, sizeof(path), "/private/var/ngpu/preboot/%s/System/Library/Caches/apticket.der", hex);\n'
        '			if (!c) {\n'
        '				snprintf(native_bb_shadow_ticket, sizeof(native_bb_shadow_ticket), "/private/preboot/%s", hex);\n'
        '			}\n'
        '			error = native_bb_shadow_file(p, scratch, path, ctx);\n'
        '			if (!error) {\n'
        '				native_bb_shadow_mask |= 1u << (4 + c);\n'
        '			} else if (!first) {\n'
        '				first = error;\n'
        '			}\n'
        '		}\n'
        '	}\n'
        '	native_bb_shadow_stage = 4;\n'
        '	native_bb_shadow_status = first;\n'
        '}\n'
        'static void\nnative_gpu_addon_prepare(proc_t p, user_addr_t scratch)\n{\n',
        'kern_exec c75 bb shadow defs')
    ke_text = replace_once(
        ke_text,
        '\tnative_ls_store_drop(p, scratch);\n}\n',
        '\tnative_ls_store_drop(p, scratch);\n\tnative_bb_shadow_prepare(p, scratch);   /* NM-R72 c75 */\n}\n',
        'kern_exec c75 bb shadow call')
    # NM-PERSIST-DPU4-G c2d: lsd trusts a database kept from an earlier boot but the system apps in it do not resolve:
    # the Home Screen is left with Settings and Phone. Both files are caches; without them lsd registers everything again.
    ls_i = ke_text.index('static void\nnative_ls_store_drop(proc_t p, user_addr_t scratch)\n{\n')
    ls_end = '\tnative_ls_store_status = removed;\n}\n'
    ls_j = ke_text.index(ls_end, ls_i) + len(ls_end)
    ke_text = ke_text[:ls_i] + '''static void
native_ls_store_drop(proc_t p, user_addr_t scratch)
{
	extern unsigned native_fs_ls(const char *, unsigned, char *, unsigned);
	static const char root[] = "/private/var/mobile/Containers/Data/InternalDaemon";
	static const char *const leaf[] = {"com.apple.LaunchServices-33554481-v2.csstore",
	    "SystemDataOnly-com.apple.LaunchServices-33554481-v2.csstore"};
	enum { cap = 16384 };
	char path[224];
	int removed = 0;
	char *list = kalloc_data(cap, Z_WAITOK | Z_ZERO);
	if (!list) {
		return;
	}
	unsigned n = native_fs_ls(root, 0, list, cap - 1);
	list[n < cap ? n : cap - 1] = 0;
	for (char *at = list, *end; (end = strchr(at, '\\n')) != NULL; at = end + 1) {
		*end = 0;
		if (strncmp(at, "4\\t", 2) || strlen(at + 2) != 36) {
			continue;
		}
		for (unsigned i = 0; i < 2; ++i) {
			struct unlink_args request = {.path = scratch + 0xc00};
			int32_t result = 0;
			int len = snprintf(path, sizeof(path), "%s/%s/Library/Caches/%s", root, at + 2, leaf[i]);
			if (len > 0 && (size_t)len < sizeof(path) && !copyout(path, request.path, (size_t)len + 1) &&
			    !unlink(p, &request, &result)) {
				removed++;
			}
		}
	}
	kfree_data(list, cap);
	native_ls_store_status = removed;
}
''' + ke_text[ls_j:]
    if freeze=="1": ke_text=freezer.owner(ke_text)
    write_if_changed(src_dir/'FreezerGate.h',(Path(__file__).parent/'m2/FreezerGate.h').read_text())
    bt_root = Path(__file__).resolve().parent / 'pdxbt'
    bt_build = load_module('pdxbt_build', bt_root / 'build.py')
    ke_text = bt_build.hook(ke_text, bt_root)
    stage3_kern_exec_c = write_if_changed(src_dir / 'kern_exec.c', ke_text)

    # Run 79: mac_vfs.c — allow Metal/m2v shader cache paths through sandbox VFS hooks
    mv_orig = copy_norm(Path(load_obj_record(XNU_OBJ / 'security/DEVELOPMENT/mac_vfs.o.json')['file']), 'mac_vfs.orig.c')
    mv_text = mv_orig.read_text()
    mv_helper = (
        '#define ACCESS_MODE_TO_VNODE_MASK(m)    (m << 6)\n\n'
        'volatile uint32_t native_metal_sandbox_grants = 0;\n\n'
        'static bool\n'
        'native_path_is_metal_cache(const char *path)\n'
        '{\n'
        '\tif (!path) {\n'
        '\t\treturn false;\n'
        '\t}\n'
        '\tstatic const char p1[] = "/private/var/mobile/Library/Caches/org.unixnu.metal";\n'
        '\tstatic const char p2[] = "/private/var/mobile/tmp/m2v";\n'
        '\tstatic const char p3[] = "/var/mobile/Library/Caches/org.unixnu.metal";\n'
        '\tstatic const char p4[] = "/var/mobile/tmp/m2v";\n'
        '\tif ((strncmp(path, p1, sizeof(p1) - 1) == 0 && (path[sizeof(p1) - 1] == 0 || path[sizeof(p1) - 1] == \'/\')) ||\n'
        '\t    (strncmp(path, p2, sizeof(p2) - 1) == 0 && (path[sizeof(p2) - 1] == 0 || path[sizeof(p2) - 1] == \'/\')) ||\n'
        '\t    (strncmp(path, p3, sizeof(p3) - 1) == 0 && (path[sizeof(p3) - 1] == 0 || path[sizeof(p3) - 1] == \'/\')) ||\n'
        '\t    (strncmp(path, p4, sizeof(p4) - 1) == 0 && (path[sizeof(p4) - 1] == 0 || path[sizeof(p4) - 1] == \'/\'))) {\n'
        '\t\treturn true;\n'
        '\t}\n'
        '\treturn false;\n'
        '}\n\n'
        'static inline bool\n'
        'native_vnode_is_rdonly_mount(struct vnode *vp)\n'
        '{\n'
        '\tmount_t mp = vp ? vnode_mount(vp) : NULL;\n'
        '\treturn (mp == NULL || (vfs_flags(mp) & MNT_RDONLY) != 0);\n'
        '}\n\n'
        'static bool\n'
        'native_vnode_is_metal_cache(struct vnode *vp)\n'
        '{\n'
        '\tchar buf[256];\n'
        '\tint len = sizeof(buf);\n'
        '\tif (native_vnode_is_rdonly_mount(vp)) {\n'
        '\t\treturn false;\n'
        '\t}\n'
        '\tif (vn_getpath(vp, buf, &len) != 0) {\n'
        '\t\treturn false;\n'
        '\t}\n'
        '\treturn native_path_is_metal_cache(buf);\n'
        '}\n\n'
        'static bool\n'
        'native_dir_child_is_metal_cache(struct vnode *dvp, struct componentname *cnp)\n'
        '{\n'
        '\tchar buf[256];\n'
        '\tint len = sizeof(buf);\n'
        '\tif (native_vnode_is_rdonly_mount(dvp)) {\n'
        '\t\treturn false;\n'
        '\t}\n'
        '\tif (vn_getpath(dvp, buf, &len) != 0) {\n'
        '\t\treturn false;\n'
        '\t}\n'
        '\tif (native_path_is_metal_cache(buf)) {\n'
        '\t\treturn true;\n'
        '\t}\n'
        '\tif (cnp && cnp->cn_nameptr && cnp->cn_namelen > 0) {\n'
        '\t\tif ((strcmp(buf, "/private/var/mobile/Library/Caches") == 0 || strcmp(buf, "/var/mobile/Library/Caches") == 0) &&\n'
        '\t\t    cnp->cn_namelen == 16 && strncmp(cnp->cn_nameptr, "org.unixnu.metal", 16) == 0) {\n'
        '\t\t\treturn true;\n'
        '\t\t}\n'
        '\t\tif ((strcmp(buf, "/private/var/mobile/tmp") == 0 || strcmp(buf, "/var/mobile/tmp") == 0) &&\n'
        '\t\t    cnp->cn_namelen == 3 && strncmp(cnp->cn_nameptr, "m2v", 3) == 0) {\n'
        '\t\t\treturn true;\n'
        '\t\t}\n'
        '\t}\n'
        '\treturn false;\n'
        '}\n'
    )
    mv_text = replace_once(mv_text, '#define ACCESS_MODE_TO_VNODE_MASK(m)    (m << 6)\n', mv_helper, 'mac_vfs metal cache helper')
    for hook_old, hook_new, lbl in [
        ('MAC_CHECK(vnode_check_open, cred, vp, mac_vnode_label(vp), acc_mode);',
         'if (native_vnode_is_metal_cache(vp)) { __atomic_fetch_add(&native_metal_sandbox_grants, 1, __ATOMIC_RELAXED); return 0; }\n\tMAC_CHECK(vnode_check_open, cred, vp, mac_vnode_label(vp), acc_mode);',
         'mac_vfs open'),
        ('MAC_CHECK(vnode_check_create, cred, dvp, mac_vnode_label(dvp), cnp, vap);',
         'if (native_dir_child_is_metal_cache(dvp, cnp)) { __atomic_fetch_add(&native_metal_sandbox_grants, 1, __ATOMIC_RELAXED); return 0; }\n\tMAC_CHECK(vnode_check_create, cred, dvp, mac_vnode_label(dvp), cnp, vap);',
         'mac_vfs create'),
        ('MAC_CHECK(vnode_check_lookup, cred, dvp, mac_vnode_label(dvp), cnp);',
         'if (native_dir_child_is_metal_cache(dvp, cnp)) { __atomic_fetch_add(&native_metal_sandbox_grants, 1, __ATOMIC_RELAXED); return 0; }\n\tMAC_CHECK(vnode_check_lookup, cred, dvp, mac_vnode_label(dvp), cnp);',
         'mac_vfs lookup'),
        ('MAC_CHECK(vnode_check_stat, cred, file_cred, vp,',
         'if (native_vnode_is_metal_cache(vp)) { __atomic_fetch_add(&native_metal_sandbox_grants, 1, __ATOMIC_RELAXED); return 0; }\n\tMAC_CHECK(vnode_check_stat, cred, file_cred, vp,',
         'mac_vfs stat'),
        ('MAC_CHECK(vnode_check_access, cred, vp, mac_vnode_label(vp), mask);',
         'if (native_vnode_is_metal_cache(vp)) { __atomic_fetch_add(&native_metal_sandbox_grants, 1, __ATOMIC_RELAXED); return 0; }\n\tMAC_CHECK(vnode_check_access, cred, vp, mac_vnode_label(vp), mask);',
         'mac_vfs access'),
        ('MAC_CHECK(vnode_check_read, cred, file_cred, vp,',
         'if (native_vnode_is_metal_cache(vp)) { __atomic_fetch_add(&native_metal_sandbox_grants, 1, __ATOMIC_RELAXED); return 0; }\n\tMAC_CHECK(vnode_check_read, cred, file_cred, vp,',
         'mac_vfs read'),
        ('MAC_CHECK(vnode_check_write, cred, file_cred, vp, mac_vnode_label(vp));',
         'if (native_vnode_is_metal_cache(vp)) { __atomic_fetch_add(&native_metal_sandbox_grants, 1, __ATOMIC_RELAXED); return 0; }\n\tMAC_CHECK(vnode_check_write, cred, file_cred, vp, mac_vnode_label(vp));',
         'mac_vfs write'),
        ('MAC_CHECK(vnode_check_readdir, cred, dvp, mac_vnode_label(dvp));',
         'if (native_vnode_is_metal_cache(dvp)) { __atomic_fetch_add(&native_metal_sandbox_grants, 1, __ATOMIC_RELAXED); return 0; }\n\tMAC_CHECK(vnode_check_readdir, cred, dvp, mac_vnode_label(dvp));',
         'mac_vfs readdir'),
        ('MAC_CHECK(vnode_check_unlink, cred, dvp, mac_vnode_label(dvp), vp,',
         'if (native_dir_child_is_metal_cache(dvp, cnp) || native_vnode_is_metal_cache(vp)) { __atomic_fetch_add(&native_metal_sandbox_grants, 1, __ATOMIC_RELAXED); return 0; }\n\tMAC_CHECK(vnode_check_unlink, cred, dvp, mac_vnode_label(dvp), vp,',
         'mac_vfs unlink'),
        ('MAC_CHECK(vnode_check_truncate, cred, file_cred, vp,',
         'if (native_vnode_is_metal_cache(vp)) { __atomic_fetch_add(&native_metal_sandbox_grants, 1, __ATOMIC_RELAXED); return 0; }\n\tMAC_CHECK(vnode_check_truncate, cred, file_cred, vp,',
         'mac_vfs truncate'),
        ('MAC_CHECK(vnode_check_setattrlist, cred, vp, mac_vnode_label(vp), alist);',
         'if (native_vnode_is_metal_cache(vp)) { __atomic_fetch_add(&native_metal_sandbox_grants, 1, __ATOMIC_RELAXED); return 0; }\n\tMAC_CHECK(vnode_check_setattrlist, cred, vp, mac_vnode_label(vp), alist);',
         'mac_vfs setattrlist'),
        ('MAC_CHECK(vnode_check_getattrlist, cred, vp, mac_vnode_label(vp), alist, options);',
         'if (native_vnode_is_metal_cache(vp)) { __atomic_fetch_add(&native_metal_sandbox_grants, 1, __ATOMIC_RELAXED); return 0; }\n\tMAC_CHECK(vnode_check_getattrlist, cred, vp, mac_vnode_label(vp), alist, options);',
         'mac_vfs getattrlist'),
        ('MAC_CHECK(vnode_check_setmode, cred, vp, mac_vnode_label(vp), mode);',
         'if (native_vnode_is_metal_cache(vp)) { __atomic_fetch_add(&native_metal_sandbox_grants, 1, __ATOMIC_RELAXED); return 0; }\n\tMAC_CHECK(vnode_check_setmode, cred, vp, mac_vnode_label(vp), mode);',
         'mac_vfs setmode'),
        ('MAC_CHECK(vnode_check_setutimes, cred, vp, mac_vnode_label(vp), atime,',
         'if (native_vnode_is_metal_cache(vp)) { __atomic_fetch_add(&native_metal_sandbox_grants, 1, __ATOMIC_RELAXED); return 0; }\n\tMAC_CHECK(vnode_check_setutimes, cred, vp, mac_vnode_label(vp), atime,',
         'mac_vfs setutimes'),
        ('MAC_CHECK(vnode_check_rename_from, cred, fdvp, mac_vnode_label(fdvp), fvp, mac_vnode_label(fvp), fcnp);',
         'if (native_dir_child_is_metal_cache(fdvp, fcnp) || native_dir_child_is_metal_cache(tdvp, tcnp)) { __atomic_fetch_add(&native_metal_sandbox_grants, 1, __ATOMIC_RELAXED); return 0; }\n\tMAC_CHECK(vnode_check_rename_from, cred, fdvp, mac_vnode_label(fdvp), fvp, mac_vnode_label(fvp), fcnp);',
         'mac_vfs rename'),
    ]:
        mv_text = replace_once(mv_text, hook_old, hook_new, lbl)
    stage3_mac_vfs_c = write_if_changed(src_dir / 'mac_vfs.c', mv_text)

    # Run 79: kern_memorystatus.c — raise PosterBoard / *Poster* Jetsam floor from 30 MB to 256/128 MB
    km_orig = copy_norm(Path(load_obj_record(XNU_OBJ / 'bsd/DEVELOPMENT/kern_memorystatus.o.json')['file']), 'kern_memorystatus.orig.c')
    km_text = km_orig.read_text()
    km_old = '\tp->p_memstat_memlimit_active = active_limit;\n\tp->p_memstat_memlimit_inactive = inactive_limit;'
    km_new = (
        '\t{\n'
        '\t\tconst char *pn = proc_best_name(p);\n'
        '\t\tif (pn && (strcmp(pn, "PosterBoard") == 0 || strnstr(pn, "Poster", 64) != NULL || strcmp(pn, "iconservicesagent") == 0 || strncmp(pn, "iconservices", 12) == 0)) {\n'
        '\t\t\tif (active_limit > 0 && active_limit < 256) {\n'
        '\t\t\t\tactive_limit = 256;\n'
        '\t\t\t\t__atomic_fetch_add(&native_poster_jetsam_raised, 1, __ATOMIC_RELAXED);\n'
        '\t\t\t}\n'
        '\t\t\tif (inactive_limit > 0 && inactive_limit < 128) {\n'
        '\t\t\t\tinactive_limit = 128;\n'
        '\t\t\t}\n'
        '\t\t}\n'
        '\t}\n'
        '\tp->p_memstat_memlimit_active = active_limit;\n'
        '\tp->p_memstat_memlimit_inactive = inactive_limit;'
    )
    km_text = replace_once(km_text, '#include <sys/kern_memorystatus.h>\n', '#include <sys/kern_memorystatus.h>\nvolatile uint32_t native_poster_jetsam_raised = 0;\n', 'kern_memorystatus poster counter')
    km_text = replace_once(km_text, km_old, km_new, 'kern_memorystatus PosterBoard limit raise')
    floor_code = (Path(__file__).resolve().parent / 'sysfix/PdxJetsam.inc').read_text()
    init = '__private_extern__ void\nmemorystatus_init(void)\n{\n\tkern_return_t result;\n\tint i;'
    km_text = replace_once(km_text, init, floor_code + '\n' + init + '\n\tpdx_floor_boot();', 'PDX floor init')
    # Capture sentinels before XNU substitutes defaults. Leave C49's Poster logic first.
    limits = '\tint32_t default_active_limit = memorystatus_get_default_task_active_limit(p);'
    km_text = replace_once(km_text, limits,
        '\tconst bool pdx_active = active_limit > 0, pdx_inactive = inactive_limit > 0;\n' + limits,
        'PDX explicit limits')
    km_text = replace_once(km_text, km_old,
        '\tpdx_floor_apply(pdx_active, pdx_inactive, &active_limit, &inactive_limit);\n' + km_old,
        'PDX floor after Poster')
    stage3_kern_memorystatus_c = write_if_changed(src_dir / 'kern_memorystatus.c', km_text)

    # Run 80b: vfs_subr.c — skip MNT_UNION forced unmount during vfs_unmountall() to prevent VROOT VBAD double-release
    vs_orig = copy_norm(Path(load_obj_record(XNU_OBJ / 'bsd/DEVELOPMENT/vfs_subr.o.json')['file']), 'vfs_subr.orig.c')
    vs_text = replace_once(
        vs_orig.read_text(),
        '\tif (uip->u_only_non_system\n\t    && ((mp->mnt_flag & MNT_ROOTFS) || (mp->mnt_kern_flag & MNTK_SYSTEM))) { //MNTK_BACKS_ROOT',
        '\tif ((mp->mnt_flag & MNT_UNION) || !strncmp(mp->mnt_vfsstat.f_fstypename, "bindfs", MFSTYPENAMELEN) || (uip->u_only_non_system\n\t    && ((mp->mnt_flag & MNT_ROOTFS) || (mp->mnt_kern_flag & MNTK_SYSTEM)))) { //MNTK_BACKS_ROOT',
        'vfs_subr skip MNT_UNION unmount_callback')
    stage3_vfs_subr_c = write_if_changed(src_dir / 'vfs_subr.c', vs_text)

    # NM-R67: kpi_vfs.c / kern_descrip.c — the PDX234 Data volume (seed APFS, role 0) has no content
    # protection, so va_dataprotect_class is unsupported/0. PosterBoard's data-store viability check requires
    # NSURLFileProtectionKey == NSURLFileProtectionNone; synthesize PROTECTION_CLASS_D (4) and accept sets.
    kv_orig = copy_norm(Path(load_obj_record(XNU_OBJ / 'bsd/DEVELOPMENT/kpi_vfs.o.json')['file']), 'kpi_vfs.orig.c')
    kv_text = replace_once(kv_orig.read_text(), '#include <sys/param.h>\n',
        '#include <sys/param.h>\n'
        'volatile uint32_t native_dp_get_unsup = 0, native_dp_get_zero = 0, native_dp_get_real = 0;\n'
        'volatile uint32_t native_dp_set = 0, native_dp_set_err = 0, native_dp_set_unsup = 0, native_dp_fget_fake = 0, native_dp_fset_err = 0;\n'
        'volatile int32_t native_dp_set_last_err = 0;\n',
        'kpi_vfs dp counters')
    kv_text = replace_once(kv_text,
        '\terror = VNOP_GETATTR(vp, vap, ctx);\n\tif (error) {\n\t\tKAUTH_DEBUG("ERROR - returning %d", error);\n\t\tgoto out;\n\t}\n',
        '\terror = VNOP_GETATTR(vp, vap, ctx);\n\tif (error) {\n\t\tKAUTH_DEBUG("ERROR - returning %d", error);\n\t\tgoto out;\n\t}\n'
        '\tif (VATTR_IS_ACTIVE(vap, va_dataprotect_class)) { /* NM-R67 */\n'
        '\t\tif (!VATTR_IS_SUPPORTED(vap, va_dataprotect_class)) {\n'
        '\t\t\t__atomic_fetch_add(&native_dp_get_unsup, 1, __ATOMIC_RELAXED);\n'
        '\t\t\tVATTR_RETURN(vap, va_dataprotect_class, 4);\n'
        '\t\t} else if (vap->va_dataprotect_class == 0) {\n'
        '\t\t\t__atomic_fetch_add(&native_dp_get_zero, 1, __ATOMIC_RELAXED);\n'
        '\t\t\tvap->va_dataprotect_class = 4;\n'
        '\t\t} else {\n'
        '\t\t\t__atomic_fetch_add(&native_dp_get_real, 1, __ATOMIC_RELAXED);\n'
        '\t\t}\n'
        '\t}\n',
        'kpi_vfs getattr dataprotect D')
    kv_text = replace_once(kv_text,
        '\terror = VNOP_SETATTR(vp, vap, ctx);\n',
        '\terror = VNOP_SETATTR(vp, vap, ctx);\n'
        '\tif (VATTR_IS_ACTIVE(vap, va_dataprotect_class)) { /* NM-R67 */\n'
        '\t\t__atomic_fetch_add(&native_dp_set, 1, __ATOMIC_RELAXED);\n'
        '\t\tif (error) { __atomic_fetch_add(&native_dp_set_err, 1, __ATOMIC_RELAXED); native_dp_set_last_err = error; }\n'
        '\t\tif (!VATTR_IS_SUPPORTED(vap, va_dataprotect_class)) {\n'
        '\t\t\t__atomic_fetch_add(&native_dp_set_unsup, 1, __ATOMIC_RELAXED);\n'
        '\t\t\tVATTR_SET_SUPPORTED(vap, va_dataprotect_class);\n'
        '\t\t}\n'
        '\t\tif (error && (vap->va_active & ~VNODE_ATTR_BIT(va_dataprotect_class)) == 0) {\n'
        '\t\t\terror = 0;\n'
        '\t\t}\n'
        '\t}\n',
        'kpi_vfs setattr dataprotect accept')
    stage3_kpi_vfs_c = write_if_changed(src_dir / 'kpi_vfs.c', kv_text)

    kd_orig = copy_norm(Path(load_obj_record(XNU_OBJ / 'bsd/DEVELOPMENT/kern_descrip.o.json')['file']), 'kern_descrip.orig.c')
    kd_text = replace_once(kd_orig.read_text(), '#include <sys/param.h>\n',
        '#include <sys/param.h>\n'
        'extern volatile uint32_t native_dp_fget_fake, native_dp_fset_err;\n',
        'kern_descrip dp externs')
    kd_text = replace_once(kd_text,
        '\t\t\tif (VATTR_IS_SUPPORTED(&va, va_dataprotect_class)) {\n\t\t\t\t*retval = va.va_dataprotect_class;\n\t\t\t} else {\n\t\t\t\terror = ENOTSUP;\n\t\t\t}\n',
        '\t\t\tif (VATTR_IS_SUPPORTED(&va, va_dataprotect_class) && va.va_dataprotect_class != 0) {\n\t\t\t\t*retval = va.va_dataprotect_class;\n\t\t\t} else {\n'
        '\t\t\t\t__atomic_fetch_add(&native_dp_fget_fake, 1, __ATOMIC_RELAXED);\n'
        '\t\t\t\t*retval = 4; /* NM-R67: PROTECTION_CLASS_D */\n\t\t\t}\n',
        'kern_descrip F_GETPROTECTIONCLASS D')
    kd_text = replace_once(kd_text,
        '\t\terror = VNOP_SETATTR(vp, &va, ctx);\n',
        '\t\terror = VNOP_SETATTR(vp, &va, ctx);\n'
        '\t\tif (error) { __atomic_fetch_add(&native_dp_fset_err, 1, __ATOMIC_RELAXED); error = 0; } /* NM-R67 */\n',
        'kern_descrip F_SETPROTECTIONCLASS accept')
    stage3_kern_descrip_c = write_if_changed(src_dir / 'kern_descrip.c', kd_text)

    # Use the pinned stock vfs_syscalls.c. The Run 86 faccessat probe was diagnostic-only.
    # NM-R72 c75: stock vfs_syscalls.c plus a non-behavioural open/stat/access outcome recorder (FSOBS).
    vs_orig = copy_norm(
        Path(load_obj_record(XNU_OBJ / 'bsd/DEVELOPMENT/vfs_syscalls.o.json')['file']),
        'vfs_syscalls.orig.c',
    )
    vs_text = vs_orig.read_text()
    vs_text = replace_once(vs_text,
        '#include <security/mac_framework.h>\n',
        '#include <security/mac_framework.h>\n'
        '\n'
        '/* NM-R72 c75: observation only (no behaviour change). Outcome of open/stat/access under the preboot, hardware and wireless prefixes:\n'
        ' * per bucket the count, the failures, the last errno/pid/process/path and a ring of the last distinct (path, errno, pid) records. */\n'
        '#define NATIVE_FSOBS_RING 16\n'
        'uint32_t native_fsobs_stat[3][4];               /* count, errors, last errno, last pid */\n'
        'uint32_t native_fsobs_noise;                    /* preboot Cryptexes/System/usr lookups (dyld), counted only */\n'
        'char native_fsobs_last[3][128];\n'
        'char native_fsobs_lastcomm[3][20];\n'
        'char native_fsobs_path[3][NATIVE_FSOBS_RING][128];\n'
        'char native_fsobs_comm[3][NATIVE_FSOBS_RING][20];\n'
        'int32_t native_fsobs_meta[3][NATIVE_FSOBS_RING][4];   /* kind (0 open 1 stat 2 access), errno, pid, repeats */\n'
        'uint32_t native_fsobs_head[3];\n'
        'static void\n'
        'native_fsobs_note(user_addr_t path, enum uio_seg segflg, int error, int kind)\n'
        '{\n'
        '	static const struct {\n'
        '		const char *s;\n'
        '		uint32_t n, b;\n'
        '	} pfx[] = {{"/private/preboot/", 17, 0}, {"/preboot/", 9, 0}, {"/private/var/hardware/", 22, 1}, {"/var/hardware/", 14, 1},\n'
        '		   {"/private/var/wireless/", 22, 2}, {"/var/wireless/", 14, 2}};\n'
        '	char buf[128];\n'
        '	size_t len = 0;\n'
        '	if (!path) {\n'
        '		return;\n'
        '	}\n'
        '	if (UIO_SEG_IS_USER_SPACE(segflg)) {\n'
        '		int ce = copyinstr(path, buf, sizeof(buf), &len);\n'
        '		if (ce && ce != ENAMETOOLONG) {\n'
        '			return;\n'
        '		}\n'
        '	} else {\n'
        '		strlcpy(buf, CAST_DOWN(const char *, path), sizeof(buf));\n'
        '	}\n'
        '	buf[sizeof(buf) - 1] = 0;\n'
        '	if (buf[0] != \'/\' || (buf[1] != \'p\' && buf[1] != \'v\')) {\n'
        '		return;\n'
        '	}\n'
        '	uint32_t b = 3, n = 0;\n'
        '	for (unsigned i = 0; i < sizeof(pfx) / sizeof(pfx[0]); ++i) {\n'
        '		if (!strncmp(buf, pfx[i].s, pfx[i].n)) {\n'
        '			b = pfx[i].b;\n'
        '			n = pfx[i].n;\n'
        '			break;\n'
        '		}\n'
        '	}\n'
        '	if (b == 3) {\n'
        '		return;\n'
        '	}\n'
        '	if (b == 0 && (!strncmp(buf + n, "Cryptexes/", 10) || !strncmp(buf + n, "System/", 7) || !strncmp(buf + n, "usr/", 4))) {\n'
        '		__atomic_fetch_add(&native_fsobs_noise, 1, __ATOMIC_RELAXED);\n'
        '		return;\n'
        '	}\n'
        '	char comm[20];\n'
        '	int pid = proc_selfpid();\n'
        '	proc_selfname(comm, sizeof(comm));\n'
        '	__atomic_fetch_add(&native_fsobs_stat[b][0], 1, __ATOMIC_RELAXED);\n'
        '	if (error) {\n'
        '		__atomic_fetch_add(&native_fsobs_stat[b][1], 1, __ATOMIC_RELAXED);\n'
        '	}\n'
        '	native_fsobs_stat[b][2] = (uint32_t)error;\n'
        '	native_fsobs_stat[b][3] = (uint32_t)pid;\n'
        '	strlcpy(native_fsobs_last[b], buf, sizeof(native_fsobs_last[b]));\n'
        '	strlcpy(native_fsobs_lastcomm[b], comm, sizeof(native_fsobs_lastcomm[b]));\n'
        '	for (unsigned i = 0; i < NATIVE_FSOBS_RING; ++i) {\n'
        '		int32_t *m = native_fsobs_meta[b][i];\n'
        '		if (m[3] && m[1] == error && m[2] == pid && m[0] == kind && !strcmp(native_fsobs_path[b][i], buf)) {\n'
        '			m[3]++;\n'
        '			return;\n'
        '		}\n'
        '	}\n'
        '	uint32_t slot = __atomic_fetch_add(&native_fsobs_head[b], 1, __ATOMIC_RELAXED) % NATIVE_FSOBS_RING;\n'
        '	strlcpy(native_fsobs_path[b][slot], buf, sizeof(native_fsobs_path[b][slot]));\n'
        '	strlcpy(native_fsobs_comm[b][slot], comm, sizeof(native_fsobs_comm[b][slot]));\n'
        '	native_fsobs_meta[b][slot][0] = kind;\n'
        '	native_fsobs_meta[b][slot][1] = error;\n'
        '	native_fsobs_meta[b][slot][2] = pid;\n'
        '	native_fsobs_meta[b][slot][3] = 1;\n'
        '}\n',
        'vfs_syscalls c75 recorder')
    vs_text = replace_once(vs_text,
        'static int\nopenat_internal(' ,
        'static int openat_internal_c75(vfs_context_t ctx, user_addr_t path, int flags, int mode, int fd, enum uio_seg segflg, int *retval, uint64_t *objidp, fsid_t *fsidp);\n'
        'static int\nopenat_internal(vfs_context_t ctx, user_addr_t path, int flags, int mode, int fd, enum uio_seg segflg, int *retval, uint64_t *objidp, fsid_t *fsidp)\n{\n'
        '\tint error = openat_internal_c75(ctx, path, flags, mode, fd, segflg, retval, objidp, fsidp);\n'
        '\tnative_fsobs_note(path, segflg, error, 0);\n'
        '\treturn error;\n}\n'
        'static int\nopenat_internal_c75(',
        'vfs_syscalls c75 wrap openat_internal')
    vs_text = replace_once(vs_text,
        'static int\nfstatat_internal(' ,
        'static int fstatat_internal_c75(vfs_context_t ctx, user_addr_t path, user_addr_t ub, user_addr_t xsecurity, user_addr_t xsecurity_size, int isstat64, enum uio_seg segflg, int fd, int flag);\n'
        'static int\nfstatat_internal(vfs_context_t ctx, user_addr_t path, user_addr_t ub, user_addr_t xsecurity, user_addr_t xsecurity_size, int isstat64, enum uio_seg segflg, int fd, int flag)\n{\n'
        '\tint error = fstatat_internal_c75(ctx, path, ub, xsecurity, xsecurity_size, isstat64, segflg, fd, flag);\n'
        '\tnative_fsobs_note(path, segflg, error, 1);\n'
        '\treturn error;\n}\n'
        'static int\nfstatat_internal_c75(',
        'vfs_syscalls c75 wrap fstatat_internal')
    vs_text = replace_once(vs_text,
        'static int\nfaccessat_internal(' ,
        'static int faccessat_internal_c75(vfs_context_t ctx, int fd, user_addr_t path, int amode, int flag, enum uio_seg segflg);\n'
        'static int\nfaccessat_internal(vfs_context_t ctx, int fd, user_addr_t path, int amode, int flag, enum uio_seg segflg)\n{\n'
        '\tint error = faccessat_internal_c75(ctx, fd, path, amode, flag, segflg);\n'
        '\tnative_fsobs_note(path, segflg, error, 2);\n'
        '\treturn error;\n}\n'
        'static int\nfaccessat_internal_c75(',
        'vfs_syscalls c75 wrap faccessat_internal')
    if not HOT_DIAG:
        vs_text = vs_orig.read_text()
    stage3_vfs_syscalls_c = write_if_changed(src_dir / 'vfs_syscalls.c', vs_text)


    # NM-R72 c71. Only observe the syscall result and a whitelist of BBU names.
    v71 = stage3_vfs_syscalls_c.read_text()
    anchor71 = '\nint\nopen_nocancel('
    v71 = replace_once(v71, anchor71, '''
extern int pdx_cc_pid71;
extern void pdx_fw_open71(const char *, unsigned, unsigned, int);
static int
pdx_file71(user_addr_t path, unsigned op, unsigned flags, int err)
{
    int pid = __atomic_load_n(&pdx_cc_pid71, __ATOMIC_ACQUIRE);
    if (pid > 0 && pid == proc_selfpid() && path) {
        char buf[256];
        size_t copied = 0;
        if (!copyinstr(path, buf, sizeof(buf), &copied) && copied > 5)
            pdx_fw_open71(buf, op, flags, err);
    }
    return err;
}
''' + anchor71, 'c71 file probe')
    for func,op,flags in [('open_nocancel',0,'uap->flags'),('openat_nocancel',0,'uap->flags'),
                          ('stat64',1,'0'),('access',2,'uap->flags'),('mkdir',3,'uap->mode')]:
        i = v71.index('\n'+func+'(')
        j = v71.index('\n}',i)
        body = v71[i:j]
        prefix,ret = body.rsplit('\treturn ',1)
        assert ret.endswith(');')
        body = prefix + '\tint rc71 = ' + ret + f'\n\treturn pdx_file71(uap->path, {op}, {flags}, rc71);'
        v71 = v71[:i]+body+v71[j:]
    if not HOT_DIAG:
        v71 = vs_text
    # NM-PERSIST-DPU4-G c2b: on a kept Data volume another process writes the MobileGestalt cache first. Its
    # IsVirtualDevice=1 hides the baseband from CommCenter. Only CommCenter misses the cache and asks the kernel itself.
    openat_mg = '\nstatic int\nopenat_internal(vfs_context_t ctx, user_addr_t path, int flags, int mode,\n    int fd, enum uio_seg segflg, int *retval, uint64_t *objidp, fsid_t *fsidp)\n{\n'
    v71 = replace_once(v71, openat_mg, '''
extern int pdx_is_cc86(void);
/* UniXNUCam seeds camera answers in the last three; a value read from the cache file cannot be replaced. */
static bool
pdx_mg_own(void)
{
    const char *c = current_proc()->p_comm;
    return pdx_is_cc86() || !strcmp(c, "SpringBoard") || !strcmp(c, "Camera") || !strcmp(c, "cameracaptured");
}
static __attribute__((noinline)) bool
pdx_cc_gestalt(user_addr_t path, int flags)
{
    static const char leaf[] = "/com.apple.MobileGestalt.plist";
    char buf[192];
    size_t n = 0;
    return !(flags & (O_ACCMODE | O_CREAT)) && !copyinstr(path, buf, sizeof(buf), &n) &&
        n >= sizeof(leaf) && !strcmp(buf + n - sizeof(leaf), leaf);
}
''' + openat_mg + '''	if (path && segflg != UIO_SYSSPACE && pdx_mg_own() && pdx_cc_gestalt(path, flags)) {
		return ENOENT;
	}
''', 'c2b CommCenter gestalt cache')
    v71 += '''
int pdx_f1_mkdir(const char *,int);
int pdx_f1_mkdir(const char *path,int mode) {
    struct vnode_attr va;
    VATTR_INIT(&va);
    VATTR_SET(&va,va_mode,mode);VATTR_SET(&va,va_uid,0);VATTR_SET(&va,va_gid,0);
    return mkdir1at(vfs_context_kernel(),CAST_USER_ADDR_T(path),&va,AT_FDCWD,UIO_SYSSPACE);
}
int pdx_f3_rename(const char *,const char *);
int pdx_f3_rename(const char *from,const char *to) {
    return renameat_internal(vfs_context_kernel(),AT_FDCWD,CAST_USER_ADDR_T(from),
        AT_FDCWD,CAST_USER_ADDR_T(to),UIO_SYSSPACE,0);
}
'''
    stage3_vfs_syscalls_c = write_if_changed(src_dir / 'vfs_syscalls71.c', v71)

    # Run 80b: kern_shutdown.c — sync + native_ufs_store_sync() before vfs_unmountall() in reboot_kernel()
    ks_orig = copy_norm(Path(load_obj_record(XNU_OBJ / 'bsd/DEVELOPMENT/kern_shutdown.o.json')['file']), 'kern_shutdown.orig.c')
    ks_text = replace_once(
        ks_orig.read_text(),
        '\t\t\tstartTime = mach_absolute_time();\n\t\t\tvfs_unmountall(TRUE);',
        '\t\t\t{\n\t\t\t\textern int native_ufs_store_sync(void) __attribute__((weak_import));\n\t\t\t\tint32_t _rv = 0;\n\t\t\t\t(void)sync(kernproc, NULL, &_rv);\n\t\t\t\tif (&native_ufs_store_sync) { (void)native_ufs_store_sync(); }\n\t\t\t}\n\t\t\tstartTime = mach_absolute_time();\n\t\t\tvfs_unmountall(TRUE);',
        'kern_shutdown pre-unmount sync + ufs_sync')
    stage3_kern_shutdown_c = write_if_changed(src_dir / 'kern_shutdown.c', persist.shutdown(ks_text))

    # NM-R72 c130c (P0-1): guard legacy ifnet (NA(ifp) == NULL || nif == NULL) in inet/eth_traffic_rule_notify
    ntri_orig = copy_norm(Path(load_obj_record(XNU_OBJ / 'bsd/DEVELOPMENT/nexus_traffic_rule_inet.o.json')['file']), 'nexus_traffic_rule_inet.orig.c')
    ntri_text = replace_once(
        ntri_orig.read_text(),
        '\tnif = NA(ifp)->nifna_netif;\n\tif (!NX_LLINK_PROV(nif->nif_nx)) {',
        '\tif (NA(ifp) == NULL || (nif = NA(ifp)->nifna_netif) == NULL || !NX_LLINK_PROV(nif->nif_nx)) {',
        'c130c inet_traffic_rule_notify NA(ifp) NULL guard')
    stage3_ntri_c = write_if_changed(src_dir / 'nexus_traffic_rule_inet.c', ntri_text)

    ntre_orig = copy_norm(Path(load_obj_record(XNU_OBJ / 'bsd/DEVELOPMENT/nexus_traffic_rule_eth.o.json')['file']), 'nexus_traffic_rule_eth.orig.c')
    ntre_text = replace_once(
        ntre_orig.read_text(),
        '\tnif = NA(ifp)->nifna_netif;\n\tif (!NX_LLINK_PROV(nif->nif_nx)) {',
        '\tif (NA(ifp) == NULL || (nif = NA(ifp)->nifna_netif) == NULL || !NX_LLINK_PROV(nif->nif_nx)) {',
        'c130c eth_traffic_rule_notify NA(ifp) NULL guard')
    stage3_ntre_c = write_if_changed(src_dir / 'nexus_traffic_rule_eth.c', ntre_text)

    iou_orig = copy_norm(Path(load_obj_record(XNU_OBJ / 'iokit/DEVELOPMENT/IOUserClient.cpo.json')['file']), 'IOUserClient.orig.cpp')
    iou_text = iou_orig.read_text()
    iou_text = replace_once(
        iou_text,
        '\tif (!list) {\n\t\treturn false;\n\t}\n\tproc_selfname(name, sizeof(name));',
        '\tif (!list) {\n\t\treturn false;\n\t}\n\tif (list->isEqualTo("*")) {\n\t\treturn true;\n\t}\n\tproc_selfname(name, sizeof(name));',
        'IOUserClient wildcard sandbox grant')
    iou_text = replace_once(
        iou_text,
        '\treturn false;\n}\n\nkern_return_t\nis_io_service_open_extended(',
        '\treturn false;\n}\n\nextern "C" boolean_t native_adreno_connect_granted(io_object_t obj);\n'
        'extern "C" boolean_t\nnative_adreno_connect_granted(io_object_t obj)\n{\n'
        '\tIOUserClient * client = OSDynamicCast(IOUserClient, (OSObject *) obj);\n'
        '\treturn client && 0 == strcmp(client->getMetaClass()->getClassName(), "AGXDeviceUserClient");\n}\n\n'
        'extern "C" volatile uint32_t native_audio_trace[24];\n'
        'extern "C" boolean_t native_audio_object_granted(io_object_t obj);\n'
        'extern "C" boolean_t\nnative_audio_object_granted(io_object_t obj)\n{\n'
        '\tOSObject * o = (OSObject *) obj;\n\tif (!o) {\n\t\treturn FALSE;\n\t}\n'
        '\tconst char * n = o->getMetaClass()->getClassName();\n'
        '\treturn 0 == strcmp(n, "ShengAudio") || 0 == strcmp(n, "ShengAudioUserClient");\n}\n\n'
        'extern "C" boolean_t native_fp_object_granted(io_object_t obj);\n'
        'extern "C" boolean_t\nnative_fp_object_granted(io_object_t obj)\n{\n'
        '\tOSObject * o = (OSObject *) obj;\n\tif (!o) {\n\t\treturn FALSE;\n\t}\n'
        '\tconst char * n = o->getMetaClass()->getClassName();\n'
        '\treturn 0 == strcmp(n, "PdxFpService") || 0 == strcmp(n, "PdxFpUserClient");\n}\n\n'
        'extern "C" boolean_t native_cam_object_granted(io_object_t obj);\n'
        'extern "C" boolean_t\nnative_cam_object_granted(io_object_t obj)\n{\n'
        '\tOSObject * o = (OSObject *) obj;\n\tif (!o) {\n\t\treturn FALSE;\n\t}\n'
        '\tconst char * n = o->getMetaClass()->getClassName();\n'
        '\treturn 0 == strcmp(n, "PdxCamLive") || 0 == strcmp(n, "PdxCamLiveUserClient");\n}\n\n'
        'kern_return_t\nis_io_service_open_extended(',
        'IOUserClient native_adreno_connect_granted')
    iou_before_traces = iou_text
    iou_text = replace_once(
        iou_text,
        '#if CONFIG_MACF\n\tif (!native_sandbox_grant(service) && mac_iokit_check_open_service(kauth_cred_get(), service, connect_type) != 0) {\n\t\treturn kIOReturnNotPermitted;\n\t}',
        '#if CONFIG_MACF\n\tif (0 == strcmp(service->getMetaClass()->getClassName(), "ShengAudio")) {\n\t\tnative_audio_trace[10]++;\n\t\tnative_audio_trace[11] = native_sandbox_grant(service) ? 0 : 1;\n\t}\n'
        '\tif (!native_sandbox_grant(service) && mac_iokit_check_open_service(kauth_cred_get(), service, connect_type) != 0) {\n\t\treturn kIOReturnNotPermitted;\n\t}',
        'IOUserClient audio open trace')
    # NM-R50 c25 (diagnostic): matching lookups by the audio server. A class-only dictionary never reaches matchPropertyTable
    # (passiveMatch stops at done == count), so c23's match=0 proved nothing. native_audio_trace: [15] lookups by audiomxd/mediaserverd,
    # [16] of them naming ShengAudio, [17] ShengAudio lookups that returned a service, [18] ShengAudio iterator lookups, [19] last kr.
    iou_text = replace_once(
        iou_text,
        'static kern_return_t\ninternal_io_service_get_matching_services(\n',
        'extern "C" volatile uint32_t native_audio_trace[24];\n'
        'static int\nnative_audio_lookup_kind(const char * m, mach_msg_type_number_t n)\n{\n'
        '\tchar name[17] = {};\n\tproc_selfname(name, sizeof(name));\n'
        '\tif (strncmp(name, "audiomxd", 9) && strncmp(name, "mediaserverd", 13)) {\n\t\treturn 0;\n\t}\n'
        '\tfor (mach_msg_type_number_t i = 0; m && i + 10 <= n; i++) {\n'
        '\t\tif (0 == memcmp(m + i, "ShengAudio", 10)) {\n\t\t\treturn 2;\n\t\t}\n\t}\n\treturn 1;\n}\n\n'
        'static kern_return_t\ninternal_io_service_get_matching_services(\n',
        'IOUserClient audio lookup kind')
    iou_text = replace_once(
        iou_text,
        '\t\t*existing = IOUserIterator::withIterator(IOService::getMatchingServices( dict ));\n\t\tkr = kIOReturnSuccess;\n',
        '\t\t*existing = IOUserIterator::withIterator(IOService::getMatchingServices( dict ));\n\t\tkr = kIOReturnSuccess;\n'
        '\t\tif (const int kind = native_audio_lookup_kind(matching, matching_size)) {\n'
        '\t\t\tnative_audio_trace[15]++;\n\t\t\tif (kind == 2) {\n\t\t\t\tnative_audio_trace[18]++;\n\t\t\t}\n\t\t}\n',
        'IOUserClient audio lookup iterator')
    iou_text = replace_once(
        iou_text,
        '\t\t*service = IOService::copyMatchingService( dict );\n\t\tkr = *service ? kIOReturnSuccess : kIOReturnNotFound;\n',
        '\t\t*service = IOService::copyMatchingService( dict );\n\t\tkr = *service ? kIOReturnSuccess : kIOReturnNotFound;\n'
        '\t\tif (const int kind = native_audio_lookup_kind(matching, matching_size)) {\n'
        '\t\t\tnative_audio_trace[15]++;\n\t\t\tif (kind == 2) {\n\t\t\t\tnative_audio_trace[16]++;\n'
        '\t\t\t\tuint64_t ns;\n\t\t\t\tabsolutetime_to_nanoseconds(mach_absolute_time(), &ns);\n'
        '\t\t\t\tnative_audio_trace[20] = (uint32_t)(ns / 1000000);   /* NM-R50 c26: ms since boot of the last ShengAudio lookup */\n'
        '\t\t\t\t/* NM-R50 c27: the plug-in looks the service up once, in Initialize, at the same moment the DSP starts (c26: lookup\n'
        '\t\t\t\t * 45627 ms, service live 46667 ms) and never again. Hold that lookup until the service is published (at most 20 s). */\n'
        '\t\t\t\tif (!*service && ns < 120ULL * NSEC_PER_SEC) {  /* NM-HEAL8 K15: never stall lookups after the boot window */\n\t\t\t\t\tnative_audio_trace[22]++;\n'
        '\t\t\t\t\t*service = IOService::waitForMatchingService(dict, 20ULL * NSEC_PER_SEC);\n'
        '\t\t\t\t\tkr = *service ? kIOReturnSuccess : kIOReturnNotFound;\n\t\t\t\t}\n'
        '\t\t\t\tnative_audio_trace[17] += kr == kIOReturnSuccess;\n\t\t\t\tnative_audio_trace[19] = (uint32_t)kr;\n'
        '\t\t\t}\n\t\t}\n',
        'IOUserClient audio lookup single')
    if not HOT_DIAG:
        iou_text = iou_before_traces
    iou_text = replace_once(
        iou_text,
        '\t\tif (native_mobile_graphics_client_init) {',
        '\t\tif (native_mobile_graphics_client_init && !OSDynamicCast(IOUserClient2022, client)) {',
        'IOUserClient2022 skip')
    iou_before_counters = iou_text
    # NM-R29 c4 (diagnostic): which IOMobileFramebuffer user-client calls the render server makes and what they return.
    # native_r29_iomfb_sel[selector]: calls, failures (ret != 0), last ret, async calls; selectors >= 63 share slot 63.
    # native_r29_iomfb_port[type]: registerNotificationPort calls, failures, last ret; types >= 7 share slot 7.
    iou_text = replace_once(
        iou_text,
        '/* Routine io_connect_set_notification_port */\nkern_return_t\nis_io_connect_set_notification_port(\n',
        'extern "C" { volatile uint32_t native_r29_iomfb_sel[64][4]; volatile uint32_t native_r29_iomfb_port[8][3]; }\n'
        'static bool\nnative_r29_is_iomfb(const IOUserClient * client)\n{\n'
        '\tconst char * name = client->getMetaClass()->getClassName();\n'
        '\treturn name && 0 == strncmp(name, "IOMobileFramebuffer", 19);\n}\n'
        'static void\nnative_r29_note_port(const IOUserClient * client, uint32_t type, IOReturn ret)\n{\n'
        '\tif (!native_r29_is_iomfb(client)) {\n\t\treturn;\n\t}\n'
        '\tvolatile uint32_t * p = native_r29_iomfb_port[type < 7 ? type : 7];\n'
        '\tp[0]++;\n\tif (ret != kIOReturnSuccess) {\n\t\tp[1]++;\n\t}\n\tp[2] = (uint32_t) ret;\n}\n\n'
        '/* Routine io_connect_set_notification_port */\nkern_return_t\nis_io_connect_set_notification_port(\n',
        'IOUserClient r29 iomfb counters')
    iou_text = replace_once(
        iou_text,
        '\tipcExit(defaultLocking ? (defaultLockingSingleThreadExternalMethod ? kIPCLockWrite : kIPCLockRead) : kIPCLockNone);\n\n\treturn ret;\n}\n',
        '\tipcExit(defaultLocking ? (defaultLockingSingleThreadExternalMethod ? kIPCLockWrite : kIPCLockRead) : kIPCLockNone);\n'
        '\tif (native_r29_is_iomfb(this)) {\n'
        '\t\tvolatile uint32_t * s = native_r29_iomfb_sel[selector < 63 ? selector : 63];\n'
        '\t\ts[0]++;\n\t\tif (ret != kIOReturnSuccess) {\n\t\t\ts[1]++;\n\t\t}\n\t\ts[2] = (uint32_t) ret;\n'
        '\t\tif (args && args->asyncWakePort) {\n\t\t\ts[3]++;\n\t\t}\n\t}\n\n\treturn ret;\n}\n',
        'IOUserClient r29 iomfb selector record')
    for ref in ('(io_user_reference_t) reference );\n', 'reference );\n'):
        iou_text = replace_once(
            iou_text,
            '\tret = client->registerNotificationPort( port, notification_type,\n\t    ' + ref + '\tclient->ipcExit(kIPCLockWrite);\n',
            '\tret = client->registerNotificationPort( port, notification_type,\n\t    ' + ref + '\tclient->ipcExit(kIPCLockWrite);\n'
            '\tnative_r29_note_port(client, notification_type, ret);\n',
            'IOUserClient r29 iomfb port record')
    def instrument60(src):
        def edit(a,b):
            nonlocal src
            assert src.count(a)==1,a
            src=src.replace(a,b)
        marker='static int\nnative_audio_lookup_kind('
        edit(marker,'''extern "C" void pdx_bb_seen60(unsigned,const char *,const void *);
    static void pdx_bb_match60(unsigned k,OSDictionary *d,const void *p){
        OSString *s=OSDynamicCast(OSString,d->getObject("IOProviderClass"));
        if(s)pdx_bb_seen60(k,s->getCStringNoCopy(),p);
    }
    '''+marker)
        for needle,note in [
          ('*service = IOService::copyMatchingService( dict );','pdx_bb_match60(0,dict,*service);'),
          ('*existing = IOUserIterator::withIterator(IOService::getMatchingServices( dict ));','pdx_bb_match60(3,dict,nullptr);'),
          ('entry = IORegistryEntry::fromPath( path );','pdx_bb_seen60(7,path,entry);'),
          ('entry = IORegistryEntry::fromPath(cpath);','pdx_bb_seen60(7,cpath,entry);'),
          ('strncpy( name, entry->getName(), sizeof(io_name_t));','pdx_bb_seen60(8,name,entry);'),
          ('CHECK(IORegistryEntry, registry_entry, entry);','pdx_bb_seen60(9,nullptr,entry);')]:
            edit(needle,needle+'\n\t\t'+note)
        a='if ((sym == gIOPublishNotification)'
        edit(a,'pdx_bb_match60(4,dict,nullptr);\n\t\t'+a)
        decl63='extern "C" void pdx_bb_seen60(unsigned,const char *,const void *);'
        edit(decl63,decl63+'\nextern "C" void bb_io63(const char *,const char *,unsigned,unsigned);')
        z='mac_iokit_check_open_service(kauth_cred_get(), service, connect_type) != 0) {'
        edit(z,z+'\n\t\tbb_io63("mac-deny",service->getMetaClass()->getClassName(),connect_type,kIOReturnNotPermitted);')
        z='*connection = client;\n\t*result = res;'
        edit(z,z+'\n\tbb_io63("open-result",service->getMetaClass()->getClassName(),connect_type,err?err:res);')
        z='return err;\n}\n\n/* Routine io_service_add_message_notification */'
        edit(z,'bb_io63("interest",service->getMetaClass()->getClassName(),0,err);\n\t'+z)
        # c64: split the two IOUC deny sources (MACF vs sandbox filter resolver).
        z='IOLog("IOUC %s failed MACF in process %s\\n",\n\t\t\t\t    client->getMetaClass()->getClassName(), creatorNameCStr);'
        edit(z,z+'\n\t\t\t\tbb_io63("macf-deny",client->getMetaClass()->getClassName(),connect_type,kIOReturnNotPermitted);')
        z='IOLog("IOUC %s failed sandbox in process %s\\n",\n\t\t\t\t\t\t    client->getMetaClass()->getClassName(), creatorNameCStr);'
        edit(z,z+'\n\t\t\t\t\t\tbb_io63("sbx-deny",client->getMetaClass()->getClassName(),connect_type,res);')
        return src
    if HOT_DIAG:
        iou_text = instrument60(iou_text)
    # c61: record the post-filter OSSerialize buffer after delivery, before release.
    decl61 = 'extern "C" void pdx_bb_seen60(unsigned,const char *,const void *);'
    if HOT_DIAG:
        iou_text = replace_once(iou_text,decl61,decl61+'\nextern "C" void pdx_props61(const void *,const void *,unsigned,unsigned);\nextern "C" void pdx_key61(const char *,unsigned);','bb61 declarations')
        s61 = iou_text.index('is_io_registry_entry_get_properties_bin_buf(')
        end61 = iou_text.index('/* Routine io_registry_entry_get_properties_bin */',s61)
        code61 = replace_once(iou_text[s61:end61], '\ts->release();','\tpdx_props61(entry,s->text(),s->getLength(),err);\n\ts->release();','bb61 serialized result')
        iou_text = iou_text[:s61]+code61+iou_text[end61:]
        s61 = iou_text.index('is_io_registry_entry_get_property_bin_buf(')
        at61 = iou_text.index('\tsym->release();',s61)
        iou_text = iou_text[:at61]+'\tpdx_key61(property_name,obj!=nullptr);\n'+iou_text[at61:]

    # c86: shared numeric/by-name OID handler. Leave IODT and SYSCTL_OUT intact.
    hv86 = copy_norm(Path(load_obj_record(XNU_OBJ / 'bsd/DEVELOPMENT/hvg_sysctl.o.json')['file']), 'hvg_sysctl.orig.c')
    hvtext86 = replace_once(hv86.read_text(), 'vmm_present = !!vmm_present;',
        'extern int pdx_sys_vmm86(int); extern int pdx_ca_vmm(int); vmm_present = pdx_ca_vmm(pdx_sys_vmm86(!!vmm_present));', 'vmm sysctl86')
    stage3_hv86 = write_if_changed(src_dir / 'hvg_sysctl.c', hvtext86)
    # Apply the per-caller view after access checks, never edit a shared dictionary.
    decl86 = """extern "C" bool pdx_io_vmm86(const void *);
static OSObject *pdx_view86(IORegistryEntry *entry,const char *name,OSObject *obj)
{
    if(!obj || strcmp(name,"vmm-present") || !pdx_io_vmm86(entry))return obj;
    const uint32_t zero=0;
    obj->release();
    return OSData::withBytes(&zero,sizeof(zero));
}
"""
    # Anchor the functional property view independently of the diagnostic hooks.
    if not HOT_DIAG:
        iou_text = iou_before_counters
        decl61 = 'static kern_return_t\ninternal_io_service_get_matching_services(\n'
    # NM-R50 c27 is a fix, not a counter: the audio plug-in looks its service up once, about when the DSP starts.
    if not HOT_DIAG:
        iou_text = replace_once(iou_text,
            '\t\t*service = IOService::copyMatchingService( dict );\n',
            '\t\t*service = IOService::copyMatchingService( dict );\n'
            '\t\tif (!*service && pdx_audio_lookup(matching, matching_size)) {\n'
            '\t\t\tuint64_t up;\n\t\t\tabsolutetime_to_nanoseconds(mach_absolute_time(), &up);\n'
            '\t\t\tif (up < 120ULL * NSEC_PER_SEC) {  /* NM-HEAL8 K15: never stall lookups after the boot window */\n'
            '\t\t\t\t*service = IOService::waitForMatchingService(dict, 20ULL * NSEC_PER_SEC);\n\t\t\t}\n\t\t}\n', 'audio service hold')
        hold = 'static kern_return_t\ninternal_io_service_get_matching_service(\n'
        iou_text = replace_once(iou_text, hold,
            'static bool\npdx_audio_lookup(const char *m, mach_msg_type_number_t n)\n{\n'
            '\tchar name[17] = {};\n\tproc_selfname(name, sizeof(name));\n'
            '\tif (strncmp(name, "audiomxd", 9) && strncmp(name, "mediaserverd", 13)) {\n\t\treturn false;\n\t}\n'
            '\tfor (mach_msg_type_number_t i = 0; m && i + 10 <= n; i++) {\n'
            '\t\tif (0 == memcmp(m + i, "ShengAudio", 10)) {\n\t\t\treturn true;\n\t\t}\n\t}\n\treturn false;\n}\n\n' + hold, 'audio lookup test')
    iou_text = replace_once(iou_text,decl61,decl86+decl61,'vmm declaration86')
    # NM-DAILY48: Metal enumerates IOAcceleratorES once per process. A camera daemon that asks before
    # GpuPowerProbe publishes keeps an empty device list and aborts on the first preview graph.
    gpuw = '''extern "C" { volatile uint32_t pdx_gpuw[5]; char pdx_gpuw_names[6][17]; unsigned pdx_gpuw_report(char *, unsigned); }
extern "C" unsigned
pdx_gpuw_report(char *out, unsigned size)
{
	/* early lookups, first camera lookup ms (uptime), waited ms, result (1 ready, 2 waited, 3 timeout), accelerator seen */
	int n = snprintf(out, size, "GPUW early=%u cam_at=%u waited=%u res=%u up=%u names=%s,%s,%s,%s,%s,%s\\n",
	    pdx_gpuw[0], pdx_gpuw[1], pdx_gpuw[2], pdx_gpuw[3], pdx_gpuw[4], pdx_gpuw_names[0], pdx_gpuw_names[1],
	    pdx_gpuw_names[2], pdx_gpuw_names[3], pdx_gpuw_names[4], pdx_gpuw_names[5]);
	return n < 0 ? 0 : (unsigned)n < size ? (unsigned)n : size - 1;
}
static uint32_t
pdx_uptime_ms(void)
{
	uint64_t ns;
	absolutetime_to_nanoseconds(mach_absolute_time(), &ns);
	return (uint32_t)(ns / NSEC_PER_MSEC);
}
static OSIterator *
pdx_accelerator_iterator(OSDictionary * dict)
{
	OSIterator * it = IOService::getMatchingServices(dict);
	OSString * cls = OSDynamicCast(OSString, dict->getObject("IOProviderClass"));
	if (!cls || !cls->isEqualTo("IOAcceleratorES")) {
		return it;
	}
	bool ready = it && it->getNextObject();
	if (it) {
		it->reset();
	}
	if (ready) {
		pdx_gpuw[4] = 1;
	}
	char name[17] = {};
	proc_selfname(name, sizeof(name));
	const bool camera = 0 == strcmp(name, "cameracaptured");
	if (camera && 0 == pdx_gpuw[1]) {
		pdx_gpuw[1] = pdx_uptime_ms();
		pdx_gpuw[3] = ready ? 1 : 0;
	}
	if (ready || pdx_gpuw[4]) {
		return it;
	}
	const uint32_t slot = OSIncrementAtomic((volatile SInt32 *)&pdx_gpuw[0]);
	if (slot < 6) {
		strlcpy(pdx_gpuw_names[slot], name, sizeof(pdx_gpuw_names[slot]));
	}
	if (!camera || 3 == pdx_gpuw[3]) {
		return it;
	}
	const uint32_t t0 = pdx_uptime_ms();
	IOService * s = IOService::waitForMatchingService(dict, 20ULL * NSEC_PER_SEC);
	pdx_gpuw[2] = pdx_uptime_ms() - t0;
	pdx_gpuw[3] = s ? 2 : 3;
	printf("PDX GPUW %s at=%u waited=%u ok=%d\\n", name, t0, pdx_gpuw[2], s != NULL);
	if (s) {
		s->release();
		OSSafeReleaseNULL(it);
		it = IOService::getMatchingServices(dict);
	}
	return it;
}
'''
    iou_text = replace_once(iou_text,decl61,gpuw+decl61,'gpu wait')
    iou_text = replace_once(iou_text,'*existing = IOUserIterator::withIterator(IOService::getMatchingServices( dict ));',
        '*existing = IOUserIterator::withIterator(pdx_accelerator_iterator( dict ));','gpu wait hook')
    iou_text = replace_once(iou_text,'obj = regEntry->copyProperty(name);',
        'obj = pdx_view86(regEntry,name,regEntry->copyProperty(name));','vmm single86')
    a86 = iou_text.index('is_io_registry_entry_get_property_recursively(')
    b86 = iou_text.index('if (!obj)',a86)
    iou_text = iou_text[:b86]+'obj = pdx_view86(entry,property_name,obj);\n\t'+iou_text[b86:]
    a86 = iou_text.index('is_io_registry_entry_get_properties_bin_buf(')
    b86 = iou_text.index('/* Routine io_registry_entry_get_properties_bin */',a86)
    part86 = replace_once(iou_text[a86:b86],'} else if (!entry->serializeProperties(s)) {',"""} else if (pdx_io_vmm86(entry)) {
        OSDictionary *dict=entry->dictionaryWithProperties();
        const uint32_t zero=0;
        OSData *value=OSData::withBytes(&zero,sizeof(zero));
        if(!dict || !value || !dict->setObject("vmm-present",value))err=kIOReturnNoMemory;
        else if(!dict->serialize(s))err=kIOReturnUnsupported;
        if(value)value->release();
        if(dict)dict->release();
    } else if (!entry->serializeProperties(s)) {""",'vmm dictionary86')
    iou_text = iou_text[:a86]+part86+iou_text[b86:]
    stage3_iou_cpp = write_if_changed(src_dir / 'IOUserClient.cpp', iou_text)

    iokit_rpc_orig = copy_norm(Path(load_obj_record(XNU_OBJ / 'osfmk/DEVELOPMENT/iokit_rpc.o.json')['file']), 'iokit_rpc.orig.c')
    ir_text = replace_once(
        iokit_rpc_orig.read_text(),
        'MIGEXTERN io_object_t\niokit_lookup_connect_port(ipc_port_t port)\n{\n\treturn iokit_lookup_io_object(port, IKOT_IOKIT_CONNECT);\n}\n',
        'MIGEXTERN io_object_t\niokit_lookup_connect_port(ipc_port_t port)\n{\n\treturn iokit_lookup_io_object(port, IKOT_IOKIT_CONNECT);\n}\n\n'
        'extern boolean_t native_adreno_connect_granted(io_object_t obj);\n'
        'extern boolean_t native_audio_object_granted(io_object_t obj);\n'
        'extern boolean_t native_fp_object_granted(io_object_t obj);\n'
        'extern boolean_t native_cam_object_granted(io_object_t obj);\n'
        'extern void proc_selfname(char *buf, int size);\n'
        '/* NM-R50 c22 [audio-kobj]: [0] kobject calls of the audio server processes that reached the sandbox verdict, [1] ring head, [2..9] the last 8 as msgh_id<<8|port type, bit 31 set when granted, [10] opens of the audio service, [11] last open verdict (0 granted by the service grant), [12] spare, [13] class grants, [14] main-port grants. */\n'
        'volatile uint32_t native_audio_trace[24];\n'
        'static int native_name_eq(const char *n, const char *w)\n{\n\twhile (*w) {\n\t\tif (*n++ != *w++) {\n\t\t\treturn 0;\n\t\t}\n\t}\n\treturn *n == 0;\n}\n'
        'boolean_t native_kobj_map_grant(ipc_port_t port, mach_msg_id_t msgh_id);\n'
        'boolean_t\nnative_kobj_map_grant(ipc_port_t port, mach_msg_id_t msgh_id)\n{\n'
        '\tif (!IP_VALID(port)) {\n\t\treturn FALSE;\n\t}\n'
        '\tchar pname[17] = {0};\n\tproc_selfname(pname, sizeof(pname));\n'
        '\tif (native_name_eq(pname, "audiomxd") || native_name_eq(pname, "mediaserverd")) {\n'
        '\t\tconst ipc_kobject_type_t pt = ip_type(port);\n\t\tboolean_t ok = FALSE;\n'
        '\t\tif (msgh_id >= 2800 && msgh_id < 2900) {\n'
        '\t\t\tif (pt == IKOT_MAIN_DEVICE) {\n\t\t\t\tok = TRUE;\n\t\t\t\tnative_audio_trace[14]++;\n\t\t\t} else if (pt == IKOT_IOKIT_OBJECT || pt == IKOT_IOKIT_CONNECT) {\n'
        '\t\t\t\tio_object_t o = iokit_lookup_io_object(port, pt);\n\t\t\t\tif (o) {\n\t\t\t\t\tok = native_audio_object_granted(o);\n\t\t\t\t\tiokit_remove_connect_reference(o);\n\t\t\t\t}\n'
        '\t\t\t\tif (ok) {\n\t\t\t\t\tnative_audio_trace[13]++;\n\t\t\t\t}\n\t\t\t}\n\t\t}\n'
        '\t\tconst uint32_t at = (native_audio_trace[1] + 1) & 7;\n\t\tnative_audio_trace[1] = at;\n'
        '\t\tnative_audio_trace[2 + at] = ((uint32_t)msgh_id << 8) | ((uint32_t)pt & 0xff) | (ok ? 0x80000000u : 0);\n\t\tnative_audio_trace[0]++;\n'
        '\t\tif (ok) {\n\t\t\treturn TRUE;\n\t\t}\n\t}\n'
        '\tif ((native_name_eq(pname, "biometrickitd") || native_name_eq(pname, "SpringBoard")) &&\n'
        '\t    msgh_id >= 2800 && msgh_id < 2900) {\n'
        '\t\tconst ipc_kobject_type_t pt = ip_type(port);\n'
        '\t\tif (pt == IKOT_IOKIT_OBJECT || pt == IKOT_IOKIT_CONNECT) {\n'
        '\t\t\tio_object_t o = iokit_lookup_io_object(port, pt);\n'
        '\t\t\tif (o) {\n'
        '\t\t\t\tboolean_t ok = native_fp_object_granted(o);\n'
        '\t\t\t\tiokit_remove_connect_reference(o);\n'
        '\t\t\t\tif (ok) return TRUE;\n'
        '\t\t\t}\n'
        '\t\t}\n'
        '\t}\n'
        '\tif (native_name_eq(pname, "cameracaptured") && msgh_id >= 2800 && msgh_id < 2900) {\n'
        '\t\tconst ipc_kobject_type_t pt = ip_type(port);\n'
        '\t\tif (pt == IKOT_IOKIT_OBJECT || pt == IKOT_IOKIT_CONNECT) {\n'
        '\t\t\tio_object_t o = iokit_lookup_io_object(port, pt);\n'
        '\t\t\tif (o) {\n'
        '\t\t\t\tboolean_t ok = native_cam_object_granted(o);\n'
        '\t\t\t\tiokit_remove_connect_reference(o);\n'
        '\t\t\t\tif (ok) return TRUE;\n'
        '\t\t\t}\n'
        '\t\t}\n'
        '\t}\n'
        '\tif ((msgh_id != 2863 && msgh_id != 2864) || ip_type(port) != IKOT_IOKIT_CONNECT) {\n\t\treturn FALSE;\n\t}\n'
        '\tio_object_t obj = iokit_lookup_connect_port(port);\n'
        '\tif (!obj) {\n\t\treturn FALSE;\n\t}\n'
        '\tboolean_t granted = native_adreno_connect_granted(obj);\n'
        '\tiokit_remove_connect_reference(obj);\n'
        '\treturn granted;\n}\n',
        'iokit_rpc native_kobj_map_grant')
    if not HOT_DIAG:
        ir_text = replace_once(ir_text, 'native_audio_trace[14]++;', '', 'audio main counter')
        ir_text = replace_once(ir_text, 'native_audio_trace[13]++;', '', 'audio object counter')
        start = ir_text.index('\t\tconst uint32_t at = (native_audio_trace[1]')
        end = ir_text.index('\t\tif (ok) {', start)
        ir_text = ir_text[:start] + ir_text[end:]
    stage3_iokit_rpc_c = write_if_changed(src_dir / 'stage3_iokit_rpc.c', ir_text)

    ipc_kobj_orig = copy_norm(Path(load_obj_record(XNU_OBJ / 'osfmk/DEVELOPMENT/ipc_kobject.o.json')['file']), 'ipc_kobject.orig.c')
    ik_text = replace_once(
        ipc_kobj_orig.read_text(),
        '#include <ipc/ipc_port.h>\n',
        '#include <ipc/ipc_port.h>\n\nextern boolean_t native_kobj_map_grant(ipc_port_t port, mach_msg_id_t msgh_id);\n',
        'ipc_kobject native_kobj_map_grant decl')
    ik_text = replace_once(
        ik_text,
        '\tif (filter_mask != NULL &&\n'
        '\t    (idx == KOBJ_IDX_NOT_SET || !bitstr_test(filter_mask, idx)) &&\n'
        '\t    mac_task_kobj_msg_evaluate != NULL) {',
        '\tif (filter_mask != NULL &&\n'
        '\t    (idx == KOBJ_IDX_NOT_SET || !bitstr_test(filter_mask, idx)) &&\n'
        '\t    mac_task_kobj_msg_evaluate != NULL &&\n'
        '\t    !native_kobj_map_grant(port, request_msgh_id)) {',
        'ipc_kobject native_kobj_map_grant check')
    stage3_ipc_kobject_c = write_if_changed(src_dir / 'stage3_ipc_kobject.c', ik_text)

    iokit_close_inc = out / 'headers/iokit_close_inc'
    iokit_close_inc.mkdir(parents=True, exist_ok=True)
    orig_iou_rec = load_obj_record(XNU_OBJ / 'iokit/DEVELOPMENT/IOMemoryDescriptor.cpo.json')
    orig_imd_cpp = Path(orig_iou_rec['file'])
    orig_iki_h = orig_imd_cpp.parent / 'IOKitKernelInternal.h'
    iki_text = replace_once(
        orig_iki_h.read_text(),
        '\tunsigned int             pagerContig:1;\n'
        '\tunsigned int             unused:31;\n'
        '\tIOMemoryDescriptor * memory;\n'
        '};',
        '\tunsigned int             pagerContig:1;\n'
        '\tunsigned int             unused:31;\n'
        '\tIOMemoryDescriptor * memory;\n'
        '\tvoid                      (*closeHandler)(void *);\n'
        '\tvoid *                       closeContext;\n'
        '};',
        'IOKitKernelInternal.h closeHandler')
    write_if_changed(iokit_close_inc / 'IOKitKernelInternal.h', iki_text)

    imd_text = orig_imd_cpp.read_text()
    imd_text = replace_once(
        imd_text,
        '\tIOMemoryDescriptorReserved * ref = (IOMemoryDescriptorReserved *) device_handle;\n'
        '\n'
        '\tIOFreeType( ref, IOMemoryDescriptorReserved );\n'
        '\n'
        '\treturn kIOReturnSuccess;\n'
        '}\n'
        '};      // end extern "C"',
        '\tIOMemoryDescriptorReserved * ref = (IOMemoryDescriptorReserved *) device_handle;\n'
        '\tvoid                      (*closeHandler)(void *) = ref->dp.closeHandler;\n'
        '\tvoid *                       closeContext = ref->dp.closeContext;\n'
        '\n'
        '\tIOFreeType( ref, IOMemoryDescriptorReserved );\n'
        '\tif (closeHandler) {\n'
        '\t\tcloseHandler(closeContext);\n'
        '\t}\n'
        '\n'
        '\treturn kIOReturnSuccess;\n'
        '}\n'
        '};      // end extern "C"\n\n'
        'extern "C" kern_return_t iokit_physical_descriptor_close_notify(IOMemoryDescriptor * md, void (*handler)(void *), void * context);\n'
        'extern "C" kern_return_t\n'
        'iokit_physical_descriptor_close_notify(IOMemoryDescriptor * md, void (*handler)(void *), void * context)\n'
        '{\n'
        '\tIOGeneralMemoryDescriptor * gmd = OSDynamicCast(IOGeneralMemoryDescriptor, md);\n'
        '\tIOOptionBits                type;\n'
        '\tkern_return_t               kr;\n'
        '\tif (!gmd || !handler) return KERN_INVALID_ARGUMENT;\n'
        '\ttype = (IOOptionBits) (gmd->getFlags() & kIOMemoryTypeMask);\n'
        '\tif ((kIOMemoryTypePhysical != type) && (kIOMemoryTypePhysical64 != type)) return KERN_INVALID_ARGUMENT;\n'
        '\tLOCK;\n'
        '\tIOMemoryDescriptorReserved * ref = gmd->getKernelReserved();\n'
        '\tif (!ref) { kr = KERN_RESOURCE_SHORTAGE; }\n'
        '\telse if (ref->dp.devicePager || ref->dp.closeHandler) { kr = KERN_FAILURE; }\n'
        '\telse { ref->dp.closeContext = context; ref->dp.closeHandler = handler; kr = KERN_SUCCESS; }\n'
        '\tUNLOCK;\n'
        '\treturn kr;\n'
        '}',
        'IOMemoryDescriptor device_close + close_notify')
    imd_text = replace_once(
        imd_text,
        '\t\tIOOptionBits type = _flags & kIOMemoryTypeMask;\n'
        '\t\tif ((kIOMemoryTypePhysical != type) && (kIOMemoryTypePhysical64 != type)) {',
        '\t\tif (reserved && reserved->dp.closeHandler) { return false; }\n'
        '\t\tIOOptionBits type = _flags & kIOMemoryTypeMask;\n'
        '\t\tif ((kIOMemoryTypePhysical != type) && (kIOMemoryTypePhysical64 != type)) {',
        'IOMemoryDescriptor initWithOptions closeHandler guard')
    imd_text = replace_once(
        imd_text,
        '\t\t} else {\n'
        '\t\t\tIOFreeType(reserved, IOMemoryDescriptorReserved);\n'
        '\t\t}',
        '\t\t} else {\n'
        '\t\t\tvoid (*closeHandler)(void *) = reserved->dp.closeHandler;\n'
        '\t\t\tvoid * closeContext = reserved->dp.closeContext;\n'
        '\t\t\tIOFreeType(reserved, IOMemoryDescriptorReserved);\n'
        '\t\t\tif (closeHandler) { closeHandler(closeContext); }\n'
        '\t\t}',
        'IOMemoryDescriptor free closeHandler')
    stage3_imd_cpp = write_if_changed(src_dir / 'IOMemoryDescriptor.cpp', imd_text)
    orig_ius_cpp = Path(load_obj_record(XNU_OBJ / 'iokit/DEVELOPMENT/IOUserServer.cpo.json')['file'])
    stage3_ius_cpp = write_if_changed(src_dir / 'IOUserServer.cpp', orig_ius_cpp.read_text())

    # NM-AUDIO-WAKE c1. Always derive the replacement from the stock XNU source.
    rt_obj = XNU_OBJ / 'osfmk/DEVELOPMENT/thread_policy.o'
    rt_json = rt_obj.with_suffix('.o.json')
    rt_text = Path(load_obj_record(rt_json)['file']).read_text()
    rt_header = '#include <kern/policy_internal.h>\n'
    rt_text = replace_once(rt_text, rt_header,
        rt_header + '\n/* NM-AUDIO-WAKE */\nuint32_t pdx_rt_clamped;\n', 'audio clamp counter')
    rt_check = '\t\tif (info->constraint < info->computation ||\n\t\t    info->computation > max_rt_quantum ||'
    rt_text = replace_once(rt_text, rt_check,
        '\t\tif (info->computation > max_rt_quantum && info->computation <= 1200000u) {\n'
        '\t\t\tinfo->computation = max_rt_quantum;\n'
        '\t\t\tOSIncrementAtomic((volatile SInt32 *)&pdx_rt_clamped);\n'
        '\t\t}\n\n' + rt_check, 'audio real-time quantum')
    rt_src = write_if_changed(src_dir / 'thread_policy.c', rt_text)

    obj_replacements = {}
    # PDX234: remove only two DEVELOPMENT test registrations. Preserve the
    # shared stress-test helpers (vm_entry_lock.o imports one of them).
    trim_dir = out / 'headers/pdx-vm-selftests'
    vm_rec = load_obj_record(XNU_OBJ / 'osfmk/DEVELOPMENT/vm_map_lock.o.json')
    tests = Path(vm_rec['file']).with_name('vm_map_lock_tests.c').read_text()
    for name in ('vm_range_lock_test', 'vm_map_find_locked_entry_test'):
        line = f'SYSCTL_TEST_REGISTER({name}, {name});'
        if tests.count(line) != 1:
            raise ValueError('unexpected vm_map_lock_tests.c: ' + name)
        tests = tests.replace(line, '/* offline: ' + name + ' unregistered */')
    (trim_dir / 'vm').mkdir(parents=True, exist_ok=True)
    write_if_changed(trim_dir / 'vm/vm_map_lock_tests.c', tests)

    updates = [
        (rt_obj, rt_json, rt_src, {}, ['-mgeneral-regs-only', '-fstack-usage'], []),
        (XNU_OBJ / 'bsd/DEVELOPMENT/bsd_init.o',
         XNU_OBJ / 'bsd/DEVELOPMENT/bsd_init.o.json',
         copy_norm(SEL / 'native/bsd_init.c'),
         {'XNU_OWNER_ROOT_AUDIT': '1', 'XNU_OWNER_ROOT_TRUST': '1', 'XNU_NATIVE_LEGACY_DISPLAY': '1'},
         ['-Wno-unused-parameter', '-Wno-sign-conversion'],
         []),
        (XNU_OBJ / 'iokit/DEVELOPMENT/IOKitBSDInit.cpo',
         XNU_OBJ / 'iokit/DEVELOPMENT/IOKitBSDInit.cpo.json',
         copy_norm(Path(load_obj_record(XNU_OBJ / 'iokit/DEVELOPMENT/IOKitBSDInit.cpo.json')['file'])),
         {'XNU_OWNER_BOOT_MANIFEST': '1'},
         [],
         []),
        (XNU_OBJ / 'bsd/DEVELOPMENT/kern_exec.o',
         XNU_OBJ / 'bsd/DEVELOPMENT/kern_exec.o.json',
         stage3_kern_exec_c,
         {
             'XNU_OWNER_CACHE_MOUNT': '1',
             'XNU_OWNER_CACHE_STARTUP': '1',
             'XNU_OWNER_BOOT_MANIFEST': '1',
             'XNU_OWNER_UNION_SYSTEMOS': '1',
             'XNU_OWNER_DATA_MOUNT': '1',
             'XNU_OWNER_CRYPTEX_FILES': '0',
             'XNU_NATIVE_RAM_BLOCK': '1',
             'PDX_UC6_TRIM_SB_CAM': '1' if UC6_TRIM_SB_CAM else '0',
         },
         ['-include', str(owner_hdr)],
         []),
        (XNU_OBJ / 'iokit/DEVELOPMENT/IOUserClient.cpo',
         XNU_OBJ / 'iokit/DEVELOPMENT/IOUserClient.cpo.json',
         stage3_iou_cpp,
         {},
         [] if HOT_DIAG else ['-mgeneral-regs-only', '-fstack-usage'],
         []),
        (XNU_OBJ / 'security/DEVELOPMENT/mac_vfs.o',
         XNU_OBJ / 'security/DEVELOPMENT/mac_vfs.o.json',
         stage3_mac_vfs_c,
         {},
         [],
         []),
        (XNU_OBJ / 'bsd/DEVELOPMENT/kern_memorystatus.o',
         XNU_OBJ / 'bsd/DEVELOPMENT/kern_memorystatus.o.json',
         stage3_kern_memorystatus_c,
         {},
         ['-mgeneral-regs-only', '-fstack-usage'],
         []),
        (XNU_OBJ / 'bsd/DEVELOPMENT/vfs_subr.o',
         XNU_OBJ / 'bsd/DEVELOPMENT/vfs_subr.o.json',
         stage3_vfs_subr_c,
         {},
         [],
         []),
        (XNU_OBJ / 'bsd/DEVELOPMENT/vfs_syscalls.o',
         XNU_OBJ / 'bsd/DEVELOPMENT/vfs_syscalls.o.json',
         stage3_vfs_syscalls_c,
         {},
         [] if HOT_DIAG else ['-mgeneral-regs-only', '-fstack-usage'],
         []),
        (XNU_OBJ / 'bsd/DEVELOPMENT/kpi_vfs.o',
         XNU_OBJ / 'bsd/DEVELOPMENT/kpi_vfs.o.json',
         stage3_kpi_vfs_c,
         {},
         [],
         []),
        (XNU_OBJ / 'bsd/DEVELOPMENT/kern_descrip.o',
         XNU_OBJ / 'bsd/DEVELOPMENT/kern_descrip.o.json',
         stage3_kern_descrip_c,
         {},
         [],
         []),
        (XNU_OBJ / 'bsd/DEVELOPMENT/kern_shutdown.o',
         XNU_OBJ / 'bsd/DEVELOPMENT/kern_shutdown.o.json',
         stage3_kern_shutdown_c,
         {},
         [],
         []),
        (XNU_OBJ / 'bsd/DEVELOPMENT/nexus_traffic_rule_inet.o',
         XNU_OBJ / 'bsd/DEVELOPMENT/nexus_traffic_rule_inet.o.json',
         stage3_ntri_c,
         {},
         [],
         []),
        (XNU_OBJ / 'bsd/DEVELOPMENT/nexus_traffic_rule_eth.o',
         XNU_OBJ / 'bsd/DEVELOPMENT/nexus_traffic_rule_eth.o.json',
         stage3_ntre_c,
         {},
         [],
         []),
        (XNU_OBJ / 'osfmk/DEVELOPMENT/iokit_rpc.o',
         XNU_OBJ / 'osfmk/DEVELOPMENT/iokit_rpc.o.json',
         stage3_iokit_rpc_c,
         {},
         [],
         ['-I', str(assert_data_dir)]),
        (XNU_OBJ / 'osfmk/DEVELOPMENT/ipc_kobject.o',
         XNU_OBJ / 'osfmk/DEVELOPMENT/ipc_kobject.o.json',
         stage3_ipc_kobject_c,
         {},
         [],
         ['-I', str(assert_data_dir)]),
        (XNU_OBJ / 'iokit/DEVELOPMENT/IOMemoryDescriptor.cpo',
         XNU_OBJ / 'iokit/DEVELOPMENT/IOMemoryDescriptor.cpo.json',
         stage3_imd_cpp,
         {},
         [],
         ['-I', str(iokit_close_inc)]),
        (XNU_OBJ / 'iokit/DEVELOPMENT/IOUserServer.cpo',
         XNU_OBJ / 'iokit/DEVELOPMENT/IOUserServer.cpo.json',
         stage3_ius_cpp,
         {},
         [],
         ['-I', str(iokit_close_inc)]),
        (XNU_OBJ / 'iokit/DEVELOPMENT/IOWorkLoop.cpo',
         XNU_OBJ / 'iokit/DEVELOPMENT/IOWorkLoop.cpo.json',
         copy_norm(SEL / 'native/IOWorkLoop.cpp'),
         {},
         [],
         []),
        (XNU_OBJ / 'osfmk/DEVELOPMENT/kernel_tests.o',
         XNU_OBJ / 'osfmk/DEVELOPMENT/kernel_tests.o.json',
         Path(load_obj_record(XNU_OBJ / 'osfmk/DEVELOPMENT/kernel_tests.o.json')['file']),
         {}, [], ['-I', str(assert_data_dir)]),
        (XNU_OBJ / 'bsd/DEVELOPMENT/skmem_test.o',
         XNU_OBJ / 'bsd/DEVELOPMENT/skmem_test.o.json',
         Path(load_obj_record(XNU_OBJ / 'bsd/DEVELOPMENT/skmem_test.o.json')['file']),
         {}, [], ['-I', str(assert_data_dir)]),
        (XNU_OBJ / 'osfmk/DEVELOPMENT/platform_tests.o',
         XNU_OBJ / 'osfmk/DEVELOPMENT/platform_tests.o.json',
         Path(load_obj_record(XNU_OBJ / 'osfmk/DEVELOPMENT/platform_tests.o.json')['file']),
         {}, [], ['-I', str(assert_data_dir)]),
        (XNU_OBJ / 'bsd/DEVELOPMENT/copyio_tests.o',
         XNU_OBJ / 'bsd/DEVELOPMENT/copyio_tests.o.json',
         Path(load_obj_record(XNU_OBJ / 'bsd/DEVELOPMENT/copyio_tests.o.json')['file']),
         {}, [], ['-I', str(assert_data_dir)]),
        (XNU_OBJ / 'osfmk/DEVELOPMENT/bitmap_test.o',
         XNU_OBJ / 'osfmk/DEVELOPMENT/bitmap_test.o.json',
         Path(load_obj_record(XNU_OBJ / 'osfmk/DEVELOPMENT/bitmap_test.o.json')['file']),
         {}, [], ['-I', str(assert_data_dir)]),
        (XNU_OBJ / 'osfmk/DEVELOPMENT/vm_tests.o',
         XNU_OBJ / 'osfmk/DEVELOPMENT/vm_tests.o.json',
         Path(load_obj_record(XNU_OBJ / 'osfmk/DEVELOPMENT/vm_tests.o.json')['file']),
         {},
         [],
         ['-I', str(assert_data_dir)]),
        (XNU_OBJ / 'osfmk/DEVELOPMENT/vm_compressor.o',
         XNU_OBJ / 'osfmk/DEVELOPMENT/vm_compressor.o.json',
         Path(load_obj_record(XNU_OBJ / 'osfmk/DEVELOPMENT/vm_compressor.o.json')['file']),
         {},
         [],
         ['-I', str(assert_data_dir)]),
        (XNU_OBJ / 'osfmk/DEVELOPMENT/vm_map_lock.o',
         XNU_OBJ / 'osfmk/DEVELOPMENT/vm_map_lock.o.json',
         Path(load_obj_record(XNU_OBJ / 'osfmk/DEVELOPMENT/vm_map_lock.o.json')['file']),
         {},
         ['-Wno-unused-function', '-mgeneral-regs-only', '-fstack-usage', '-mllvm', '-enable-machine-outliner=always', '-mllvm', '-machine-outliner-reruns=3'],
         ['-I', str(trim_dir), '-I', str(assert_data_dir)]),
        (XNU_OBJ / 'osfmk/DEVELOPMENT/vm_map.o',
         XNU_OBJ / 'osfmk/DEVELOPMENT/vm_map.o.json',
         Path(load_obj_record(XNU_OBJ / 'osfmk/DEVELOPMENT/vm_map.o.json')['file']),
         {},
         [],
         ['-I', str(assert_data_dir)]),
        (XNU_OBJ / 'osfmk/DEVELOPMENT/debug.o',
         XNU_OBJ / 'osfmk/DEVELOPMENT/debug.o.json',
         stage3_debug_c,
         {},
         [],
         []),
        *(((
         XNU_OBJ / 'osfmk/DEVELOPMENT/vm_shared_region_pager.o',
         XNU_OBJ / 'osfmk/DEVELOPMENT/vm_shared_region_pager.o.json',
         copy_norm(SEL / 'native/vm_shared_region_pager.c'),
         {},
         [],
         [],
        ),) if not IS_16K else ()),
        (XNU_OBJ / 'osfmk/DEVELOPMENT/sleh.o',
         XNU_OBJ / 'osfmk/DEVELOPMENT/sleh.o.json',
         stage3_sleh_c,
         {},
         [],
         ['-I', str(assert_data_dir)]),
        (XNU_OBJ / 'bsd/DEVELOPMENT/hvg_sysctl.o',
         XNU_OBJ / 'bsd/DEVELOPMENT/hvg_sysctl.o.json',
         stage3_hv86, {}, [], []),
        (XNU_OBJ / 'bsd/DEVELOPMENT/systemcalls.o',
         XNU_OBJ / 'bsd/DEVELOPMENT/systemcalls.o.json',
         stage3_systemcalls_c,
         {},
         [],
         []),
        (XNU_OBJ / 'bsd/DEVELOPMENT/kern_exit.o',
         XNU_OBJ / 'bsd/DEVELOPMENT/kern_exit.o.json',
         stage3_kern_exit_c,
         {},
         [],
         ['-I', str(assert_data_dir)]),
    ]

    # --- Stage3 clean fix: pexpert/gen/bootargs.c fallback to PE_builtin_boot_args ---
    orig_bootargs_c = Path(load_obj_record(XNU_OBJ / 'pexpert/DEVELOPMENT/bootargs.o.json')['file'])
    bootargs_text = orig_bootargs_c.read_text()
    bootargs_text = replace_once(
        bootargs_text,
        'boolean_t\n'
        'PE_parse_boot_argn(\n'
        '\tconst char      *arg_string,\n'
        '\tvoid            *arg_ptr,\n'
        '\tint                     max_len)\n'
        '{\n'
        '\treturn PE_parse_boot_argn_internal(PE_boot_args(), arg_string, arg_ptr, max_len, FALSE);\n'
        '}\n',
        '__attribute__((weak)) char PE_builtin_boot_args[] = "";\n\n'
        'boolean_t\n'
        'PE_parse_boot_argn(\n'
        '\tconst char      *arg_string,\n'
        '\tvoid            *arg_ptr,\n'
        '\tint                     max_len)\n'
        '{\n'
        '\treturn PE_parse_boot_argn_internal(PE_boot_args(), arg_string, arg_ptr, max_len, FALSE) ||\n'
        '\t       PE_parse_boot_argn_internal(PE_builtin_boot_args, arg_string, arg_ptr, max_len, FALSE);\n'
        '}\n',
        'bootargs PE_parse_boot_argn')
    bootargs_text = replace_once(
        bootargs_text,
        'boolean_t\n'
        'PE_parse_boot_arg_str(\n'
        '\tconst char      *arg_string,\n'
        '\tchar            *arg_ptr,\n'
        '\tint                     strlen)\n'
        '{\n'
        '\treturn PE_parse_boot_argn_internal(PE_boot_args(), arg_string, arg_ptr, strlen, TRUE);\n'
        '}\n',
        'boolean_t\n'
        'PE_parse_boot_arg_str(\n'
        '\tconst char      *arg_string,\n'
        '\tchar            *arg_ptr,\n'
        '\tint                     strlen)\n'
        '{\n'
        '\treturn PE_parse_boot_argn_internal(PE_boot_args(), arg_string, arg_ptr, strlen, TRUE) ||\n'
        '\t       PE_parse_boot_argn_internal(PE_builtin_boot_args, arg_string, arg_ptr, strlen, TRUE);\n'
        '}\n',
        'bootargs PE_parse_boot_arg_str')
    stage3_bootargs_c = write_if_changed(src_dir / 'stage3_bootargs.c', bootargs_text)
    updates.append((
        XNU_OBJ / 'pexpert/DEVELOPMENT/bootargs.o',
        XNU_OBJ / 'pexpert/DEVELOPMENT/bootargs.o.json',
        stage3_bootargs_c,
        {},
        [],
        ['-I', str(assert_data_dir)],
    ))

    orig_pmap_c = Path(load_obj_record(XNU_OBJ / 'osfmk/DEVELOPMENT/pmap.o.json')['file'])
    t0sz17_inc = src_dir / 't0sz17_inc'
    if not IS_16K:
        # --- NM-R47: 802.11 association event (540 B) needs a cluster mbuf: sheng-wifi-association-event.patch ---
        import tempfile as _kev_tmpmod
        kev_patch = CLEAN / 'src/UniXNU-sheng/patches/xnu-12377/sheng-wifi-association-event.patch'
        with _kev_tmpmod.TemporaryDirectory() as kev_tmp:
            kev_root = Path(kev_tmp)
            (kev_root / 'bsd/kern').mkdir(parents=True)
            shutil.copy2(TREE / '.cache/xnu-work/bsd/kern/kern_event.c', kev_root / 'bsd/kern/kern_event.c')
            subprocess.run(['patch', '-p1', '-s', '-d', str(kev_root), '-i', str(kev_patch)], check=True)
            kev_text = (kev_root / 'bsd/kern/kern_event.c').read_text()
        stage3_kern_event_c = write_if_changed(src_dir / 'stage3_kern_event.c', kev_text)
        updates.append((
            XNU_OBJ / 'bsd/DEVELOPMENT/kern_event.o',
            XNU_OBJ / 'bsd/DEVELOPMENT/kern_event.o.json',
            stage3_kern_event_c,
            {},
            [],
            [],
        ))

        # --- Stage3 clean fix: cs-lazy=1 on-demand 16K->4K validation + [cs sha] digest timing ---
        import tempfile
        cs_patch_dir = MAINLINE / 'profiles/os/macos-27.3-26C5035r/patches/xnu-12377'
        cs_patches = [
            'cshash-native4k-stats.patch',
            'cshash-native4k-parallel.patch',
            'cshash-native4k-lazy.patch',
            'cssha-digest-time.patch',
            'memwired-cs-lazy-page-chunks.patch',
        ]
        cs_files = [
            'bsd/kern/ubc_subr.c',
            'bsd/kern/mach_loader.c',
            'bsd/sys/ubc_internal.h',
            'osfmk/vm/vm_fault.c',
            'osfmk/vm/vm_object_xnu.h',
            'osfmk/vm/vm_protos.h',
        ]
        cs_xnu_root = TREE / '.cache/xnu-work'
        cs_lazy_inc_bsd = out / 'headers/cs_lazy/bsd'
        cs_lazy_inc_osfmk = out / 'headers/cs_lazy/osfmk'
        cs_lazy_src_dir = src_dir / 'cs_lazy'
        with tempfile.TemporaryDirectory() as cs_tmp:
            cs_tmp_p = Path(cs_tmp)
            for rel_f in cs_files:
                dst = cs_tmp_p / rel_f
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(cs_xnu_root / rel_f, dst)
            for p_name in cs_patches:
                subprocess.run(
                    ['patch', '-p1', '--fuzz=3', '-s', '-d', str(cs_tmp_p), '-i', str(cs_patch_dir / p_name)],
                    check=True,
                )
            hdr_hash = hashlib.sha256()
            for rel_h, inc_base, inc_rel in (
                ('bsd/sys/ubc_internal.h', cs_lazy_inc_bsd, 'sys/ubc_internal.h'),
                ('osfmk/vm/vm_object_xnu.h', cs_lazy_inc_osfmk, 'vm/vm_object_xnu.h'),
                ('osfmk/vm/vm_protos.h', cs_lazy_inc_osfmk, 'vm/vm_protos.h'),
            ):
                txt = (cs_tmp_p / rel_h).read_text()
                hdr_hash.update(txt.encode())
                write_if_changed(inc_base / inc_rel, txt)
            cs_hdr_tag = hdr_hash.hexdigest()[:16]
            cs_inc_prepend = ['-I', str(cs_lazy_inc_bsd), '-I', str(cs_lazy_inc_osfmk)]
            for obj_rel, rel_c in (
                ('bsd/DEVELOPMENT/ubc_subr.o', 'bsd/kern/ubc_subr.c'),
                ('bsd/DEVELOPMENT/mach_loader.o', 'bsd/kern/mach_loader.c'),
                ('osfmk/DEVELOPMENT/vm_fault.o', 'osfmk/vm/vm_fault.c'),
            ):
                staged_c = write_if_changed(cs_lazy_src_dir / Path(rel_c).name, (cs_tmp_p / rel_c).read_text())
                updates.append((
                    XNU_OBJ / obj_rel,
                    XNU_OBJ / f'{obj_rel}.json',
                    staged_c,
                    {'UNIXNU_CS_LAZY_HDR': cs_hdr_tag},
                    [],
                    cs_inc_prepend,
                ))

        # --- Stage3 clean fix: 47-bit (T0SZ=17, 4-level L0) user address space for arm64e PAC ISA_MASK compat ---
        orig_geom_h = orig_pmap_c.parent / 'pmap_pt_geometry.h'
        geom_text = orig_geom_h.read_text()
        geom_text = replace_once(
            geom_text,
            'extern const struct page_table_attr * const native_pt_attr;',
            'struct pmap;\n'
            'extern struct pmap kernel_pmap_store;\n'
            'extern const struct page_table_attr * const native_pt_attr;\n'
            'extern const struct page_table_attr * const user_pt_attr;',
            'user_pt_attr decl')
        geom_text = replace_once(
            geom_text,
            '#define pmap_get_pt_attr(pmap) (native_pt_attr)',
            '#define pmap_get_pt_attr(pmap) (((const void *)(pmap) == (const void *)&kernel_pmap_store) ? native_pt_attr : user_pt_attr)',
            'pmap_get_pt_attr macro')
        write_if_changed(t0sz17_inc / 'arm/pmap/pmap_pt_geometry.h', geom_text)

    sleh_text = stage3_sleh_c.read_text()
    sleh_text = replace_once(
        sleh_text,
        'uint64_t mask = fault_addr_bitmask(64 - T0SZ_BOOT, 54);',
        'uint64_t mask = fault_addr_bitmask(64 - ARM_PTE_T0SZ(get_tcr()), 54);',
        'sleh pac fault mask')
    # PAC mask and C41 entries precede the optional SVC/IRQ ledgers.
    sleh_without_ledgers = sleh_text
    # NM-R29 c5 (diagnostic): per-process syscall / mach-trap ledger at handle_svc for one target
    # process (default MobileNotes, settable over USB). Counts entries, returns (sync path only;
    # continuation-blocked calls never come back here), failures (BSD carry / mach ret != 0),
    # kernel ticks on the returning path, a per-thread table and a 64-entry ring of recent calls.
    sleh_text = replace_once(
        sleh_text,
        'static void\nhandle_svc(arm_saved_state_t *state)\n{\n',
        r'''extern char *proc_name_address(void *p);
char native_r30_target[17] = "MobileNotes";
volatile uint32_t native_r30_enable = 0;   /* NM-R33 c1: off by default (one load+branch per syscall) */
volatile uint32_t native_r30_bsd[576][3];      /* enter, returned, failed */
volatile uint32_t native_r30_bsd_lasterr[576];
volatile uint64_t native_r30_bsd_ticks[576];
volatile uint32_t native_r30_mach[128][3];     /* enter, returned, ret != 0 */
volatile uint32_t native_r30_mach_lastret[128];
volatile uint64_t native_r30_mach_ticks[128];
volatile uint64_t native_r30_tid[16][4];       /* tid, enters, returned ticks, last code */
volatile uint64_t native_r30_ring[64][7];      /* ts, tid, code, x0, x1, x2, fail<<63|dt<<32|ret32 (~0 pending) */
volatile uint32_t native_r30_ring_idx;
volatile uint64_t native_r30_ring_tid;
volatile uint64_t native_r30_total[4];         /* enters, returns, reset ts, last pid-less tick */
/* NM-R29 c6: failing path syscalls -> up to 8 distinct paths (count, code, last errno) */
extern int copyinstr(const user_addr_t user_addr, char *kernel_addr, vm_size_t max, vm_size_t *actual);
char native_r30_path[8][112];
volatile uint32_t native_r30_path_n[8][3];
volatile uint32_t native_r30_path_lock;
volatile uint32_t native_r30_path_drop;

static int
native_r30_path_arg(int code)
{
	switch (code) {
	case 5: case 33: case 188: case 190: case 220: case 338: case 340:
		return 0;
	case 463: case 466: case 469: case 470:
		return 1;
	default:
		return -1;
	}
}

static void
native_r30_note_path(int code, uint64_t uptr, uint32_t err)
{
	char buf[112];
	vm_size_t got = 0;
	if (copyinstr((user_addr_t)uptr, buf, sizeof(buf), &got) != 0) {
		buf[0] = '?';
		buf[1] = 0;
	}
	buf[sizeof(buf) - 1] = 0;
	if (__atomic_exchange_n(&native_r30_path_lock, 1u, __ATOMIC_ACQUIRE)) {
		__atomic_fetch_add(&native_r30_path_drop, 1u, __ATOMIC_RELAXED);
		return;
	}
	unsigned i;
	for (i = 0; i < 8; i++) {
		if (!native_r30_path_n[i][0]) {
			memcpy(native_r30_path[i], buf, sizeof(buf));
			break;
		}
		if (native_r30_path_n[i][1] == (uint32_t)code) {
			unsigned k = 0;
			while (k < sizeof(buf) && native_r30_path[i][k] == buf[k] && buf[k]) {
				k++;
			}
			if (k == sizeof(buf) || native_r30_path[i][k] == buf[k]) {
				break;
			}
		}
	}
	if (i < 8) {
		native_r30_path_n[i][0]++;
		native_r30_path_n[i][1] = (uint32_t)code;
		native_r30_path_n[i][2] = err;
	} else {
		native_r30_path_drop++;
	}
	__atomic_store_n(&native_r30_path_lock, 0u, __ATOMIC_RELEASE);
}

/* NM-R32 c7: user stack of the target's failing faccessat(".../*.bundle/mic*"), every 1009th hit, 8 samples.
 * Frame: [0]=pc [1]=lr [2..]=return addresses along the fp chain (PAC bits stripped). */
volatile uint64_t native_r32_bt[8][40];
volatile uint32_t native_r32_bt_hits;

/* c8: [0] = kevent_id entries, [1] = mach_msg2 sends; every 701st, 8 samples each. */
volatile uint64_t native_r32_ev[2][8][40];
volatile uint32_t native_r32_ev_hits[2];

static void native_r32_walk(arm_saved_state_t *state, volatile uint64_t *out);

static void
native_r32_note_event(arm_saved_state_t *state, unsigned kind)
{
	uint32_t n = __atomic_fetch_add(&native_r32_ev_hits[kind], 1u, __ATOMIC_RELAXED);
	if (n % 701u || n / 701u >= 8u) {
		return;
	}
	native_r32_walk(state, native_r32_ev[kind][n / 701u]);
}

static void
native_r32_note_stack(arm_saved_state_t *state, uint64_t upath)
{
	char buf[112];
	vm_size_t got = 0;
	if (copyinstr((user_addr_t)upath, buf, sizeof(buf), &got) != 0) {
		return;
	}
	buf[sizeof(buf) - 1] = 0;
	const char *want = ".bundle/mic";
	unsigned i, k = 0;
	for (i = 0; buf[i]; i++) {
		for (k = 0; want[k] && buf[i + k] == want[k]; k++) {
		}
		if (!want[k]) {
			break;
		}
	}
	if (!buf[i]) {
		return;
	}
	uint32_t n = __atomic_fetch_add(&native_r32_bt_hits, 1u, __ATOMIC_RELAXED);
	if (n % 1009u || n / 1009u >= 8u) {
		return;
	}
	native_r32_walk(state, native_r32_bt[n / 1009u]);
}

static void
native_r32_walk(arm_saved_state_t *state, volatile uint64_t *out)
{
	arm_saved_state64_t *ss = saved_state64(state);
	const uint64_t va = 0x00007fffffffffffULL;
	out[0] = ss->pc & va;
	out[1] = ss->lr & va;
	uint64_t fp = ss->fp;
	for (unsigned d = 2; d < 40; d++) {
		uint64_t rec[2];
		if (!fp || (fp & 7) || copyin((user_addr_t)(fp & va), rec, sizeof(rec)) != 0) {
			break;
		}
		out[d] = rec[1] & va;
		if (rec[0] <= fp) {
			break;
		}
		fp = rec[0];
	}
}

static bool
native_r30_match(thread_t thread)
{
	if (!native_r30_enable) {
		return false;
	}
	void *p = get_bsdthreadtask_info(thread);
	if (!p) {
		return false;
	}
	const char *n = proc_name_address(p);
	if (!n || n[0] != native_r30_target[0]) {
		return false;
	}
	for (unsigned i = 0; i < 16; i++) {
		if (n[i] != native_r30_target[i]) {
			return false;
		}
		if (!n[i]) {
			break;
		}
	}
	return true;
}

static unsigned
native_r30_tid_slot(uint64_t tid)
{
	unsigned i;
	for (i = 0; i < 15; i++) {
		uint64_t cur = native_r30_tid[i][0];
		if (cur == tid) {
			break;
		}
		if (cur == 0) {
			uint64_t z = 0;
			if (__atomic_compare_exchange_n(&native_r30_tid[i][0], &z, tid, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED) || z == tid) {
				break;
			}
		}
	}
	return i;
}

static uint64_t
native_r30_enter(arm_saved_state_t *state, thread_t thread, int trap_no, uint32_t *slot_out, uint64_t *path_out)
{
	native_r61_svc(state, thread, trap_no);    /* NM-R61 c1 */
	*slot_out = UINT32_MAX;
	*path_out = 0;
	if (!native_r30_match(thread)) {
		return 0;
	}
	uint64_t now = mach_absolute_time();
	uint64_t tid = thread_tid(thread);
	arm_saved_state64_t *ss = saved_state64(state);
	if (trap_no == 375) {
		native_r32_note_event(state, 0);
	} else if (trap_no == -47 && (ss->x[1] & 1)) {
		native_r32_note_event(state, 1);
	}
	__atomic_fetch_add(&native_r30_total[0], 1ULL, __ATOMIC_RELAXED);
	if (trap_no >= 0) {
		__atomic_fetch_add(&native_r30_bsd[trap_no < 575 ? trap_no : 575][0], 1u, __ATOMIC_RELAXED);
		int pa = native_r30_path_arg(trap_no);
		if (pa >= 0) {
			*path_out = ss->x[pa];
		}
	} else {
		__atomic_fetch_add(&native_r30_mach[-trap_no < 127 ? -trap_no : 127][0], 1u, __ATOMIC_RELAXED);
	}
	unsigned t = native_r30_tid_slot(tid);
	__atomic_fetch_add(&native_r30_tid[t][1], 1ULL, __ATOMIC_RELAXED);
	native_r30_tid[t][3] = (uint64_t)(int64_t)trap_no;
	if (!native_r30_ring_tid || native_r30_ring_tid == tid) {
		uint32_t s = __atomic_fetch_add(&native_r30_ring_idx, 1u, __ATOMIC_RELAXED) & 63u;
		native_r30_ring[s][6] = ~0ULL;
		native_r30_ring[s][0] = now;
		native_r30_ring[s][1] = tid;
		native_r30_ring[s][2] = (uint64_t)(int64_t)trap_no;
		native_r30_ring[s][3] = ss->x[0];
		native_r30_ring[s][4] = ss->x[1];
		native_r30_ring[s][5] = ss->x[2];
		*slot_out = s;
	}
	return now ? now : 1;
}

static void
native_r30_exit(arm_saved_state_t *state, thread_t thread, int trap_no, uint64_t t0, uint32_t slot, uint64_t path)
{
	uint64_t dt = mach_absolute_time() - t0;
	uint64_t tid = thread_tid(thread);
	uint64_t x0 = saved_state64(state)->x[0];
	bool fail;
	__atomic_fetch_add(&native_r30_total[1], 1ULL, __ATOMIC_RELAXED);
	if (trap_no >= 0) {
		unsigned c = trap_no < 575 ? (unsigned)trap_no : 575u;
		fail = (get_saved_state_cpsr(state) & 0x20000000u) != 0;
		__atomic_fetch_add(&native_r30_bsd[c][1], 1u, __ATOMIC_RELAXED);
		if (fail) {
			__atomic_fetch_add(&native_r30_bsd[c][2], 1u, __ATOMIC_RELAXED);
			native_r30_bsd_lasterr[c] = (uint32_t)x0;
			if (path) {
				native_r30_note_path(trap_no, path, (uint32_t)x0);
				if (trap_no == 466) {
					native_r32_note_stack(state, path);
				}
			}
		}
		__atomic_fetch_add(&native_r30_bsd_ticks[c], dt, __ATOMIC_RELAXED);
	} else {
		unsigned c = -trap_no < 127 ? (unsigned)-trap_no : 127u;
		fail = (uint32_t)x0 != 0;
		__atomic_fetch_add(&native_r30_mach[c][1], 1u, __ATOMIC_RELAXED);
		if (fail) {
			__atomic_fetch_add(&native_r30_mach[c][2], 1u, __ATOMIC_RELAXED);
			native_r30_mach_lastret[c] = (uint32_t)x0;
		}
		__atomic_fetch_add(&native_r30_mach_ticks[c], dt, __ATOMIC_RELAXED);
	}
	unsigned t = native_r30_tid_slot(tid);
	__atomic_fetch_add(&native_r30_tid[t][2], dt, __ATOMIC_RELAXED);
	if (slot < 64 && native_r30_ring[slot][1] == tid && native_r30_ring[slot][0] == t0) {
		native_r30_ring[slot][6] = (fail ? (1ULL << 63) : 0) | ((dt > 0x7fffffffULL ? 0x7fffffffULL : dt) << 32) | (x0 & 0xffffffffULL);
	}
}

static void
handle_svc(arm_saved_state_t *state)
{
''',
        'sleh r30 ledger helpers')
    sleh_text = replace_once(
        sleh_text,
        '\tcurrent_cached_proc_cred_update();\n\n\tif (trap_no < 0) {\n',
        '\tcurrent_cached_proc_cred_update();\n\n'
        '\tuint32_t r30_slot;\n\tuint64_t r30_path;\n\tuint64_t r30_t0 = native_r30_enter(state, thread, trap_no, &r30_slot, &r30_path);\n\n'
        '\tif (trap_no < 0) {\n',
        'sleh r30 enter')
    sleh_text = replace_once(
        sleh_text,
        '\t\t\thandle_mach_absolute_time_trap(state);\n\t\t\treturn;\n',
        '\t\t\thandle_mach_absolute_time_trap(state);\n'
        '\t\t\tif (r30_t0) {\n\t\t\t\tnative_r30_exit(state, thread, trap_no, r30_t0, r30_slot, r30_path);\n\t\t\t}\n\t\t\treturn;\n',
        'sleh r30 abstime exit')
    sleh_text = replace_once(
        sleh_text,
        '\t\t\thandle_mach_continuous_time_trap(state);\n\t\t\treturn;\n',
        '\t\t\thandle_mach_continuous_time_trap(state);\n'
        '\t\t\tif (r30_t0) {\n\t\t\t\tnative_r30_exit(state, thread, trap_no, r30_t0, r30_slot, r30_path);\n\t\t\t}\n\t\t\treturn;\n',
        'sleh r30 conttime exit')
    sleh_text = replace_once(
        sleh_text,
        '\t\tmach_syscall(state);\n\t} else {\n',
        '\t\tmach_syscall(state);\n'
        '\t\tif (r30_t0) {\n\t\t\tnative_r30_exit(state, thread, trap_no, r30_t0, r30_slot, r30_path);\n\t\t}\n'
        '\t} else {\n',
        'sleh r30 mach exit')
    sleh_text = replace_once(
        sleh_text,
        '\t\tunix_syscall(state, thread, p);\n\t}\n}\n',
        '\t\tunix_syscall(state, thread, p);\n'
        '\t\tif (r30_t0) {\n\t\t\tnative_r30_exit(state, thread, trap_no, r30_t0, r30_slot, r30_path);\n\t\t}\n'
        '\t}\n}\n',
        'sleh r30 unix exit')
    # NM-R31: every process, failing path syscalls only.
    nh_call = '\t\tunix_syscall(state, thread, p);\n'
    assert sleh_text.count(nh_call) == 1, 'Unexpected sleh.c unix_syscall call'
    sleh_text = sleh_text.replace(nh_call,
        '\t\tuint64_t nh_uptr = 0;\n'
        '\t\t{\n'
        '\t\t\tint nh_arg = (trap_no == 398) ? 0 : (trap_no == 464) ? 1 : native_r30_path_arg(trap_no);\n'
        '\t\t\tif (nh_arg >= 0) {\n'
        '\t\t\t\tnh_uptr = saved_state64(state)->x[nh_arg];\n'
        '\t\t\t}\n'
        '\t\t}\n'
        + nh_call +
        '\t\tif (nh_uptr && (get_saved_state_cpsr(state) & 0x20000000u)) {\n'
        '\t\t\tnative_health_path(p, trap_no, nh_uptr, (uint32_t)saved_state64(state)->x[0]);\n'
        '\t\t}\n', 1)
    nh_anchor = 'static void\nhandle_svc(arm_saved_state_t *state)\n{'
    assert sleh_text.count(nh_anchor) == 1, 'Unexpected sleh.c handle_svc definition'
    sleh_text = sleh_text.replace(nh_anchor, 'extern void native_health_path(void *, int, uint64_t, uint32_t);\n\n' + nh_anchor, 1)
    # NM-R53 (diagnostic, counters only): (a) user-stack samples of one process (default SpringBoard) taken at every
    # IRQ/FIQ entry from EL0 while armed over USB, plus an optional per-CPU local timer_call (period_us, 0 = off) so a
    # CPU-bound thread is sampled periodically; the fp chain is read through mmu_uvtop + the physical aperture (no
    # fault, no lock). (b) user stacks of the r30 target's madvise (75) / bsdthread_ctl (478), every Nth call, with
    # an advice / cmd histogram. Nothing here changes behaviour; all of it is off until armed.
    sleh_text = replace_once(
        sleh_text,
        'static uint64_t\nnative_r30_enter(arm_saved_state_t *state, thread_t thread, int trap_no, uint32_t *slot_out, uint64_t *path_out)\n{\n',
        r'''#include <kern/timer_call.h>
extern volatile void *native_r59_sthr;
#define R53_US_N 4096u
#define R53_US_D 28u
char native_r53_us_target[17] = "SpringBoard";
volatile uint32_t native_r53_us_enable;
volatile uint32_t native_r53_us_period_us;
volatile uint64_t native_r53_us_tid;
volatile uint32_t native_r53_us_n;
/* [0] interrupts with the target on core in EL0 [1] same in EL1 [2] samples dropped (full) [3] fp walks cut by an
 * untranslated frame [4] timer_call arms [5] timer_call fires */
volatile uint64_t native_r53_us_cnt[6];
/* [0] mach time [1] tid [2] pc [3] lr [4..] fp-chain return addresses (PAC stripped), 0-terminated */
volatile uint64_t native_r53_us[R53_US_N][R53_US_D];
static timer_call_data_t native_r53_tc[8];
static volatile uint8_t native_r53_tc_init[8];
volatile uint32_t native_r53_tc_armed[8];

static bool
native_r53_name_is(thread_t thread, const char *want)
{
	void *p = get_bsdthreadtask_info(thread);
	if (!p) {
		return false;
	}
	const char *n = proc_name_address(p);
	if (!n || n[0] != want[0]) {
		return false;
	}
	for (unsigned i = 0; i < 16; i++) {
		if (n[i] != want[i]) {
			return false;
		}
		if (!n[i]) {
			break;
		}
	}
	return true;
}

static bool
native_r53_uread16(uint64_t va, uint64_t rec[2])
{
	if (!va || (va & 7u) || (va & 0xfffu) > 0xff0u) {
		return false;
	}
	pmap_paddr_t pa = (pmap_paddr_t)mmu_uvtop((vm_offset_t)va);
	if (!pa || !pmap_valid_address(pa)) {
		return false;
	}
	const volatile uint64_t *k = (const volatile uint64_t *)phystokv(pa);
	rec[0] = k[0];
	rec[1] = k[1];
	return true;
}

static void
native_r53_tc_fire(timer_call_param_t p0, timer_call_param_t p1 __unused)
{
	unsigned cpu = (unsigned)(uintptr_t)p0;
	__atomic_fetch_add(&native_r53_us_cnt[5], 1ULL, __ATOMIC_RELAXED);
	if (cpu < 8u && cpu == (unsigned)cpu_number() && native_r53_us_enable && native_r53_us_period_us) {
		uint64_t iv = 0;
		nanoseconds_to_absolutetime((uint64_t)native_r53_us_period_us * 1000ULL, &iv);
		timer_call_enter(&native_r53_tc[cpu], mach_absolute_time() + iv, TIMER_CALL_SYS_CRITICAL | TIMER_CALL_LOCAL);
		return;
	}
	if (cpu < 8u) {
		native_r53_tc_armed[cpu] = 0;
	}
}

static void
native_r53_us_tick(arm_saved_state_t *state)
{
	if (__probable(!native_r53_us_enable)) {
		return;
	}
	if (native_r53_us_period_us) {
		unsigned cpu = (unsigned)cpu_number();
		if (cpu < 8u && !native_r53_tc_armed[cpu]) {
			if (!native_r53_tc_init[cpu]) {
				timer_call_setup(&native_r53_tc[cpu], native_r53_tc_fire, (timer_call_param_t)(uintptr_t)cpu);
				native_r53_tc_init[cpu] = 1;
			}
			native_r53_tc_armed[cpu] = 1;
			uint64_t iv = 0;
			nanoseconds_to_absolutetime((uint64_t)native_r53_us_period_us * 1000ULL, &iv);
			timer_call_enter(&native_r53_tc[cpu], mach_absolute_time() + iv, TIMER_CALL_SYS_CRITICAL | TIMER_CALL_LOCAL);
			__atomic_fetch_add(&native_r53_us_cnt[4], 1ULL, __ATOMIC_RELAXED);
		}
	}
	thread_t thread = current_thread();
	if (native_r53_us_tid == 1) {    /* NM-R60 c2: follow R59's S thread only */
		if ((volatile void *)thread != native_r59_sthr) {
			return;
		}
	} else if (!native_r53_name_is(thread, native_r53_us_target)) {
		return;
	}
	uint64_t tid = thread_tid(thread);
	if (native_r53_us_tid > 1 && native_r53_us_tid != tid) {
		return;
	}
	if (!PSR64_IS_USER(get_saved_state_cpsr(state)) || !is_saved_state64(state)) {
		__atomic_fetch_add(&native_r53_us_cnt[1], 1ULL, __ATOMIC_RELAXED);
		return;
	}
	__atomic_fetch_add(&native_r53_us_cnt[0], 1ULL, __ATOMIC_RELAXED);
	uint32_t n = __atomic_fetch_add(&native_r53_us_n, 1u, __ATOMIC_RELAXED);
	if (n >= R53_US_N) {
		__atomic_fetch_add(&native_r53_us_cnt[2], 1ULL, __ATOMIC_RELAXED);
		return;
	}
	volatile uint64_t *out = native_r53_us[n];
	arm_saved_state64_t *ss = saved_state64(state);
	const uint64_t va = 0x00007fffffffffffULL;
	out[0] = mach_absolute_time();
	out[1] = tid;
	out[2] = ss->pc & va;
	out[3] = ss->lr & va;
	uint64_t fp = ss->fp & va;
	unsigned d = 4;
	for (; d < R53_US_D; d++) {
		uint64_t rec[2];
		if (!fp) {
			break;
		}
		if (!native_r53_uread16(fp, rec)) {
			__atomic_fetch_add(&native_r53_us_cnt[3], 1ULL, __ATOMIC_RELAXED);
			break;
		}
		out[d] = rec[1] & va;
		if ((rec[0] & va) <= fp) {
			d++;
			break;
		}
		fp = rec[0] & va;
	}
	if (d < R53_US_D) {
		out[d] = 0;
	}
}

/* NM-R60 c2: user fp-chain of th (current address space must be th's). out[0]=pc out[1]=lr out[2..]=returns. */
unsigned native_r60_uwalk(thread_t th, uint64_t *out, unsigned max);
unsigned
native_r60_uwalk(thread_t th, uint64_t *out, unsigned max)
{
	arm_saved_state_t *st = get_user_regs(th);
	if (st == NULL || max < 2 || !is_saved_state64(st)) {
		return 0;
	}
	arm_saved_state64_t *ss = saved_state64(st);
	const uint64_t va = 0x00007fffffffffffULL;
	out[0] = ss->pc & va;
	out[1] = ss->lr & va;
	uint64_t fp = ss->fp & va;
	unsigned d = 2;
	for (; d < max && fp; d++) {
		uint64_t rec[2];
		if (!native_r53_uread16(fp, rec)) {
			break;
		}
		out[d] = rec[1] & va;
		if ((rec[0] & va) <= fp) {
			d++;
			break;
		}
		fp = rec[0] & va;
	}
	return d;
}

/* [kind 0 = madvise, 1 = bsdthread_ctl]: every stride-th call of the r30 target. [0] mach time [1] tid [2..4] x0..x2
 * [5] pc [6] lr [7..] fp chain (copyin, syscall context). */
#define R53_SC_N 64u
volatile uint32_t native_r53_sc_stride[2] = {509u, 1129u};
volatile uint32_t native_r53_sc_hits[2];
volatile uint64_t native_r53_sc[2][R53_SC_N][40];
/* madvise: [advice & 15][0] calls [1] KiB; bsdthread_ctl: [log2(cmd) & 15] calls */
volatile uint64_t native_r53_madv[16][2];
volatile uint64_t native_r53_tctl[16];

static void
native_r53_note_sc(arm_saved_state_t *state, unsigned kind, uint64_t tid)
{
	arm_saved_state64_t *ss = saved_state64(state);
	if (kind == 0) {
		unsigned a = (unsigned)ss->x[2] & 15u;
		__atomic_fetch_add(&native_r53_madv[a][0], 1ULL, __ATOMIC_RELAXED);
		__atomic_fetch_add(&native_r53_madv[a][1], (ss->x[1] + 1023u) >> 10, __ATOMIC_RELAXED);
	} else {
		uint64_t c = ss->x[0];
		unsigned b = c ? (63u - (unsigned)__builtin_clzll(c)) : 0u;
		__atomic_fetch_add(&native_r53_tctl[b & 15u], 1ULL, __ATOMIC_RELAXED);
	}
	uint32_t stride = native_r53_sc_stride[kind] ? native_r53_sc_stride[kind] : 1u;
	uint32_t n = __atomic_fetch_add(&native_r53_sc_hits[kind], 1u, __ATOMIC_RELAXED);
	if (n % stride || n / stride >= R53_SC_N) {
		return;
	}
	volatile uint64_t *out = native_r53_sc[kind][n / stride];
	const uint64_t va = 0x00007fffffffffffULL;
	out[0] = mach_absolute_time();
	out[1] = tid;
	out[2] = ss->x[0];
	out[3] = ss->x[1];
	out[4] = ss->x[2];
	out[5] = ss->pc & va;
	out[6] = ss->lr & va;
	uint64_t fp = ss->fp & va;
	unsigned d = 7;
	for (; d < 40; d++) {
		uint64_t rec[2];
		if (!fp || (fp & 7) || copyin((user_addr_t)fp, rec, sizeof(rec)) != 0) {
			break;
		}
		out[d] = rec[1] & va;
		if ((rec[0] & va) <= fp) {
			d++;
			break;
		}
		fp = rec[0] & va;
	}
	if (d < 40) {
		out[d] = 0;
	}
}

/* NM-R61 c1 (observe-only): en bit0 = log S's mk_timer traps (-91 create, -93 arm, -94 cancel, -95 arm_leeway);
 * bit1 = also log mk_timer traps of any SpringBoard thread; post-wake: after each logged SBLK wake of S, the next
 * native_r61_pw syscalls/traps of S are logged too.  rec: [0] mach time [1] trap (u32) | kind<<32 (0 timer, 1 post-wake)
 * | depth<<40 [2..5] x0..x3 [6] SBLK index (+1, 0 = none) | tid<<32 [7..] pc, lr, fp chain (copyin). */
#define R61_MK_N 8192u
#define R61_MK_D 28u
volatile uint32_t native_r61_en;
volatile uint32_t native_r61_budget;
volatile uint32_t native_r61_pw;
volatile uint32_t native_r61_wix;
volatile uint32_t native_r61_n;
volatile uint64_t native_r61_cnt[4];
volatile uint64_t native_r61_mk[R61_MK_N][R61_MK_D];

static void
native_r61_svc(arm_saved_state_t *state, thread_t thread, int trap_no)
{
	uint32_t en = native_r61_en;
	if (__probable(!en)) {
		return;
	}
	unsigned kind;
	bool is_s = (volatile void *)thread == native_r59_sthr;
	bool mk = (trap_no == -91 || trap_no == -93 || trap_no == -94 || trap_no == -95);
	if (mk && (is_s || ((en & 2) && native_r53_name_is(thread, "SpringBoard")))) {
		kind = 0;
		native_r61_cnt[0] += 1;
	} else if (is_s && native_r61_pw) {
		native_r61_pw -= 1;
		kind = 1;
		native_r61_cnt[1] += 1;
	} else {
		return;
	}
	uint32_t n = __atomic_fetch_add(&native_r61_n, 1u, __ATOMIC_RELAXED);
	if (n >= R61_MK_N) {
		native_r61_cnt[2] += 1;
		return;
	}
	arm_saved_state64_t *ss = saved_state64(state);
	volatile uint64_t *out = native_r61_mk[n];
	const uint64_t va = 0x00007fffffffffffULL;
	out[0] = mach_absolute_time();
	out[2] = ss->x[0];
	out[3] = ss->x[1];
	out[4] = ss->x[2];
	out[5] = ss->x[3];
	out[6] = (is_s ? native_r61_wix : 0) | ((thread_tid(thread) & 0xffffffffULL) << 32);
	out[7] = ss->pc & va;
	out[8] = ss->lr & va;
	uint64_t fp = ss->fp & va;
	unsigned d = 9;
	for (; d < R61_MK_D; d++) {
		uint64_t rec[2];
		if (!fp || (fp & 7) || copyin((user_addr_t)fp, rec, sizeof(rec)) != 0) {
			break;
		}
		out[d] = rec[1] & va;
		if ((rec[0] & va) <= fp) {
			d++;
			break;
		}
		fp = rec[0] & va;
	}
	for (unsigned i = d; i < R61_MK_D; i++) {
		out[i] = 0;
	}
	out[1] = (uint64_t)(uint32_t)trap_no | ((uint64_t)kind << 32) | ((uint64_t)d << 40);
}

static uint64_t
native_r30_enter(arm_saved_state_t *state, thread_t thread, int trap_no, uint32_t *slot_out, uint64_t *path_out)
{
''',
        'sleh r53 helpers')
    sleh_text = replace_once(
        sleh_text,
        '\t\tnative_r32_note_event(state, 1);\n\t}\n',
        '\t\tnative_r32_note_event(state, 1);\n\t}\n'
        '\tif (trap_no == 75 || trap_no == 478) {\n\t\tnative_r53_note_sc(state, trap_no == 75 ? 0u : 1u, tid);\n\t}\n',
        'sleh r53 syscall stacks')
    sleh_text = replace_once(
        sleh_text,
        '\tsleh_interrupt_handler_prologue(state, DBG_INTR_TYPE_OTHER);\n',
        '\tsleh_interrupt_handler_prologue(state, DBG_INTR_TYPE_OTHER);\n\tnative_r53_us_tick(state);\n',
        'sleh r53 irq sample')
    sleh_text = replace_once(
        sleh_text,
        '\tsleh_interrupt_handler_prologue(state, type);\n',
        '\tsleh_interrupt_handler_prologue(state, type);\n\tnative_r53_us_tick(state);\n',
        'sleh r53 fiq sample')
    # NM-R69 c1 (diagnostic only): write-class syscalls of one process (default lsd), see stage3_r69_lsdw.c.
    sleh_text = replace_once(
        sleh_text,
        'extern void native_health_path(void *, int, uint64_t, uint32_t);\n\n',
        'extern void native_health_path(void *, int, uint64_t, uint32_t);\n'
        'extern volatile uint32_t native_r69_enable;\n'
        'extern int native_r69_want(void *, int);\n'
        'extern void native_r69_note(void *, int, const uint64_t *, uint32_t, uint64_t);\n'
        '\n',
        'sleh r69 decl')
    sleh_text = replace_once(
        sleh_text,
        '\t\tuint64_t nh_uptr = 0;\n',
        '\t\tuint64_t r69_x[7] = {0};\n'
        '\t\tint r69_on = native_r69_enable && native_r69_want(p, trap_no);\n'
        '\t\tif (r69_on) {\n'
        '\t\t\tfor (int r69_i = 0; r69_i < 7; r69_i++) {\n'
        '\t\t\t\tr69_x[r69_i] = saved_state64(state)->x[r69_i];\n'
        '\t\t\t}\n'
        '\t\t}\n'
        '\t\tuint64_t nh_uptr = 0;\n',
        'sleh r69 pre')
    sleh_text = replace_once(
        sleh_text,
        '\t\tif (nh_uptr && (get_saved_state_cpsr(state) & 0x20000000u)) {\n',
        '\t\tif (r69_on) {\n'
        '\t\t\tnative_r69_note(p, trap_no, r69_x, (get_saved_state_cpsr(state) & 0x20000000u) != 0, saved_state64(state)->x[0]);\n'
        '\t\t}\n'
        '\t\tif (nh_uptr && (get_saved_state_cpsr(state) & 0x20000000u)) {\n',
        'sleh r69 post')
    if not HOT_DIAG:
        sleh_text = sleh_without_ledgers
    write_if_changed(stage3_sleh_c, sleh_text)

    pmap_text = orig_pmap_c.read_text()
    if not IS_16K:
        orig_vm_init_c = Path(load_obj_record(XNU_OBJ / 'osfmk/DEVELOPMENT/arm_vm_init.o.json')['file'])
        vm_init_text = orig_vm_init_c.read_text()
        vm_init_text = replace_once(
            vm_init_text,
            'SECURITY_READ_ONLY_LATE(unsigned long) gT0Sz = T0SZ_BOOT;',
            'SECURITY_READ_ONLY_LATE(unsigned long) gT0Sz = 17ULL;',
            'gT0Sz init')
        vm_init_text = replace_once(
            vm_init_text,
            '\tset_mmu_ttb(invalid_ttep & TTBR_BADDR_MASK);\n\n\tflush_mmu_tlb();',
            '\tset_mmu_ttb(invalid_ttep & TTBR_BADDR_MASK);\n'
            '\tset_tcr((TCR_EL1_BOOT & ~(TCR_T0SZ_MASK << TCR_T0SZ_SHIFT)) | (17ULL << TCR_T0SZ_SHIFT));\n\n'
            '\tflush_mmu_tlb();',
            'arm_vm_init set_tcr')
        stage3_arm_vm_init_c = write_if_changed(src_dir / 'stage3_arm_vm_init.c', vm_init_text)

        pmap_text = replace_once(
            pmap_text,
            '#if __ARM_MIXED_PAGE_SIZE__\n'
            '\t.pta_tcr_value  = TCR_EL1_4KB,\n'
            '#endif /* __ARM_MIXED_PAGE_SIZE__ */',
            '\t.pta_tcr_value  = TCR_EL1_4KB,',
            'pmap_pt_attr_4k pta_tcr_value')
        pmap_text = replace_once(
            pmap_text,
            '\t.pta_va_valid_mask = ARM_PTE_T0_REGION_MASK(TCR_EL1_4KB),\n'
            '};',
            '\t.pta_va_valid_mask = ARM_PTE_T0_REGION_MASK(TCR_EL1_4KB),\n'
            '};\n\n'
            '#define PDX_USER_T0SZ 17ULL\n'
            '#define TCR_EL1_4KB_USER ((TCR_EL1_4KB & ~(TCR_T0SZ_MASK << TCR_T0SZ_SHIFT)) | (PDX_USER_T0SZ << TCR_T0SZ_SHIFT))\n'
            'const struct page_table_attr pmap_pt_attr_4k_user = {\n'
            '\t.pta_level_info = pmap_table_level_info_4k,\n'
            '\t.pta_root_level = PMAP_TT_L0_LEVEL,\n'
            '\t.pta_commpage_level = PMAP_TT_L1_LEVEL,\n'
            '\t.pta_max_level  = PMAP_TT_L3_LEVEL,\n'
            '\t.pta_ops = &native_pt_ops,\n'
            '\t.ap_ro = ARM_PTE_AP(AP_RORO),\n'
            '\t.ap_rw = ARM_PTE_AP(AP_RWRW),\n'
            '\t.ap_rona = ARM_PTE_AP(AP_RONA),\n'
            '\t.ap_rwna = ARM_PTE_AP(AP_RWNA),\n'
            '\t.ap_xn = ARM_PTE_PNX | ARM_PTE_NX,\n'
            '\t.ap_x = ARM_PTE_PNX,\n'
            '\t.pta_tcr_value  = TCR_EL1_4KB_USER,\n'
            '\t.pta_page_size  = 4096,\n'
            '\t.pta_pagezero_size = 4096,\n'
            '\t.pta_page_shift = 12,\n'
            '\t.pta_va_valid_mask = ARM_PTE_REGION_MASK(PDX_USER_T0SZ),\n'
            '};',
            'pmap_pt_attr_4k_user struct')
        pmap_text = replace_once(
            pmap_text,
            '#if __ARM_16K_PG__\n'
            'const struct page_table_attr * const native_pt_attr = &pmap_pt_attr_16k;\n'
            '#else /* !__ARM_16K_PG__ */\n'
            'const struct page_table_attr * const native_pt_attr = &pmap_pt_attr_4k;\n'
            '#endif /* !__ARM_16K_PG__ */',
            '#if __ARM_16K_PG__\n'
            'const struct page_table_attr * const native_pt_attr = &pmap_pt_attr_16k;\n'
            'const struct page_table_attr * const user_pt_attr = &pmap_pt_attr_16k;\n'
            '#else /* !__ARM_16K_PG__ */\n'
            'const struct page_table_attr * const native_pt_attr = &pmap_pt_attr_4k;\n'
            'const struct page_table_attr * const user_pt_attr = &pmap_pt_attr_4k_user;\n'
            '#endif /* !__ARM_16K_PG__ */',
            'user_pt_attr ptr')
        pmap_text = replace_once(
            pmap_text,
            '#if __ARM_MIXED_PAGE_SIZE__\n'
            '\tif (pt_attr->pta_tcr_value != get_tcr()) {\n'
            '\t\tbreak_before_make = true;\n'
            '\t}\n'
            '#endif',
            '\tif ((pmap != kernel_pmap) && (pt_attr->pta_tcr_value != get_tcr())) {\n'
            '\t\tbreak_before_make = true;\n'
            '\t}',
            'pmap_switch break_before_make')
        pmap_text = replace_once(
            pmap_text,
            '#if __ARM_MIXED_PAGE_SIZE__\n'
            '\tif ((pmap != kernel_pmap) && (pmap_get_pt_attr(pmap)->pta_tcr_value != get_tcr())) {\n'
            '\t\tset_tcr(pmap_get_pt_attr(pmap)->pta_tcr_value);\n'
            '\t}\n'
            '#endif /* __ARM_MIXED_PAGE_SIZE__ */',
            '\tif ((pmap != kernel_pmap) && (pmap_get_pt_attr(pmap)->pta_tcr_value != get_tcr())) {\n'
            '\t\tset_tcr(pmap_get_pt_attr(pmap)->pta_tcr_value);\n'
            '\t}',
            'pmap_switch_user_ttb set_tcr')
        pmap_text = replace_once(
            pmap_text,
            '\tset_mmu_ttb(invalid_ttep & TTBR_BADDR_MASK);\n}',
            '\tset_mmu_ttb(invalid_ttep & TTBR_BADDR_MASK);\n'
            '\tif (user_pt_attr->pta_tcr_value != get_tcr()) {\n'
            '\t\tset_tcr(user_pt_attr->pta_tcr_value);\n'
            '\t}\n}',
            'pmap_clear_user_ttb_internal set_tcr')
        pmap_text = replace_once(
            pmap_text,
            'uint32_t\n'
            'pmap_user_va_bits(pmap_t pmap __unused)\n'
            '{\n'
            '#if __ARM_MIXED_PAGE_SIZE__\n'
            '\tuint64_t tcr_value = pmap_get_pt_attr(pmap)->pta_tcr_value;\n'
            '\treturn 64 - ((tcr_value >> TCR_T0SZ_SHIFT) & TCR_TSZ_MASK);\n'
            '#else\n'
            '\treturn 64 - T0SZ_BOOT;\n'
            '#endif\n'
            '}',
            'uint32_t\n'
            'pmap_user_va_bits(pmap_t pmap)\n'
            '{\n'
            '\tuint64_t tcr_value = pmap_get_pt_attr(pmap)->pta_tcr_value;\n'
            '\treturn 64 - ((tcr_value >> TCR_T0SZ_SHIFT) & TCR_TSZ_MASK);\n'
            '}',
            'pmap_user_va_bits')
    pmap_text = replace_once(
        pmap_text,
        '\t\t\tif (wimg_bits_new == VM_WIMG_RT && wimg_bits_prev != VM_WIMG_RT) {\n'
        '\t\t\t\trt_cache_flush_pass_needed = true;\n'
        '\t\t\t}\n\n'
        '\t\t\tpvh_unlock(pai);\n\n'
        '\t\t\tpage_index++;',
        '\t\t\tif (wimg_bits_new == VM_WIMG_RT && wimg_bits_prev != VM_WIMG_RT) {\n'
        '\t\t\t\trt_cache_flush_pass_needed = true;\n'
        '\t\t\t}\n\n'
        '\t\t\tpvh_unlock(pai);\n\n'
        '\t\t\tif (wimg_bits_new != wimg_bits_prev && wimg_bits_new != VM_WIMG_RT) {\n'
        '\t\t\t\tpmap_sync_wimg(pn, wimg_bits_prev, wimg_bits_new);\n'
        '\t\t\t}\n\n'
        '\t\t\tpage_index++;',
        'pmap_batch_set_cache_attributes_internal sync_wimg')
    pmap_text += '''

unsigned int native_pmap_user_mappings(ppnum_t ppnum, void **first_pmap, uint64_t *first_va, char *first_name);
unsigned int
native_pmap_user_mappings(ppnum_t ppnum, void **first_pmap, uint64_t *first_va, char *first_name)
{
\tconst pmap_paddr_t pa = ptoa(ppnum);
\tunsigned int count = 0;
\tif (first_pmap) { *first_pmap = NULL; }
\tif (first_va) { *first_va = 0; }
\tif (first_name) { first_name[0] = 0; }
\tif (!pa_valid(pa)) { return 0; }
\tconst unsigned int pai = pa_index(pa);
\tpvh_lock(pai);
\tpv_entry_t **pvh = pai_to_pvh(pai);
\tpt_entry_t *ptep = PT_ENTRY_NULL;
\tpv_entry_t *pvep = PV_ENTRY_NULL;
\tint index = 0;
\tif (pvh_test_type(pvh, PVH_TYPE_PTEP)) {
\t\tptep = pvh_ptep(pvh);
\t} else if (pvh_test_type(pvh, PVH_TYPE_PVEP)) {
\t\tpvep = pvh_pve_list(pvh);
\t}
\twhile (ptep != PT_ENTRY_NULL || pvep != PV_ENTRY_NULL) {
\t\tif (pvep != PV_ENTRY_NULL) { ptep = pve_get_ptep(pvep, index); }
\t\tif (ptep != PT_ENTRY_NULL && !pvh_ptep_is_iommu(ptep)) {
\t\t\tpmap_t pmap = ptep_get_pmap(ptep);
\t\t\tif (pmap != kernel_pmap) {
\t\t\t\tif (count == 0) {
\t\t\t\t\tif (first_pmap) { *first_pmap = pmap; }
\t\t\t\t\tif (first_va) { *first_va = (uint64_t)ptep_get_va(ptep); }
#if MACH_ASSERT
\t\t\t\t\tif (first_name) { strlcpy(first_name, pmap->pmap_procname, 17); }
#endif
\t\t\t\t}
\t\t\t\tcount++;
\t\t\t}
\t\t}
\t\tif (pvep == PV_ENTRY_NULL) { break; }
\t\tptep = PT_ENTRY_NULL;
\t\tif (++index == PTE_PER_PVE) { index = 0; pvep = pve_next(pvep); }
\t}
\tpvh_unlock(pai);
\treturn count;
}
'''
    stage3_pmap_c = write_if_changed(src_dir / 'stage3_pmap.c', pmap_text)

    if IS_16K:
        # Native 16K XNU already uses T0SZ=17 (47-bit 3-level 16K user VA) and bcm2837_16k_kernel_pt_attr.
        # Keep only pmap.o with pmap_sync_wimg + native_pmap_user_mappings (no t0sz17_inc, no 6 pmap_*.o overlay).
        updates.append((
            XNU_OBJ / 'osfmk/DEVELOPMENT/pmap.o',
            XNU_OBJ / 'osfmk/DEVELOPMENT/pmap.o.json',
            stage3_pmap_c,
            {},
            [],
            ['-I', str(assert_data_dir)],
        ))
        # Restore volatile vptr poison store in OSMetaClassBase::~OSMetaClassBase():
        # clang-24 -Os eliminates non-volatile *thisVTable = -1UL at end of destructor,
        # losing UAF vptr poisoning and breaking 11 D2Ev vptr-poison prelink proofs.
        osmc_obj = XNU_OBJ / 'libkern/DEVELOPMENT/OSMetaClass.cpo'
        osmc_json = XNU_OBJ / 'libkern/DEVELOPMENT/OSMetaClass.cpo.json'
        osmc_src = Path(load_obj_record(osmc_json)['file']).read_text()
        osmc_old = '\tvoid ** thisVTable;\n\n\tthisVTable = (void **) this;\n\t*thisVTable = (void *) -1UL;\n'
        osmc_new = '\tvoid * volatile * thisVTable;\n\n\tthisVTable = (void * volatile *) this;\n\t*thisVTable = (void *) -1UL;\n'
        if osmc_old in osmc_src:
            osmc_src = osmc_src.replace(osmc_old, osmc_new, 1)
        elif osmc_new not in osmc_src:
            raise RuntimeError('Unexpected OSMetaClassBase::~OSMetaClassBase() body')
        stage3_osmc_cpp = write_if_changed(src_dir / 'stage3_OSMetaClass.cpp', osmc_src)
        updates.append((osmc_obj, osmc_json, stage3_osmc_cpp, {}, [], []))
    else:
        pmap_inc_prepend = ['-I', str(t0sz17_inc), '-I', str(assert_data_dir)]
        updates.extend([
            (XNU_OBJ / 'osfmk/DEVELOPMENT/arm_vm_init.o',
             XNU_OBJ / 'osfmk/DEVELOPMENT/arm_vm_init.o.json',
             stage3_arm_vm_init_c,
             {},
             [],
             pmap_inc_prepend),
            (XNU_OBJ / 'osfmk/DEVELOPMENT/pmap.o',
             XNU_OBJ / 'osfmk/DEVELOPMENT/pmap.o.json',
             stage3_pmap_c,
             {},
             [],
             pmap_inc_prepend),
        ])
        for pmap_obj_name in ['pmap_data.o', 'pmap_misc.o', 'pmap_tests.o', 'pmap_cs.o', 'pmap_iommu.o', 'pmap_ppl_interface.o']:
            json_p = XNU_OBJ / f'osfmk/DEVELOPMENT/{pmap_obj_name}.json'
            orig_c = Path(load_obj_record(json_p)['file'])
            staged_c = write_if_changed(src_dir / f'stage3_{orig_c.name}', orig_c.read_text())
            updates.append((
                XNU_OBJ / f'osfmk/DEVELOPMENT/{pmap_obj_name}',
                json_p,
                staged_c,
                {},
                [],
                pmap_inc_prepend,
            ))
    # PDX234 uses arm64 Clutch with one pset. Bias only unbound user work
    # at default or higher priority toward an eligible idle performance CPU.
    sched_obj = XNU_OBJ / 'osfmk/DEVELOPMENT/sched_prim.o'
    sched_record = Path(str(sched_obj) + '.json')
    sched_source = Path(load_obj_record(sched_record)['file']).read_text()
    before_choose, choose = sched_source.split('\nchoose_processor(\n')
    check_priority = '\tassert3u(thread->sched_pri, <=, MAXPRI);'
    insert_at = choose.index(check_priority) + len(check_priority)
    policy = '''
static uint64_t
pdx_idle_performance_cpus(processor_set_t pset, thread_t thread)
{
	if (thread->bound_processor || get_threadtask(thread) == kernel_task ||
	    thread->base_pri < BASEPRI_DEFAULT || thread->sched_pri >= BASEPRI_RTQUEUES) {
		return 0;
	}
	uint64_t idle = pset->cpu_state_map[PROCESSOR_IDLE] & pset->recommended_bitmask &
	    ~pset->perfcontrol_cpu_migration_bitmask & 0xf8ULL;
	uint64_t preferred = idle & pset->perfcontrol_cpu_preferred_bitmask;
	uint64_t mask = preferred ? preferred : idle;
	if (!mask) {
		return 0;
	}
	/* NM-R28: UI / compositor (pri>=47) take an idle X3 (c7) first. Every foreground thread (pri>=31)
	 * then reuses its idle last_processor (cache affinity), else borrows an idle X3, else an idle A715. */
	if (thread->sched_pri >= 47 && (mask & 0x80ULL)) {
		return 0x80ULL;
	}
	processor_t last = thread->last_processor;
	if (last != PROCESSOR_NULL && last->processor_set == pset && last->cpu_id >= 3 && last->cpu_id < 8 &&
	    (mask & (1ULL << last->cpu_id))) {
		return 1ULL << last->cpu_id;
	}
	return mask; /* highest bit first: c7, then c6..c3 */
}

/* NM-R28: no idle P core and the X3 runs a lower-priority (< 47) non-RT thread: a waking
 * UI / compositor thread claims c7 back (processor_setrun preempts the lower priority). */
static processor_t
pdx_x3_reclaim(processor_set_t pset, thread_t thread)
{
	if (thread->bound_processor || get_threadtask(thread) == kernel_task ||
	    thread->sched_pri < 47 || thread->sched_pri >= BASEPRI_RTQUEUES) {
		return PROCESSOR_NULL;
	}
	if (!(pset->recommended_bitmask & ~pset->perfcontrol_cpu_migration_bitmask &
	    pset->cpu_state_map[PROCESSOR_RUNNING] & 0x80ULL)) {
		return PROCESSOR_NULL;
	}
	processor_t x3 = processor_array[7];
	if (x3 == PROCESSOR_NULL || x3->processor_set != pset || x3->current_pri >= 47) {
		return PROCESSOR_NULL;
	}
	return x3;
}

/* NM-R55: keep UI (pri>=47) off A510 when every P core is busy. Runtime mask native_r55_ui_en (boot 0):
 *   bit0 choose_processor: no idle P -> preempt the P core (c3-c7) running the lowest current_pri < 47.
 *   bit1 thread_select on c0-c2: queue holds pri>=47 and a P core runs < 47 -> IPI that P core and do not
 *        take it here (keep current / idle); at most once per E core per 2 ms (wait cap).
 * native_r55_ui: [0] bit0 picked busy P  [1] UI choose, all P >= 47  [2] E skip done  [3] E skip capped
 *                [4] E has UI queued but all P >= 47  [5] E skip kept current thread */
volatile uint32_t native_r55_ui_en = 0;
volatile uint64_t native_r55_ui[6];
volatile uint64_t native_r55_skip_ts[3];

static processor_t
pdx_p_below47(processor_set_t pset)
{
	uint64_t run = pset->recommended_bitmask & ~pset->perfcontrol_cpu_migration_bitmask &
	    pset->cpu_state_map[PROCESSOR_RUNNING] & 0xf8ULL;
	processor_t best = PROCESSOR_NULL;
	int best_pri = 47;
	while (run) {
		int c = 63 - __builtin_clzll(run);
		run &= ~(1ULL << c);
		processor_t p = processor_array[c];
		if (p == PROCESSOR_NULL || p->processor_set != pset) {
			continue;
		}
		if (p->current_pri < best_pri) {
			best_pri = p->current_pri;
			best = p;
		}
	}
	return best;
}

static processor_t
pdx_p_reclaim(processor_set_t pset, thread_t thread)
{
	if (!(native_r55_ui_en & 1) || thread->bound_processor || get_threadtask(thread) == kernel_task ||
	    thread->sched_pri < 47 || thread->sched_pri >= BASEPRI_RTQUEUES) {
		return PROCESSOR_NULL;
	}
	processor_t p = pdx_p_below47(pset);
	__atomic_fetch_add(&native_r55_ui[p != PROCESSOR_NULL ? 0 : 1], 1, __ATOMIC_RELAXED);
	return p;
}
'''
    select_decl = 'static thread_t\nthread_select('
    assert before_choose.count(select_decl) == 1
    before_choose = before_choose.replace(select_decl, policy + '\n' + select_decl)
    select_var = '\tthread_select_outcome_t select_outcome = IDLE_NONE;'
    assert before_choose.count(select_var) == 1
    before_choose = before_choose.replace(
        select_var,
        select_var + '\n\tprocessor_t pdx_wake_perf = PROCESSOR_NULL;\n\tprocessor_t pdx_kick_p = PROCESSOR_NULL;',
    )
    avoid = 'bool avoid_processor     = !is_yielding'
    assert before_choose.count(avoid) == 1
    end = before_choose.index(';', before_choose.index(avoid)) + 1
    before_choose = before_choose[:end] + '''
		if (still_running && !is_yielding && cpu_id < 3 &&
		    pdx_idle_performance_cpus(pset, thread)) {
			avoid_processor = true;
		}''' + before_choose[end:]
    choose_reg = '\t\t/* No RT threads, so let\'s look at the regular threads. */'
    assert before_choose.count(choose_reg) == 1
    before_choose = before_choose.replace(
        choose_reg,
        '''\t\t/* PDX234 3-tier anti-steal: E-cores (c0-c2) yield foreground/UI (pri>=BASEPRI_DEFAULT)
\t\t * to idle P/X3 cores (NM-R28: c7 first, then c6..c3), while running
\t\t * background work (< BASEPRI_DEFAULT) directly on E-cores. */
\t\tif (cpu_id < 3 && !SCHED(processor_bound_count)(processor)) {
\t\t\tuint64_t perf_idle = pset->cpu_state_map[PROCESSOR_IDLE] &
\t\t\t    pset->recommended_bitmask & ~pset->perfcontrol_cpu_migration_bitmask & 0xf8ULL;
\t\t\tif (perf_idle && SCHED(processor_queue_has_priority)(processor, BASEPRI_DEFAULT, FALSE)) {
\t\t\t\tuint64_t target_mask = perf_idle; /* NM-R28: c7 first for any foreground work */
\t\t\t\tprocessor_t dst = processor_array[63 - __builtin_clzll(target_mask)];
\t\t\t\tpset_update_processor_state(pset, dst, PROCESSOR_DISPATCHING);
\t\t\t\tpdx_wake_perf = dst;
\t\t\t\tif (select_outcome == IDLE_NONE) {
\t\t\t\t\tselect_outcome = IDLE_NOREC_NOBOUND_TRY2;
\t\t\t\t}
\t\t\t\tbreak;
\t\t\t}
\t\t}

\t\t/* NM-R55 bit1: UI queued, a P core runs < 47 -> kick it; E core does not take the UI thread. */
\t\tif (cpu_id < 3 && (native_r55_ui_en & 2) && !SCHED(processor_bound_count)(processor) &&
\t\t    SCHED(processor_queue_has_priority)(processor, 47, TRUE)) {
\t\t\tprocessor_t r55_p = pdx_p_below47(pset);
\t\t\tif (r55_p != PROCESSOR_NULL) {
\t\t\t\tstatic uint64_t r55_cap;
\t\t\t\tif (!r55_cap) {
\t\t\t\t\tnanoseconds_to_absolutetime(2000000ULL, &r55_cap);
\t\t\t\t}
\t\t\t\tuint64_t r55_now = mach_absolute_time();
\t\t\t\tif (r55_now - native_r55_skip_ts[cpu_id] > r55_cap) {
\t\t\t\t\tnative_r55_skip_ts[cpu_id] = r55_now;
\t\t\t\t\t__atomic_fetch_add(&native_r55_ui[2], 1, __ATOMIC_RELAXED);
\t\t\t\t\tpdx_kick_p = r55_p;
\t\t\t\t\tif (current_thread_can_keep_running && thread->sched_pri < 47) {
\t\t\t\t\t\t__atomic_fetch_add(&native_r55_ui[5], 1, __ATOMIC_RELAXED);
\t\t\t\t\t} else if (select_outcome == IDLE_NONE) {
\t\t\t\t\t\tselect_outcome = IDLE_NOREC_NOBOUND_TRY2;
\t\t\t\t\t}
\t\t\t\t\tbreak;
\t\t\t\t}
\t\t\t\t__atomic_fetch_add(&native_r55_ui[3], 1, __ATOMIC_RELAXED);
\t\t\t} else {
\t\t\t\t__atomic_fetch_add(&native_r55_ui[4], 1, __ATOMIC_RELAXED);
\t\t\t}
\t\t}

''' + choose_reg,
    )
    keep_cur = '\t\tpset_unlock(pset);\n\t\treturn thread;\n\t}\n\n\t/*\n\t *\tNothing is runnable'
    assert before_choose.count(keep_cur) == 1, 'Unexpected thread_select keep-current tail'
    before_choose = before_choose.replace(keep_cur,
        '\t\tpset_unlock(pset);\n\t\tif (pdx_kick_p != PROCESSOR_NULL) {\n\t\t\tcause_ast_check(pdx_kick_p);\n\t\t}\n'
        '\t\treturn thread;\n\t}\n\n\t/*\n\t *\tNothing is runnable', 1)
    ret_idle = '\treturn processor->idle_thread;'
    assert before_choose.count(ret_idle) == 1
    before_choose = before_choose.replace(
        ret_idle,
        '\tif (pdx_wake_perf != PROCESSOR_NULL) {\n\t\tmachine_signal_idle(pdx_wake_perf);\n\t}\n'
        '\tif (pdx_kick_p != PROCESSOR_NULL) {\n\t\tcause_ast_check(pdx_kick_p);\n\t}\n' + ret_idle,
    )
    idle_preference = '''

	uint64_t performance = pdx_idle_performance_cpus(pset, thread);
	if (performance) {
		return processor_array[63 - __builtin_clzll(performance)];
	}
	processor_t pdx_x3 = pdx_x3_reclaim(pset, thread);
	if (pdx_x3 != PROCESSOR_NULL) {
		return pdx_x3;
	}
	processor_t pdx_pb = pdx_p_reclaim(pset, thread);
	if (pdx_pb != PROCESSOR_NULL) {
		return pdx_pb;
	}'''
    handoff_cond = '\t\tif ((thread->bound_processor == PROCESSOR_NULL || thread->bound_processor == processor)'
    assert choose.count(handoff_cond) == 1
    choose_patched = choose[:insert_at] + idle_preference + choose[insert_at:]
    choose_patched = choose_patched.replace(
        handoff_cond,
        handoff_cond + '''
\t\t    && !(processor->cpu_id < 3 && thread->bound_processor == PROCESSOR_NULL &&
\t\t         get_threadtask(thread) != kernel_task &&
\t\t         thread->base_pri >= BASEPRI_DEFAULT && thread->sched_pri < BASEPRI_RTQUEUES &&
\t\t         (processor->processor_set->cpu_state_map[PROCESSOR_IDLE] &
\t\t          processor->processor_set->recommended_bitmask &
\t\t          ~processor->processor_set->perfcontrol_cpu_migration_bitmask & 0xf8ULL) != 0)''',
    )
    sched_full = before_choose + '\nchoose_processor(\n' + choose_patched
    # NM-R33 c3: per-CPU on-core time of backboardd (sched_pri>=50 vs rest) and iconservicesagent.
    r33_inc = '#include <kern/waitq.h>\n'
    assert sched_full.count(r33_inc) == 1, 'Unexpected sched_prim.c include block'
    r33_helper = r'''
extern const char *proc_best_name(struct proc *);
extern int proc_pid(struct proc *);
/* NM-R33 c7: per-process on-core ticks. [i][0]=pid (0 free) [1..2]=name [3..5]=ticks small/mid/big
 * [6..8]=ticks with sched_pri>=47 small/mid/big [9]=stints. 128 slots, pid-hashed, 16 probes. */
#ifdef PDX_ON_DEMAND_ACCOUNTING
static uint64_t pdx_account_until;
void pdx_arm_accounting(void);
void pdx_arm_accounting(void)
{
    uint64_t duration = 0;
    nanoseconds_to_absolutetime(15000000000ULL, &duration);
    __atomic_store_n(&pdx_account_until, mach_absolute_time() + duration, __ATOMIC_RELAXED);
}
#endif
volatile uint64_t native_r35_pt[128][10];
volatile uint64_t native_r35_drop;
static inline void
native_r35_pt_note(int pid, const char *n, int cpu, int pri, uint64_t dt)
{
	if (pid <= 0) {
		return;
	}
	const int cl = cpu < 3 ? 0 : (cpu < 7 ? 1 : 2);
	for (int k = 0; k < 16; k++) {
		volatile uint64_t *e = native_r35_pt[(pid + k) & 127];
		uint64_t cur = __atomic_load_n(&e[0], __ATOMIC_RELAXED);
		if (cur == 0) {
			uint64_t z = 0;
			if (__atomic_compare_exchange_n(&e[0], &z, (uint64_t)pid, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
				char nb[16];
				int j = 0;
				for (; j < 15 && n[j]; j++) {
					nb[j] = n[j];
				}
				for (; j < 16; j++) {
					nb[j] = 0;
				}
				uint64_t w0, w1;
				__builtin_memcpy(&w0, nb, 8);
				__builtin_memcpy(&w1, nb + 8, 8);
				e[1] = w0;
				e[2] = w1;
				cur = (uint64_t)pid;
			} else {
				cur = z;
			}
		}
		if (cur == (uint64_t)pid) {
			__atomic_fetch_add(&e[3 + cl], dt, __ATOMIC_RELAXED);
			if (pri >= 47) {
				__atomic_fetch_add(&e[6 + cl], dt, __ATOMIC_RELAXED);
			}
			__atomic_fetch_add(&e[9], 1, __ATOMIC_RELAXED);
			return;
		}
	}
	__atomic_fetch_add(&native_r35_drop, 1, __ATOMIC_RELAXED);
}
/* [class][cpu][0]=mach ticks on core, [1]=stints; class 0=backboardd pri>=50, 1=backboardd other, 2=iconservicesagent */
volatile uint64_t native_r33_rt[3][8][2];
volatile uint64_t native_r33_busy[8];      /* all non-idle threads */
static inline void
native_r33_rt_note(thread_t th, int cpu, uint64_t dt)
{
	if ((unsigned)cpu >= 8) {
		return;
	}
	__atomic_fetch_add(&native_r33_busy[cpu], dt, __ATOMIC_RELAXED);
	task_t t = get_threadtask(th);
	if (t == TASK_NULL || t == kernel_task) {
		return;
	}
	struct proc *p = (struct proc *)get_bsdtask_info(t);
	if (p == NULL) {
		return;
	}
	const char *n = proc_best_name(p);
	if (n == NULL) {
		return;
	}
	native_r35_pt_note(proc_pid(p), n, cpu, th->sched_pri, dt);
	int cls;
	if (n[0] == 'b' && __builtin_strcmp(n, "backboardd") == 0) {
		cls = (th->sched_pri >= 50) ? 0 : 1;
	} else if (n[0] == 'i' && __builtin_strncmp(n, "iconservicesagen", 16) == 0) {
		cls = 2;
	} else {
		return;
	}
	__atomic_fetch_add(&native_r33_rt[cls][cpu][0], dt, __ATOMIC_RELAXED);
	__atomic_fetch_add(&native_r33_rt[cls][cpu][1], 1, __ATOMIC_RELAXED);
}
'''
    sched_full = sched_full.replace(r33_inc, r33_inc + r33_helper, 1)
    # NM-R33 c4: a UI thread (pri>=47) that starts on an E-core while a P/X3 core is idle gets
    # AST_PREEMPT; on its next return to user thread_select's avoid_processor path moves it.
    r34_anchor = '\tassert(self == current_thread_volatile());\n\tassert(thread != self);\n'
    assert sched_full.count(r34_anchor) == 1, 'Unexpected thread_dispatch prologue'
    sched_full = sched_full.replace(r34_anchor, r34_anchor + r'''
	/* NM-R33 c4 */
	if (self->sched_pri >= 47 && self->sched_pri < BASEPRI_RTQUEUES && !self->bound_processor &&
	    get_threadtask(self) != kernel_task && processor->cpu_id < 8) {
		processor_set_t r34_pset = processor->processor_set;
		uint32_t r34_c = (uint32_t)processor->cpu_id;
		__atomic_fetch_add(&native_r34_mig[r34_c < 3 ? 0 : (r34_c == 7 ? 5 : 4)], 1, __ATOMIC_RELAXED);
		if (r34_c < 3) {
			if (!((r34_pset->recommended_bitmask & ~r34_pset->perfcontrol_cpu_migration_bitmask) & 0x80ULL)) {
				__atomic_fetch_add(&native_r34_mig[2], 1, __ATOMIC_RELAXED);
			}
			if (r34_pset->cpu_state_map[PROCESSOR_IDLE] & 0x80ULL) {
				__atomic_fetch_add(&native_r34_mig[3], 1, __ATOMIC_RELAXED);
			}
			if (native_r34_enable && pdx_idle_performance_cpus(r34_pset, self)) {
				__atomic_fetch_add(&native_r34_mig[1], 1, __ATOMIC_RELAXED);
				ast_on(AST_PREEMPT);
			}
		}
	}
''', 1)
    r34_decl = '\nvolatile uint64_t native_r33_busy[8];      /* all non-idle threads */\n'
    assert sched_full.count(r34_decl) == 1
    sched_full = sched_full.replace(r34_decl, r34_decl +
        '/* c4: [0] UI start on E, [1] preempted toward idle P/X3, [2] c7 not recommended, [3] c7 idle, [4] start on c3-6, [5] start on c7 */\n'
        'volatile uint64_t native_r34_mig[6];\nvolatile uint32_t native_r34_enable = 0;   /* c5: c4 preempt-migration judged harmful */\n', 1)
    r33_hook = '\t\t\tthread->computation_metered += (processor->last_dispatch - thread->computation_epoch);\n'
    assert sched_full.count(r33_hook) == 1, 'Unexpected thread_dispatch metering line'
    sched_full = sched_full.replace(r33_hook, r33_hook +
        '#ifdef PDX_ON_DEMAND_ACCOUNTING\n'
        '\t\t\tif (__improbable(processor->last_dispatch < __atomic_load_n(&pdx_account_until, __ATOMIC_RELAXED)))\n'
        '#endif\n'
        '\t\t\tnative_r33_rt_note(thread, processor->cpu_id, processor->last_dispatch - thread->computation_epoch);\n', 1)
    # NM-R58 c1: backboardd UI threads (47 <= sched_pri < RT) hard-pinned to P cores c3-c7 via a
    # per-wakeup bound_processor (bound runq: no A510 can steal it; SCHED_PREEMPT -> immediate IPI).
    r58_block = r'''
/* NM-R58: runtime mask native_r58_bbd_en (boot 0): bit0 pin bbd pri>=47 threads to P cores, bit1 force
 * SCHED_PREEMPT when the chosen P core runs a lower current_pri. Each thread_setrun re-picks the P core:
 * idle P (last P, else c7, else c6..c3) > running P with lowest current_pri (tie: last) > none (unbind).
 * Clutch run-bucket counts follow the eligibility change (thread is TH_RUN and off any runq here).
 * native_r58: [0] bind idle P  [1] bind P below thread pri  [2] bind P all >= pri (waits)  [3] unbind
 *             [4] no P core usable  [5] bbd UI start on E  [6] bbd UI start on P  [7] bbd pid
 *             [8] re-bind same P  [9] preempt forced */
volatile uint32_t native_r58_bbd_en = 3;
volatile uint64_t native_r58[10];
static task_t native_r58_task = TASK_NULL;
/* NM-R60 c1: same pinning for SpringBoard. native_r60_sb_en (boot 3 since NM-R61 c2): bit0 pin SB pri>=47 threads, bit1 force
 * preempt, bit2 only the R59 S thread (SB->bbd committing thread). native_r60[] layout = native_r58[]. */
volatile uint32_t native_r60_sb_en = 3;
volatile uint64_t native_r60[10];
static task_t native_r60_task = TASK_NULL;
extern volatile void *native_r59_sthr;
extern uint32_t sched_clutch_thread_run_bucket_incr(thread_t, sched_bucket_t);
extern uint32_t sched_clutch_thread_run_bucket_decr(thread_t, sched_bucket_t);

static bool
pdx_r58_is_bbd(thread_t thread)
{
	task_t t = get_threadtask(thread);
	if (t == kernel_task) {
		return false;
	}
	struct proc *p = (struct proc *)get_bsdtask_info(t);
	if (p == NULL) {
		return false;
	}
	if (t == native_r58_task && (uint64_t)proc_pid(p) == native_r58[7]) {
		return true;
	}
	const char *n = proc_best_name(p);
	if (n == NULL || n[0] != 'b' || __builtin_strcmp(n, "backboardd") != 0) {
		return false;
	}
	native_r58[7] = (uint64_t)proc_pid(p);
	native_r58_task = t;
	return true;
}

static processor_t
pdx_r58_pick(thread_t thread, int *kind)
{
	processor_t x3 = processor_array[7];
	if (x3 == PROCESSOR_NULL) {
		return PROCESSOR_NULL;
	}
	processor_set_t pset = x3->processor_set;
	uint64_t avail = pset->recommended_bitmask & ~pset->perfcontrol_cpu_migration_bitmask & 0xf8ULL;
	processor_t last = thread->last_processor;
	if (last != PROCESSOR_NULL && (last->cpu_id < 3 || last->cpu_id >= 8 || last->processor_set != pset)) {
		last = PROCESSOR_NULL;
	}
	uint64_t idle = pset->cpu_state_map[PROCESSOR_IDLE] & avail;
	if (idle) {
		*kind = 0;
		if (last != PROCESSOR_NULL && (idle & (1ULL << last->cpu_id))) {
			return last;
		}
		return processor_array[63 - __builtin_clzll(idle)];
	}
	uint64_t run = (pset->cpu_state_map[PROCESSOR_RUNNING] | pset->cpu_state_map[PROCESSOR_DISPATCHING]) & avail;
	processor_t best = PROCESSOR_NULL;
	int best_pri = 1 << 20;
	while (run) {
		int c = 63 - __builtin_clzll(run);
		run &= ~(1ULL << c);
		processor_t p = processor_array[c];
		if (p == PROCESSOR_NULL || p->processor_set != pset) {
			continue;
		}
		int cp = p->current_pri;
		if (cp < best_pri || (cp == best_pri && p == last)) {
			best_pri = cp;
			best = p;
		}
	}
	if (best != PROCESSOR_NULL) {
		*kind = (best_pri < thread->sched_pri) ? 1 : 2;
	}
	return best;
}

static bool
pdx_r60_is_sb(thread_t thread)
{
	task_t t = get_threadtask(thread);
	if (t == kernel_task || t == native_r58_task) {
		return false;
	}
	struct proc *p = (struct proc *)get_bsdtask_info(t);
	if (p == NULL) {
		return false;
	}
	if (t == native_r60_task && (uint64_t)proc_pid(p) == native_r60[7]) {
		return true;
	}
	const char *n = proc_best_name(p);
	if (n == NULL || n[0] != 'S' || __builtin_strcmp(n, "SpringBoard") != 0) {
		return false;
	}
	native_r60[7] = (uint64_t)proc_pid(p);
	native_r60_task = t;
	return true;
}

/* Called from thread_setrun with the thread locked, TH_RUN and off every runq. */
static void
pdx_r58_setrun(thread_t thread, sched_options_t *options)
{
	processor_t cur = thread->bound_processor;
	bool uip = thread->sched_pri >= 47 && thread->sched_pri < BASEPRI_RTQUEUES;
	if (cur == PROCESSOR_NULL && !(uip && ((native_r58_bbd_en | native_r60_sb_en) & 1))) {
		if (uip && native_r58_task == TASK_NULL) {
			(void)pdx_r58_is_bbd(thread); /* one-time detection so en=0 still meters E/P starts */
		} else if (uip && native_r60_task == TASK_NULL) {
			(void)pdx_r60_is_sb(thread);
		}
		return;
	}
	if (cur != PROCESSOR_NULL && (cur->cpu_id < 3 || cur->cpu_id >= 8)) {
		return;
	}
	uint32_t en;
	volatile uint64_t *ctr;
	if (pdx_r58_is_bbd(thread)) {
		en = native_r58_bbd_en;
		ctr = native_r58;
	} else if (pdx_r60_is_sb(thread)) {
		en = native_r60_sb_en;
		ctr = native_r60;
		if ((en & 4) && (volatile void *)thread != native_r59_sthr) {
			en = 0;
		}
	} else {
		return;
	}
	bool want = (en & 1) && uip;
	int kind = 4;
	processor_t p = want ? pdx_r58_pick(thread, &kind) : PROCESSOR_NULL;
	if (p == PROCESSOR_NULL) {
		if (cur != PROCESSOR_NULL) {
			thread->bound_processor = PROCESSOR_NULL;
			sched_clutch_thread_run_bucket_incr(thread, thread->th_sched_bucket);
			__atomic_fetch_add(&ctr[3], 1, __ATOMIC_RELAXED);
		}
		if (want) {
			__atomic_fetch_add(&ctr[4], 1, __ATOMIC_RELAXED);
		}
		return;
	}
	if (cur == PROCESSOR_NULL) {
		sched_clutch_thread_run_bucket_decr(thread, thread->th_sched_bucket);
	} else if (cur == p) {
		__atomic_fetch_add(&ctr[8], 1, __ATOMIC_RELAXED);
	}
	thread->bound_processor = p;
	__atomic_fetch_add(&ctr[kind], 1, __ATOMIC_RELAXED);
	if (kind == 1 && (en & 2) && !(*options & SCHED_PREEMPT)) {
		*options |= SCHED_PREEMPT;
		__atomic_fetch_add(&ctr[9], 1, __ATOMIC_RELAXED);
	}
}

'''
    # NM-R59 c1/c2 (observe-only): per-frame scheduler state of the compositor's submitting thread R
    # and (c2) of SpringBoard's committing thread S (elected from SB->backboardd mach sends).
    r59_block = r'''
/* NM-R59 c1/c2, observe-only: the GPU kext calls pdx_r59_note_submit() on every own-thread compositor submit
 * (that thread becomes R); ipc_kmsg_send calls pdx_r59_sb_send() for every SpringBoard -> backboardd message
 * (the thread sending complex messages becomes S); the display calls pdx_r59_take()/pdx_r59_take2() at every
 * frame validation (copy + clear).
 * k (abs ticks until take): [0] on-CPU [1] on-CPU on c0-2 [2] runq wait [3] blocked
 * [4] blocks [5] longest block [6] longest block: block_hint | waker class<<8 | handoff<<11 | waker pid<<12
 * [7] longest runq wait [8..11] blocked time ended by irq / kernel thread / same-task thread / other task
 * [12] longest block wait_event [13] wakeups by other task
 * R: [14] R task faults [15] R changes.  S: [14] S changes [15] S thread id.
 * ipc: [0] SB->bbd sends [1] by S [2] complex [3] first send [4] last send [5] max size | msgh_id<<32
 * [6] first send by S [7] last complex msgh_id by S */
struct pdx_r59_trk {
	thread_t owner;
	uint64_t on_at, blk_at, rq_at, ev, wq;
	uint32_t hint, wqt, pend;
	unsigned chg;
	volatile uint64_t *k;
};
volatile void *native_r59_rthr = NULL;
volatile void *native_r59_sthr = NULL;
volatile uint64_t native_r59_k[16];
volatile uint64_t native_r59_sk[16];
volatile uint64_t native_r59_ipc[8];
static struct pdx_r59_trk r59_r = { .chg = 15, .k = native_r59_k };
static struct pdx_r59_trk r59_s = { .chg = 14, .k = native_r59_sk };
static task_t r59_ftask = TASK_NULL;
static uint64_t r59_faults0;
static task_t r59_sb_task = TASK_NULL, r59_nsb_task = TASK_NULL;
static thread_t r59_cand = THREAD_NULL;
static uint32_t r59_cand_n;

static void
pdx_r59_sync(struct pdx_r59_trk *t, thread_t th)
{
	if (t->owner != th) {
		t->owner = th;
		t->on_at = t->blk_at = t->rq_at = 0;
		t->k[t->chg] += 1;
	}
}

#ifndef PDX_ON_DEMAND_ACCOUNTING
/* NM-R60 c2, observe-only: S blocks of >= native_r60_bl_en us are logged when woken (waker context) and completed
 * when S next runs (S user stack).  rec: [0] block abs [1] wake abs [2] run abs [3] wait_event [4] waitq
 * [5] hint | cls<<8 | handoff<<11 | irq<<12 | wqtype<<16 | cpu<<24 | nkbt<<32 | nubt<<40 | waker pid<<48
 * [6] waker tid [7] waker's last ipc_kmsg_send on this cpu: msgh_id | min(age us, 2^32-1)<<32
 * [8..19] waker kernel backtrace (unslid) [20..39] S user pc, lr, fp chain at run.
 * cnt: [0] S wakes >= threshold [1] logged [2] dropped (full) [3] completed with user stack */
#define R60_BL_N 2048u
#define R60_BL_D 40u
volatile uint32_t native_r60_bl_en;
volatile uint32_t native_r60_bl_n;
volatile uint64_t native_r60_bl_cnt[4];
volatile uint64_t native_r60_bl[R60_BL_N][R60_BL_D];
volatile uint64_t native_r60_snd[8][2];
extern unsigned native_r60_uwalk(thread_t th, uint64_t *out, unsigned max);
extern volatile uint32_t native_r61_pw, native_r61_budget, native_r61_wix;

void pdx_r60_note_send(uint32_t id);
void
pdx_r60_note_send(uint32_t id)
{
	if (__probable(!native_r60_bl_en)) {
		return;
	}
	unsigned c = (unsigned)cpu_number() & 7u;
	native_r60_snd[c][1] = id;
	native_r60_snd[c][0] = mach_absolute_time();
}

static void
pdx_r60_log_wake(struct pdx_r59_trk *t, thread_t waker, uint64_t cls, uint64_t handoff, uint64_t pid, uint64_t now)
{
	uint32_t en = native_r60_bl_en;
	uint64_t d = now - t->blk_at, ns = 0;
	absolutetime_to_nanoseconds(d, &ns);
	if (ns / 1000 < en) {
		return;
	}
	native_r60_bl_cnt[0] += 1;
	uint32_t n = __atomic_fetch_add(&native_r60_bl_n, 1u, __ATOMIC_RELAXED);
	if (n >= R60_BL_N) {
		native_r60_bl_cnt[2] += 1;
		return;
	}
	volatile uint64_t *r = native_r60_bl[n];
	unsigned cpu = (unsigned)cpu_number();
	uint64_t irq = ml_at_interrupt_context() ? 1 : 0;
	unsigned nk = 0;
	r[0] = t->blk_at;
	r[1] = now;
	r[2] = 0;
	r[3] = t->ev;
	r[4] = t->wq;
	r[6] = (waker != THREAD_NULL) ? thread_tid(waker) : 0;
	r[7] = 0;
	if (!handoff) {
		uintptr_t bt[12];
		nk = backtrace(bt, 12, NULL, NULL);
		for (unsigned i = 0; i < 12; i++) {
			r[8 + i] = (i < nk) ? (uint64_t)VM_KERNEL_UNSLIDE(bt[i]) : 0;
		}
		uint64_t st = native_r60_snd[cpu & 7u][0];
		if (st && st <= now) {
			uint64_t age = 0;
			absolutetime_to_nanoseconds(now - st, &age);
			age /= 1000;
			r[7] = native_r60_snd[cpu & 7u][1] | ((age > 0xffffffffULL ? 0xffffffffULL : age) << 32);
		}
	} else {
		for (unsigned i = 0; i < 12; i++) {
			r[8 + i] = 0;
		}
	}
	r[20] = 0;
	r[5] = (t->hint & 0xffULL) | (cls << 8) | (handoff << 11) | (irq << 12) | ((uint64_t)(t->wqt & 0xff) << 16) |
	    ((uint64_t)(cpu & 0xff) << 24) | ((uint64_t)nk << 32) | ((pid & 0xffffULL) << 48);
	t->pend = n + 1;
	native_r60_bl_cnt[1] += 1;
}

static void
pdx_r60_log_run(struct pdx_r59_trk *t, thread_t self, uint64_t now)
{
	uint32_t n = t->pend - 1;
	t->pend = 0;
	if (n >= R60_BL_N) {
		return;
	}
	volatile uint64_t *r = native_r60_bl[n];
	uint64_t u[R60_BL_D - 20];
	unsigned nu = native_r60_uwalk(self, u, R60_BL_D - 20);
	for (unsigned i = 0; i < R60_BL_D - 20; i++) {
		r[20 + i] = (i < nu) ? u[i] : 0;
	}
	r[2] = now;
	r[5] |= (uint64_t)(nu & 0xff) << 40;
	if (nu) {
		native_r60_bl_cnt[3] += 1;
	}
	native_r61_wix = n + 1;    /* NM-R61 c1 */
	native_r61_pw = native_r61_budget;
}
#endif

static void
pdx_r59_wake(struct pdx_r59_trk *t, thread_t th, thread_t waker, uint64_t handoff, uint64_t now)
{
	uint64_t d = now - t->blk_at;
	uint64_t cls = 0, pid = 0;
	t->blk_at = 0;
	if (handoff || !ml_at_interrupt_context()) {
		task_t wt = (waker != THREAD_NULL) ? get_threadtask(waker) : kernel_task;
		cls = (wt == kernel_task) ? 1 : (wt == get_threadtask(th)) ? 2 : 3;
		if (wt != kernel_task) {
			struct proc *p = (struct proc *)get_bsdtask_info(wt);
			if (p != NULL) {
				pid = (uint64_t)proc_pid(p);
			}
		}
	}
#ifndef PDX_ON_DEMAND_ACCOUNTING
	if (native_r60_bl_en && t->k == native_r59_sk) {
		t->blk_at = now - d;
		pdx_r60_log_wake(t, waker, cls, handoff, pid, now);
		t->blk_at = 0;
	}
#endif
	t->k[3] += d;
	t->k[4] += 1;
	t->k[8 + cls] += d;
	if (cls == 3) {
		t->k[13] += 1;
	}
	if (d > t->k[5]) {
		t->k[5] = d;
		t->k[6] = (t->hint & 0xffULL) | (cls << 8) | (handoff << 11) | ((pid & 0xfffffULL) << 12);
		t->k[12] = t->ev;
	}
}

static void
pdx_r59_setrun1(struct pdx_r59_trk *t, thread_t thread)
{
	pdx_r59_sync(t, thread);
	if (!t->blk_at) {
		return;
	}
	uint64_t now = mach_absolute_time();
	pdx_r59_wake(t, thread, current_thread(), 0, now);
	t->rq_at = now;
}

/* thread_setrun, thread locked: a blocked R/S made runnable (waker = current context). */
static void
pdx_r59_setrun(thread_t thread)
{
	if (thread == THREAD_NULL) {
		return;
	}
	if (thread == (thread_t)native_r59_rthr) {
		pdx_r59_setrun1(&r59_r, thread);
	} else if (thread == (thread_t)native_r59_sthr) {
		pdx_r59_setrun1(&r59_s, thread);
	}
}

static void
pdx_r59_disp1(struct pdx_r59_trk *t, thread_t r, thread_t old, thread_t self, processor_t processor)
{
	pdx_r59_sync(t, r);
	uint64_t now = mach_absolute_time();
	if (old == r) {
		if (t->on_at) {
			uint64_t d = now - t->on_at;
			t->k[0] += d;
			if (processor->cpu_id < 3) {
				t->k[1] += d;
			}
		}
		t->on_at = 0;
		if (old->state & TH_WAIT) {
			t->blk_at = now;
			t->hint = (uint32_t)old->block_hint;
			t->ev = (uint64_t)old->wait_event;
			t->wq = (uint64_t)(uintptr_t)old->waitq.wq_q;
			t->wqt = waitq_is_null(old->waitq) ? 0xffu : (uint32_t)waitq_type(old->waitq);
		} else {
			t->rq_at = now;
		}
	}
	if (self == r) {
		if (t->blk_at) {
			pdx_r59_wake(t, r, old, 1, now);    /* direct handoff: no thread_setrun */
		} else if (t->rq_at) {
			uint64_t d = now - t->rq_at;
			t->k[2] += d;
			if (d > t->k[7]) {
				t->k[7] = d;
			}
		}
		t->rq_at = 0;
		t->on_at = now;
#ifndef PDX_ON_DEMAND_ACCOUNTING
		if (t->pend) {
			pdx_r60_log_run(t, self, now);
		}
#endif
	}
}

/* thread_dispatch entry: old = switched out, self = starting. */
static void
pdx_r59_dispatch(thread_t old, thread_t self, processor_t processor)
{
	thread_t r = (thread_t)native_r59_rthr;
	if (r != THREAD_NULL && (old == r || self == r)) {
		pdx_r59_disp1(&r59_r, r, old, self, processor);
	}
	thread_t s = (thread_t)native_r59_sthr;
	if (s != THREAD_NULL && s != r && (old == s || self == s)) {
		pdx_r59_disp1(&r59_s, s, old, self, processor);
	}
}

void pdx_r59_note_submit(void);
void
pdx_r59_note_submit(void)
{
	thread_t self = current_thread();
	native_r59_rthr = self;
	pdx_r59_sync(&r59_r, self);
	uint64_t now = mach_absolute_time();
	if (r59_r.on_at) {
		uint64_t d = now - r59_r.on_at;
		native_r59_k[0] += d;
		if (cpu_number() < 3) {
			native_r59_k[1] += d;
		}
	}
	r59_r.on_at = now;
	task_t t = current_task();
	uint64_t f = counter_load(&t->faults);
	if (t == r59_ftask && f >= r59_faults0) {
		native_r59_k[14] += f - r59_faults0;
	}
	r59_ftask = t;
	r59_faults0 = f;
}

/* ipc_kmsg_send (destination port locked): is the sender SpringBoard?  Name lookup cached per task. */
bool pdx_r59_from_sb(void);
bool
pdx_r59_from_sb(void)
{
	task_t t = current_task();
	if (t == r59_sb_task) {
		return true;
	}
	if (t == r59_nsb_task || t == kernel_task || native_r58_task == TASK_NULL) {
		return false;
	}
	struct proc *p = (struct proc *)get_bsdtask_info(t);
	const char *n = (p != NULL) ? proc_best_name(p) : NULL;
	if (n != NULL && n[0] == 'S' && __builtin_strcmp(n, "SpringBoard") == 0) {
		r59_sb_task = t;
		return true;
	}
	r59_nsb_task = t;
	return false;
}

void pdx_r59_sb_send(task_t dst, uint32_t id, uint32_t bits, uint32_t size);
void
pdx_r59_sb_send(task_t dst, uint32_t id, uint32_t bits, uint32_t size)
{
	if (dst == TASK_NULL || dst != native_r58_task) {
		return;
	}
	thread_t self = current_thread();
	uint64_t now = mach_absolute_time();
	bool cx = (bits & 0x80000000U) != 0;
	native_r59_ipc[0] += 1;
	if (cx) {
		native_r59_ipc[2] += 1;
	}
	if (!native_r59_ipc[3]) {
		native_r59_ipc[3] = now;
	}
	native_r59_ipc[4] = now;
	if ((uint64_t)size >= (native_r59_ipc[5] & 0xffffffffULL)) {
		native_r59_ipc[5] = (uint64_t)size | ((uint64_t)id << 32);
	}
	if (cx) {
		/* S election: first complex sender, then any thread sending 8 complex messages in a row without S. */
		if (self == (thread_t)native_r59_sthr) {
			r59_cand_n = 0;
		} else if (native_r59_sthr == NULL || (self == r59_cand && ++r59_cand_n >= 8)) {
			native_r59_sthr = self;
			native_r59_sk[15] = thread_tid(self);
			r59_cand = THREAD_NULL;
			r59_cand_n = 0;
		} else if (self != r59_cand) {
			r59_cand = self;
			r59_cand_n = 1;
		}
	}
	if (self == (thread_t)native_r59_sthr) {
		pdx_r59_sync(&r59_s, self);
		native_r59_ipc[1] += 1;
		if (!native_r59_ipc[6]) {
			native_r59_ipc[6] = now;
		}
		if (cx) {
			native_r59_ipc[7] = id;
		}
	}
}

static uint64_t
pdx_r59_us(uint64_t v)
{
	uint64_t ns = 0;
	absolutetime_to_nanoseconds(v, &ns);
	return ns / 1000;
}

static void
pdx_r59_take_k(volatile uint64_t *k, volatile uint64_t *dst, int keep)
{
	for (int j = 0; j < 16; j++) {
		uint64_t v = (j == keep) ? k[j] : __atomic_exchange_n(&k[j], 0, __ATOMIC_RELAXED);
		if (j <= 3 || j == 5 || j == 7 || (j >= 8 && j <= 11)) {
			v = pdx_r59_us(v);
		}
		dst[j] = v;
	}
}

void pdx_r59_take(volatile uint64_t *dst);
void
pdx_r59_take(volatile uint64_t *dst)
{
	pdx_r59_take_k(native_r59_k, dst, -1);
}

/* dst[0..15] S k (S tid kept), dst[16..23] ipc (times in us). */
void pdx_r59_take2(volatile uint64_t *dst);
void
pdx_r59_take2(volatile uint64_t *dst)
{
	pdx_r59_take_k(native_r59_sk, dst, 15);
	for (int j = 0; j < 8; j++) {
		uint64_t v = __atomic_exchange_n(&native_r59_ipc[j], 0, __ATOMIC_RELAXED);
		if (v && (j == 3 || j == 4 || j == 6)) {
			v = pdx_r59_us(v);
		}
		dst[16 + j] = v;
	}
}

'''
    r58_sel = 'static thread_t\nthread_select('
    assert sched_full.count(r58_sel) == 1, 'R58: thread_select decl'
    sched_full = sched_full.replace(r58_sel, r58_block + r59_block + r58_sel, 1)
    r58_setrun = ('\tthread->sfi_class = sfi_thread_classify(thread);\n\n'
                  '\tif (thread->bound_processor == PROCESSOR_NULL) {\n\t\t/*\n\t\t * Unbound case.')
    assert sched_full.count(r58_setrun) == 1, 'R58: thread_setrun anchor'
    sched_full = sched_full.replace(r58_setrun, r58_setrun.replace(
        'sfi_thread_classify(thread);\n\n',
        'sfi_thread_classify(thread);\n\n\t/* NM-R59 */\n\tpdx_r59_setrun(thread);\n\t/* NM-R58 */\n\tpdx_r58_setrun(thread, &options);\n\n', 1), 1)
    r58_disp = '\t/* NM-R33 c4 */\n'
    assert sched_full.count(r58_disp) == 1, 'R58: thread_dispatch anchor'
    sched_full = sched_full.replace(r58_disp, r'''	/* NM-R59 c1 */
	pdx_r59_dispatch(thread, self, processor);
	/* NM-R58: where backboardd UI threads start running (task cached by pdx_r58_is_bbd) */
	if (native_r58_task != TASK_NULL && self->sched_pri >= 47 && self->sched_pri < BASEPRI_RTQUEUES &&
	    get_threadtask(self) == native_r58_task && processor->cpu_id < 8) {
		__atomic_fetch_add(&native_r58[processor->cpu_id < 3 ? 5 : 6], 1, __ATOMIC_RELAXED);
	}
	/* NM-R60: same for SpringBoard UI threads */
	if (native_r60_task != TASK_NULL && self->sched_pri >= 47 && self->sched_pri < BASEPRI_RTQUEUES &&
	    get_threadtask(self) == native_r60_task && processor->cpu_id < 8) {
		__atomic_fetch_add(&native_r60[processor->cpu_id < 3 ? 5 : 6], 1, __ATOMIC_RELAXED);
	}
''' + r58_disp, 1)
    if not HOT_DIAG:
        # Keep PT/RT deltas for host benchmarks without accounting normal switches.
        sched_full = "#define PDX_ON_DEMAND_ACCOUNTING 1\n" + sched_full
    else:
        # Keep the original assertion line numbers as well as the original policy.
        sched_full, count = re.subn(
            r'^#if(n?)def PDX_ON_DEMAND_ACCOUNTING\n(.*?)^#endif\n',
            lambda match: match[2] if match[1] else '', sched_full, flags=re.M | re.S)
        if count != 5:
            raise RuntimeError('Unexpected PT/RT scheduler guard layout')
    staged_sched = write_if_changed(src_dir / 'sched_prim.c', sched_full)
    updates.append((sched_obj, sched_record, staged_sched, {}, [], []))
    # NM-R59 c2 (observe-only): every SpringBoard -> backboardd mach send feeds pdx_r59_sb_send (S election + per-frame counts).
    kmsg_obj = XNU_OBJ / 'osfmk/DEVELOPMENT/ipc_kmsg.o'
    kmsg_record = Path(str(kmsg_obj) + '.json')
    kmsg_text = copy_norm(Path(load_obj_record(kmsg_record)['file']), 'ipc_kmsg.orig.c').read_text()
    kmsg_text = replace_once(
        kmsg_text,
        '#include <ipc/ipc_service_port.h>\n',
        '#include <ipc/ipc_service_port.h>\n\n/* NM-R59 c2 */\nextern bool pdx_r59_from_sb(void);\n'
        'extern void pdx_r59_sb_send(task_t dst, uint32_t id, uint32_t bits, uint32_t size);\n'
        'extern void pdx_r60_note_send(uint32_t id);\n',
        'R59 ipc_kmsg decl')
    kmsg_text = replace_once(
        kmsg_text,
        '\tport = hdr->msgh_remote_port;\n\tassert(IP_VALID(port));\n\tip_mq_lock(port);\n\n'
        '\t/*\n\t * If the destination has been guarded with a reply context',
        '\tport = hdr->msgh_remote_port;\n\tassert(IP_VALID(port));\n\tip_mq_lock(port);\n'
        '\tpdx_r60_note_send((uint32_t)hdr->msgh_id);    /* NM-R60 c2 */\n\n'
        '\t/* NM-R59 c2 */\n\tif (pdx_r59_from_sb()) {\n\t\ttask_t r59_dst = TASK_NULL;\n'
        '\t\t(void)ipc_port_get_receiver_task_locked(port, &r59_dst);\n'
        '\t\tpdx_r59_sb_send(r59_dst, (uint32_t)hdr->msgh_id, (uint32_t)hdr->msgh_bits, (uint32_t)hdr->msgh_size);\n\t}\n\n'
        '\t/*\n\t * If the destination has been guarded with a reply context',
        'R59 ipc_kmsg_send hook')
    if not HOT_DIAG:
        # FRX and R60 still need the SpringBoard sender election. Do name lookup
        # before taking the port lock. Receiver access must stay under that lock.
        kmsg_text = replace_once(kmsg_text,
            '\tip_mq_lock(port);\n\tpdx_r60_note_send((uint32_t)hdr->msgh_id);    /* NM-R60 c2 */',
            '\tbool pdx_sb_sender = pdx_r59_from_sb();\n\tip_mq_lock(port);', 'R59 sender before lock')
        kmsg_text = replace_once(kmsg_text, 'if (pdx_r59_from_sb()) {', 'if (pdx_sb_sender) {', 'R59 locked receiver')
    staged_kmsg = write_if_changed(src_dir / 'stage3_ipc_kmsg.c', kmsg_text)
    updates.append((kmsg_obj, kmsg_record, staged_kmsg, {}, [], []))
    from c41_stack import stack_units
    stack_units(updates, XNU_OBJ, src_dir, assert_data_dir, load_obj_record, write_if_changed)
    # AF + pulse: use the same -Oz record replay for DEVELOPMENT tests only.
    for group, names in (
        ('osfmk', ('vfp_state_test.o', 'test_thread_call.o', 'ptrauth_data_tests.o')),
        ('iokit', ('TestIOMemoryDescriptor.cpo', 'TestIODataQueues.cpo',
                   'TestIOUserClient2022Entitlements.cpo', 'TestIOConnectMapMemoryPortLeak45265408.cpo')),
    ):
        for name in names:
            obj = XNU_OBJ / group / 'DEVELOPMENT' / name
            record = Path(str(obj) + '.json')
            updates.append((obj, record, Path(load_obj_record(record)['file']), {},
                            ['-Oz'], ['-I', str(assert_data_dir)]))
    vm_dir=TREE/'.cache/xnu-work/osfmk/vm'
    for unit, transform in ([('vm_pageout',freezer.page),('vm_compressor_backing_store',freezer.backing)] if freeze=='1' else []):
        orig=XNU_OBJ/'osfmk/DEVELOPMENT'/(unit+'.o')
        generated=write_if_changed(src_dir/(unit+'.c'),transform((vm_dir/(unit+'.c')).read_text()))
        updates.append((orig,Path(str(orig)+'.json'),generated,{},[],[]))
    for orig_o, json_path, new_src, defs, extra, prepend in updates:
        if freeze=='1' and orig_o.name=='vm_compressor.o':
            new_src=write_if_changed(src_dir/'vm_compressor.c',freezer.compressor(new_src.read_text()))
        if freeze=='1' and orig_o.name in ('vm_compressor.o','vm_compressor_backing_store.o','vm_pageout.o','kern_exec.o'):
            extra=[*extra,'-mgeneral-regs-only','-fstack-usage']
        if freeze=='1' and orig_o.name=='kern_exec.o':
            extra+=['-DPDX_DASD_GUARD_READY='+os.environ.get('PDX_DASD_GUARD_READY','0')]
        if orig_o.name in ('vm_map_lock.o', 'kern_exec.o') and '-mgeneral-regs-only' not in extra:
            extra = [*extra, '-mgeneral-regs-only', '-fstack-usage']
        if orig_o.name in ('vfs_syscalls.o','kern_shutdown.o'):
            extra=[*extra,'-fstack-usage']
        rec = load_obj_record(json_path)
        new_o = out / 'obj' / orig_o.name
        stamp_p = new_o.with_suffix('.stamp.json')
        stamp_val = json.dumps({'tree': str(TREE), 'is_16k': IS_16K, 'defs': defs, 'extra': extra, 'prepend': prepend, 'owner_hdr': owner_hdr_text, 'block_abi': BLOCK_DESC_FLAGS}, sort_keys=True)
        if orig_o.name == 'vm_map_lock.o':
            stamp_val = json.dumps(dict(json.loads(stamp_val), vm_test_sha256=hashlib.sha256(tests.encode()).hexdigest()), sort_keys=True)
        if (new_o.is_file() and stamp_p.is_file() and stamp_p.read_text() == stamp_val and
                new_o.stat().st_mtime >= new_src.stat().st_mtime):
            obj_replacements[str(orig_o)] = str(new_o)
            print(f'  cached {new_o.name}', flush=True)
            continue
        orig_dir = Path(rec['file']).parent
        cmd = build_cmd_from_record(rec, new_src, new_o, ['-I', str(orig_dir)], defs, [*extra, '-Wno-shadow-header'], prepend)
        run_cmd(cmd, Path(rec['directory']), out / 'logs' / f'compile-{orig_o.stem}.log')
        stamp_p.write_text(stamp_val)
        obj_replacements[str(orig_o)] = str(new_o)
        print(f'  recompiled {new_o.name}', flush=True)

    # 5b. Recompile remaining stock XNU Block runtime/producer/consumer objects with D27 Block descriptor PAC ABI
    orig_files = (XNU_OBJ / 'link.filelist').read_text().splitlines()
    from pdxhap.assets import prepare
    hap_flags = prepare(out / 'headers/pdxhap')
    # Standalone PDX234 hap unit. Replay C49's arm64e C++ record.
    hap_rec = load_obj_record(XNU_OBJ / 'iokit/DEVELOPMENT/IOPlatformExpert.cpo.json')
    ios=os.getenv('PDX_HAP_IOS_BRIDGE','0')
    if ios not in ('0','1'): raise ValueError('PDX_HAP_IOS_BRIDGE')
    if ios=='1':
        from pdxhap.build_ios import build as build_ios
        orig_files.extend(build_ios(Path(__file__).resolve().parent,out,KERNELCACHE,hap_rec,
            load_obj_record(XNU_OBJ/'bsd/DEVELOPMENT/kern_exec.o.json'),build_cmd_from_record,run_cmd))
        hap_flags.append('-DPDX_HAP_IOS_BRIDGE=1')
    hap_obj = out / 'obj/pdx_hap.o'
    hap_cmd = build_cmd_from_record(hap_rec, Path(__file__).resolve().parent / 'pdxhap/Boot.cpp',
        hap_obj, [], {}, ['-fstack-usage', '-mgeneral-regs-only', '-Wno-unused-parameter', *hap_flags])
    run_cmd(hap_cmd, Path(hap_rec['directory']), out / 'logs/pdx_hap.log')
    orig_files.append(str(hap_obj))
    block_markers = ('_NSConcrete', 'Block_copy', 'Block_release', 'Block_size', 'block_descriptor', 'block_literal', '_Block_')
    block_src_markers = ('Block_private.h', 'Block_layout', 'Block.h')
    llvm_nm = '/opt/unixnu-linux/llvm/bin/llvm-nm'
    block_targets = []
    for idx in range(0, len(orig_files), 150):
        batch = [p for p in orig_files[idx:idx + 150] if p not in obj_replacements]
        if not batch:
            continue
        nm_out = subprocess.check_output([llvm_nm, '-A', *batch], text=True, stderr=subprocess.DEVNULL)
        nm_hit_set = set()
        for line in nm_out.splitlines():
            if any(m in line for m in block_markers):
                nm_hit_set.add(line.split(':', 1)[0])
        for p in batch:
            jp = Path(p + '.json')
            if not jp.is_file():
                continue
            hit = p in nm_hit_set
            if not hit:
                src_p = Path(load_obj_record(jp)['file'])
                if src_p.is_file():
                    src_txt = src_p.read_text(errors='ignore')
                    hit = any(m in src_txt for m in block_src_markers)
            if hit:
                block_targets.append((Path(p), jp))

    block_extra = [*BLOCK_DESC_FLAGS, '-Wno-shadow-header', '-Wno-missing-designated-field-initializers', '-Wno-unused-but-set-global']
    def _compile_block_obj(item):
        orig_o, json_path = item
        rec = load_obj_record(json_path)
        src_p = Path(rec['file'])
        rel = orig_o.relative_to(XNU_OBJ)
        new_o = out / 'obj' / 'block-abi' / rel
        new_o.parent.mkdir(parents=True, exist_ok=True)
        stamp_p = new_o.with_suffix('.stamp.json')
        stamp_val = json.dumps({'tree': str(TREE), 'is_16k': IS_16K, 'src': str(src_p), 'extra': block_extra}, sort_keys=True)
        if (new_o.is_file() and stamp_p.is_file() and stamp_p.read_text() == stamp_val and
                new_o.stat().st_mtime >= src_p.stat().st_mtime):
            return str(orig_o), str(new_o), True
        cmd = build_cmd_from_record(rec, src_p, new_o, ['-I', str(src_p.parent)], {}, block_extra)
        tag = str(rel).replace('/', '_')
        run_cmd(cmd, Path(rec['directory']), out / 'logs' / f'compile-block-{tag}.log')
        stamp_p.write_text(stamp_val)
        return str(orig_o), str(new_o), False

    cached_blk = 0
    rebuilt_blk = 0
    with ThreadPoolExecutor(max_workers=min(6, os.cpu_count() or 4)) as pool:
        for orig_k, new_v, was_cached in pool.map(_compile_block_obj, block_targets):
            obj_replacements[orig_k] = new_v
            if was_cached:
                cached_blk += 1
            else:
                rebuilt_blk += 1
    print(f'Block ABI objects ({len(block_targets)} total): rebuilt {rebuilt_blk}, cached {cached_blk}', flush=True)

    if args.compile_only:
        print('Compile-only finished.')
        return

    # 6. Link mach.development.bcm2837.stage3
    new_files = [obj_replacements.get(line, line) for line in orig_files]
    # PDX clock OIDs are a standalone BSD translation unit.
    clock_rec = load_obj_record(XNU_OBJ / 'bsd/DEVELOPMENT/hvg_sysctl.o.json')
    clock_src = Path(__file__).resolve().parent / 'sysfix/PdxMonotonicSysctl.c'
    clock_obj = out / 'obj/PdxMonotonicSysctl.o'
    run_cmd(build_cmd_from_record(clock_rec, clock_src, clock_obj, [], {},
            ['-Wno-shadow-header', '-mgeneral-regs-only', '-fstack-usage']),
            Path(clock_rec['directory']), out / 'logs/compile-PdxMonotonicSysctl.log')
    new_files.append(str(clock_obj))
    # Standalone PDX234 rtc unit. Replay C49's arm64e C++ record.
    rtc_rec = load_obj_record(XNU_OBJ / 'iokit/DEVELOPMENT/IOPlatformExpert.cpo.json')
    rtc_obj = out / 'obj/pdx_rtc.o'
    rtc_cmd = build_cmd_from_record(rtc_rec, Path(__file__).resolve().parent / 'pdxrtc/Boot.cpp',
        rtc_obj, [], {}, ['-fstack-usage', '-mgeneral-regs-only', '-Wno-unused-parameter'])
    run_cmd(rtc_cmd, Path(rtc_rec['directory']), out / 'logs/pdx_rtc.log')
    new_files.append(str(rtc_obj))
    from sysfix import pdx_hotload  # PDX_DEV_HOTLOAD, default 0: does nothing
    pdx_hotload.link(new_files, out, XNU_OBJ, load_obj_record, build_cmd_from_record, run_cmd,
                     load_module('p69_codesign_hot', PDX_PUBLIC / 'ci/platform069/codesign.py').inspect)
    missing_rep = [k for k in obj_replacements if k not in orig_files]
    if missing_rep:
        raise RuntimeError(f'Missing in link.filelist: {missing_rep}')
    # PDX234 C49: keep the no-swap policy in one removable startup unit.
    fp_auto = os.environ.get('PDX_FP_AUTO_LOAD','0')
    if fp_auto not in ('0','1'):
        raise ValueError('PDX_FP_AUTO_LOAD requires 0 or 1')
    fp_dir = Path(__file__).resolve().parent / 'pdxpower'
    if fp_auto == '1' and (fp_dir/'F3Record.h').is_file():
        rd_rec = load_obj_record(XNU_OBJ/'bsd/DEVELOPMENT/kern_exec.o.json')
        rd_obj = out/'obj/F1Read.o'
        run_cmd(build_cmd_from_record(rd_rec,fp_dir/'F1Read.c',rd_obj,[],{},
                ['-Wno-shadow-header','-mgeneral-regs-only','-fstack-usage']),
                Path(rd_rec['directory']),out/'logs/compile-F1Read.log')
        new_files.append(str(rd_obj))
    vm_rec = load_obj_record(XNU_OBJ / 'osfmk/DEVELOPMENT/startup.o.json')
    vm_src = Path(__file__).resolve().parent / 'sysfix/PdxVmPolicy.c'
    vm_obj = out / 'obj/PdxVmPolicy.o'
    run_cmd(build_cmd_from_record(vm_rec, vm_src, vm_obj, [], {},
            ['-Wno-shadow-header', '-mgeneral-regs-only', '-fstack-usage']),
            Path(vm_rec['directory']), out / 'logs/compile-PdxVmPolicy.log')
    new_files.append(str(vm_obj))
    f3_rec=load_obj_record(XNU_OBJ/'bsd/DEVELOPMENT/kern_exec.o.json')
    f3_obj=out/'obj/F3Store.o'
    run_cmd(build_cmd_from_record(f3_rec,Path(__file__).parent/'pdxpower/F3Store.c',f3_obj,[],{},
            ['-Wno-shadow-header','-mgeneral-regs-only','-fstack-usage','-DPDX_F3B_AUTO_SECRET='+os.getenv('PDX_F3B_AUTO_SECRET','0'),
             '-DPDX_F3B_HW_KEYS='+os.getenv('PDX_F3B_HW_KEYS','0'),'-DPDX_F3B='+str(int(os.environ.get('PDX_F3B','0')))]),
            Path(f3_rec['directory']),out/'logs/compile-F3Store.log')
    new_files.append(str(f3_obj))
    stage_filelist = out / 'link.filelist'
    stage_filelist.write_text('\n'.join(new_files) + '\n')

    ldflags = [tok.replace('\x00', '') for tok in shlex.split((XNU_OBJ / '.LDFLAGS').read_text().replace('\x00', ' ').strip()) if tok.replace('\x00', '')]
    archives = [tok for tok in shlex.split((XNU_OBJ / 'mach.development.bcm2837.link/mach.development.bcm2837.linkarchives').read_text().replace('\x00', ' ').strip()) if tok]
    old_armcpu = f'-Wl,-force_load,{TREE}/build/armcpu/libArmCpu.a'
    if old_armcpu not in archives:
        raise RuntimeError(f'Expected {old_armcpu} in linkarchives')
    archives[archives.index(old_armcpu)] = f'-Wl,-force_load,{lib_armcpu}'
    archives.append(f'-Wl,-force_load,{lib_storage}')
    archives.append(f'-Wl,-force_load,{lib_display}')
    archives.append(f'-Wl,-force_load,{lib_gpu}')
    archives.append(f'-Wl,-force_load,{lib_acc}')
    archives.append(f'-Wl,-force_load,{lib_touch}')
    archives.append(f'-Wl,-force_load,{lib_usb}')
    lib_ath12k = out / 'ath12k/libAth12kWifi.a'
    if lib_ath12k.exists():
        archives.append(f'-Wl,-force_load,{lib_ath12k}')
    archives.append('-Wl,-rename_section,__DATA_CONST,__assert,__DATA,__assert')
    if IS_16K:
        # 16K bootstrap_pagetables is 128 KiB (+64 KiB vs 4K), pushing __DATA_CONST+__LASTDATA_CONST
        # past the 24A446 KC __DATA_CONST slot before AppleARMPlatform. Relocating DTrace SDT tables
        # (__sdt + __sdt_cstring, ~78 KiB; sdt.c:601 returns cleanly when NULL) to __DATA restores
        # +33 KiB headroom inside KC __DATA_CONST without touching __PRELINK_TEXT or fileset_layout.
        archives.extend([
            '-Wl,-rename_section,__DATA_CONST,__sdt,__DATA,__sdt',
            '-Wl,-rename_section,__DATA_CONST,__sdt_cstring,__DATA,__sdt_cstring',
        ])

    import plistlib
    import uuid
    import zlib
    launchd_cache_mod = load_module('launchd_cache', PDX_PUBLIC / 'ci/platform069/launchd_cache.py')
    orig_xpc_plist = out / 'launchd.orig.plist'
    orig_xpc_sig = out / 'launchd.orig.plist.sig'
    if not orig_xpc_plist.is_file() or not orig_xpc_sig.is_file():
        raise FileNotFoundError(f'Missing D27 XPC launchd cache or sig: {orig_xpc_plist} / {orig_xpc_sig}')
    xpc_dict = plistlib.loads(orig_xpc_plist.read_bytes())
    for daemon_key in (
        # NM-R66: chronod re-enabled (WidgetKit host: home/Today widgets; PosterBoard also talks to com.apple.chronoservices).
        '/System/Library/LaunchDaemons/com.apple.prngseedd.plist',
        '/System/Library/LaunchDaemons/com.apple.cameracaptured.plist',
        '/System/Library/LaunchDaemons/com.apple.locationd.plist',
        '/System/Library/LaunchDaemons/com.apple.fairplayd.H2.plist',
        '/System/Library/LaunchDaemons/com.apple.filesystems.fskitd.plist',
        '/System/Library/LaunchDaemons/com.apple.pfd.plist',
        '/System/Library/LaunchDaemons/com.apple.watchdogd.plist',
        '/System/Library/LaunchDaemons/com.apple.aonsensed.plist',
        # NM-R50 c17: audiomxd stays enabled (it loads the audio server plug-in of the speaker path); analytics stays off.
        '/System/Library/LaunchDaemons/com.apple.audioanalyticsd.plist',
        '/System/Library/LaunchDaemons/com.apple.rtcreportingd.plist',
        # NM-R66: linkd re-enabled (App Intents registry used by chronod widgets and PosterBoard).
        # NM-R50 c29: airplayd stays enabled. It hosts com.apple.coremedia.endpointmanager.xpc; without it audiomxd's route discovery
        # retried the lookup ~800 times a second and VirtualAudio's default device had no ports (only Null_Device in its aggregate).
        '/System/Library/LaunchDaemons/com.apple.PerfPowerServices.plist',
        '/System/Library/LaunchDaemons/com.apple.PerfPowerServicesExtended.plist',
        '/System/Library/LaunchDaemons/com.apple.duetexpertd.plist',
        '/System/Library/LaunchDaemons/com.apple.softwareupdateservicesd.plist',
        '/System/Library/LaunchDaemons/com.apple.siriinferenced.plist',
        '/System/Library/LaunchDaemons/com.apple.siriknowledged.plist',
        '/System/Library/LaunchDaemons/com.apple.coreduetd.plist',
        '/System/Library/LaunchDaemons/com.apple.biomesyncd.plist',
        '/System/Library/LaunchDaemons/com.apple.photoanalysisd.plist',
        '/System/Library/LaunchDaemons/com.apple.mediaanalysisd.plist',
        '/System/Library/LaunchDaemons/com.apple.mediaanalysisd.service.plist',
        '/System/Library/LaunchDaemons/com.apple.assistant_service.plist',
        '/System/Library/LaunchDaemons/com.apple.assistant_cdmd.plist',
        '/System/Library/LaunchDaemons/com.apple.corespeechd.plist',
        '/System/Library/LaunchDaemons/com.apple.speechmaintenanced.plist',
        '/System/Library/LaunchDaemons/com.apple.speechmodeltrainingd.plist',
    ):
        if CAM_DYLIB and daemon_key.endswith('/com.apple.cameracaptured.plist'):
            continue  # NM-CAM-C1a: cameracaptured hosts the virtual camera
        entry = xpc_dict['LaunchDaemons'][daemon_key]
        entry['DisableAllowed'] = True
        entry['Disabled'] = True
        entry['KeepAlive'] = False
        entry['RunAtLoad'] = False
        entry.pop('Program', None)
        entry['ProgramArguments'] = ['/usr/bin/true']
        entry.pop('MachServices', None)
        entry.pop('PublishesEvents', None)
        entry.pop('LaunchEvents', None)
        entry.pop('StartInterval', None)
    # WidgetKit ControlAction serializes INAppIntent through VoiceShortcuts.
    # Keep the stock server and its original service value (False is valid).
    voice = xpc_dict['LaunchDaemons']['/System/Library/LaunchDaemons/com.apple.siriactionsd.plist']
    voice_key = 'com.apple.siri.VoiceShortcuts.xpc'
    if voice.get('Disabled') or voice_key not in voice['MachServices']:
        raise ValueError('24A446 VoiceShortcuts service unavailable')
    voice['MachServices'] = {voice_key: voice['MachServices'][voice_key]}
    voice['RunAtLoad'] = False
    voice['KeepAlive'] = False
    voice.pop('LaunchEvents', None)
    # Run 87: Keep assistantd on-demand (MachServices intact, RunAtLoad=False, no LaunchEvents)
    # so AFDictationConnection XPC to com.apple.assistant.dictation does not instantly invalidate
    # and trigger the 124 Hz UIKeyboardDictationAvailabilityDidChangeNotification -> updateDockItemsVisibility
    # -> CoreGlyphsPriority.bundle/mic* faccessat storm (100% single-core keyboard lag).
    asst_entry = xpc_dict['LaunchDaemons']['/System/Library/LaunchDaemons/com.apple.assistantd.plist']
    asst_entry['RunAtLoad'] = False
    asst_entry['KeepAlive'] = False
    asst_entry.pop('LaunchEvents', None)
    asst_entry.pop('PublishesEvents', None)
    asst_entry.pop('StartInterval', None)
    # Run 77: Stage org.unixnu.wifi.supplicant LaunchDaemon into XPC launchd cache
    xpc_dict['LaunchDaemons']['/System/Library/LaunchDaemons/org.unixnu.wifi.supplicant.plist'] = {
        'Label': 'org.unixnu.wifi.supplicant',
        'ProgramArguments': [
            '/usr/libexec/unixnu-wpa_supplicant',
            '-Dsheng', '-ien0',
            '-c/private/var/ngpu/etc/wifi/wpa_supplicant.conf',
            '-q', '-s',
        ],
        'RunAtLoad': True,
        'KeepAlive': True,
        'ThrottleInterval': 3,
        'UserName': 'root',
        'Umask': 0o77,
        'ProcessType': 'Interactive',
    }
    xpc_dict['LaunchDaemons']['/System/Library/LaunchDaemons/org.unixnu.pdx-hotd.plist'] = {
        'Label': 'org.unixnu.pdx-hotd', 'ProgramArguments': ['/usr/libexec/pdx-hotd', '--serve'],
        'RunAtLoad': True, 'KeepAlive': {'SuccessfulExit': False}, 'ThrottleInterval': 10, 'UserName': 'root',
        'EnablePressuredExit': False, 'POSIXSpawnType': 'Interactive',
    }
    if os.environ.get('PDX_BT_MODE','0') == '3':
        # Upstream BLUETOOL_OVERRIDES: the replacement BlueTool holds the controller bring-up transaction.
        blue = xpc_dict['LaunchDaemons']['/System/Library/LaunchDaemons/com.apple.BlueTool.plist']
        if blue.get('Label') != 'com.apple.BlueTool':
            raise ValueError('BlueTool job')
        blue.update(launchd_cache_mod.BLUETOOL_OVERRIDES)
    if os.environ.get('PDX_DEV_SSH', '0') == '1':
        ssh_base = '/private/var/ngpu/ssh'
        # The listener enforces bootargs, off switch and key permissions before binding.
        xpc_dict['LaunchDaemons']['/System/Library/LaunchDaemons/org.unixnu.pdx-sshd.plist'] = {
            'Label': 'org.unixnu.pdx-sshd',
            'ProgramArguments': [ssh_base + '/bin/dropbear'],
            'UserName': 'root', 'RunAtLoad': True, 'KeepAlive': False,
            'Umask': 0o077, 'ThrottleInterval': 10,
            'WatchPaths': [ssh_base + '/authorized_keys', ssh_base + '/wifi_enable'],
            'EnablePressuredExit': False,
        }
    # NM-DAILY-G: pdx-run and iris_enc_test no longer run as daemons; pdx-hotd starts them on request (RUN)
    # Stage UniXNUBacklight.dylib + LC_LOAD_DYLIB relinked backboardd (preserving exact entitlements)
    bb_entry = xpc_dict['LaunchDaemons']['/System/Library/LaunchDaemons/com.apple.backboardd.plist']
    bb_entry.pop('_PanicOnCrash', None)
    bb_env = bb_entry.get('EnvironmentVariables', {})
    if not isinstance(bb_env, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in bb_env.items()):
        raise ValueError('Unexpected backboardd EnvironmentVariables')
    bb_entry['EnvironmentVariables'] = {**bb_env, 'CA_DISPLAY_EDR_HEADROOM': '1',
        'CA_FP16_MIN_HEADROOM': '1e30', 'CA_ALLOW_EDR_MIRRORING': '0',
        'CA_FORCE_FP16_FRAMEBUFFER': '0', 'CA_FORCE_CIF10_FRAMEBUFFER': '0',
        'CA_DISABLE_FRAMEBUFFER_COMPRESSION': '1'}
    icon_entry = xpc_dict['LaunchDaemons']['/System/Library/LaunchDaemons/com.apple.iconservices.iconservicesagent.plist']
    icon_env = dict(icon_entry.get('EnvironmentVariables') or {})
    icon_env['FORCE_SOFTWARE_RENDERER'] = '0'
    icon_env['CI_ENABLE_METAL_GPU'] = '0'
    icon_entry['EnvironmentVariables'] = icon_env
    # NM-FP-F3a-2: TouchID LaunchDaemon (rootfs 043-68793-664.dmg only ships Pearl plist with _LimitLoadToDeviceTree=pearl-sep)
    xpc_dict['LaunchDaemons']['/System/Library/LaunchDaemons/com.apple.biometrickitd.plist'] = {
        'Label': 'com.apple.biometrickitd',
        'ProgramArguments': ['/usr/libexec/biometrickitd', '-module', '1'],
        'MachServices': {'com.apple.biometrickitd': True},
        'EnablePressuredExit': False,
        'EnableTransactions': True,
        'POSIXSpawnType': 'Interactive',
    }
    bl_dylib_p = out / 'UniXNUBacklight.dylib'
    bb_bin_src_p = out / 'backboardd.run65'
    ub_dylib_p = out / 'UniXNUBB.dylib'
    lay_dylib_p = out / 'UniXNULayout.dylib'
    fp_dylib_p = out / 'UniXNUFP.dylib'
    bkdm1_dylib_p = out / 'libBKDM1.dylib'
    if not bl_dylib_p.is_file() or not bb_bin_src_p.is_file() or not ub_dylib_p.is_file() or not lay_dylib_p.is_file() or not fp_dylib_p.is_file() or not bkdm1_dylib_p.is_file():
        raise FileNotFoundError('Missing UniXNUBacklight.dylib, backboardd.run65, UniXNUBB.dylib, UniXNULayout.dylib, UniXNUFP.dylib, or libBKDM1.dylib')
    bl_raw = bl_dylib_p.read_bytes()
    bl_z = zlib.compress(bl_raw, 9)
    bb_raw = bb_bin_src_p.read_bytes()
    bb_z = zlib.compress(bb_raw, 9)
    ub_raw = ub_dylib_p.read_bytes()
    ub_z = zlib.compress(ub_raw, 9)
    lay_raw = lay_dylib_p.read_bytes()
    lay_z = zlib.compress(lay_raw, 9)
    fp_raw = fp_dylib_p.read_bytes()
    fp_z = zlib.compress(fp_raw, 9)
    bkdm1_raw = bkdm1_dylib_p.read_bytes()
    bkdm1_z = zlib.compress(bkdm1_raw, 9)
    codesign_mod = load_module('p69_codesign', PDX_PUBLIC / 'ci/platform069/codesign.py')
    bl_cdhash = bytes.fromhex(codesign_mod.inspect(bl_dylib_p)['cdhash'])
    bb_cdhash = bytes.fromhex(codesign_mod.inspect(bb_bin_src_p)['cdhash'])
    ub_cdhash = bytes.fromhex(codesign_mod.inspect(ub_dylib_p)['cdhash'])
    lay_cdhash = bytes.fromhex(codesign_mod.inspect(lay_dylib_p)['cdhash'])
    fp_cdhash = bytes.fromhex(codesign_mod.inspect(fp_dylib_p)['cdhash'])
    bkdm1_cdhash = bytes.fromhex(codesign_mod.inspect(bkdm1_dylib_p)['cdhash'])
    bl_bin_p = src_dir / 'stage3_backlight_dylib.bin'
    if not bl_bin_p.is_file() or bl_bin_p.read_bytes() != bl_z:
        bl_bin_p.write_bytes(bl_z)
    bb_zbin_p = src_dir / 'stage3_backboardd.bin'
    if not bb_zbin_p.is_file() or bb_zbin_p.read_bytes() != bb_z:
        bb_zbin_p.write_bytes(bb_z)
    ub_bin_p = src_dir / 'stage3_bb_dylib.bin'
    if not ub_bin_p.is_file() or ub_bin_p.read_bytes() != ub_z:
        ub_bin_p.write_bytes(ub_z)
    lay_bin_p = src_dir / 'stage3_layout_dylib.bin'
    if not lay_bin_p.is_file() or lay_bin_p.read_bytes() != lay_z:
        lay_bin_p.write_bytes(lay_z)
    fp_bin_p = src_dir / 'stage3_fp_dylib.bin'
    if not fp_bin_p.is_file() or fp_bin_p.read_bytes() != fp_z:
        fp_bin_p.write_bytes(fp_z)
    bkdm1_bin_p = src_dir / 'stage3_bkdm1_dylib.bin'
    if not bkdm1_bin_p.is_file() or bkdm1_bin_p.read_bytes() != bkdm1_z:
        bkdm1_bin_p.write_bytes(bkdm1_z)
    cam_asm, cam_cdhashes = '', set()
    if CAM_DYLIB:  # NM-CAM-C1a
        cam_raw = CAM_DYLIB.read_bytes()
        cam_z = zlib.compress(cam_raw, 9)
        cam_cdhash = bytes.fromhex(codesign_mod.inspect(CAM_DYLIB)['cdhash'])
        cam_cdhashes = {cam_cdhash}
        cam_bin_p = src_dir / 'stage3_cam_dylib.bin'
        if not cam_bin_p.is_file() or cam_bin_p.read_bytes() != cam_z:
            cam_bin_p.write_bytes(cam_z)
        cam_asm = ('.globl _stage3_cam_dylib_z\n.globl _stage3_cam_dylib_z_len\n.globl _stage3_cam_dylib_raw_len\n'
                   '.p2align 3\n_stage3_cam_dylib_z:\n' f'.incbin "{cam_bin_p}"\n'
                   '.p2align 3\n_stage3_cam_dylib_z_len:\n' f'.quad {len(cam_z)}\n'
                   '_stage3_cam_dylib_raw_len:\n' f'.quad {len(cam_raw)}\n')
        print(f'NM-CAM-C1a: UniXNUCam.dylib {len(cam_raw)} B cdhash={cam_cdhash.hex()}', flush=True)

    vpu_dir = Path(__file__).resolve().parent / 'pdxvpu'
    vpu_asm, vpu_cdhashes = '', set()
    for sym, path in (('iris_enc', vpu_dir / 'bin/iris_enc_test'), ('iris_dec', vpu_dir / 'bin/iris_dec_test'), ('vpu_fw', vpu_dir / 'fw/vpu30_4v.mbn'), ('video', vpu_dir / 'bin/UniXNUVideo.dylib')) + (('hotd', vpu_dir / 'bin/pdx-hotd'),):
        raw_v = path.read_bytes()
        z_v = zlib.compress(raw_v, 9)
        z_p = src_dir / f'stage3_{sym}.bin'
        if not z_p.is_file() or z_p.read_bytes() != z_v:
            z_p.write_bytes(z_v)
        if sym != 'vpu_fw':
            vpu_cdhashes.add(bytes.fromhex(codesign_mod.inspect(path)['cdhash']))
        vpu_asm += (f'.globl _stage3_{sym}_z\n.globl _stage3_{sym}_z_len\n.globl _stage3_{sym}_raw_len\n'
                    f'.p2align 3\n_stage3_{sym}_z:\n.incbin "{z_p}"\n.p2align 3\n_stage3_{sym}_z_len:\n.quad {len(z_v)}\n_stage3_{sym}_raw_len:\n.quad {len(raw_v)}\n')
        print(f'NM-VPU-V1: {sym} {len(raw_v)} -> {len(z_v)} B', flush=True)

    xpc_raw = plistlib.dumps(xpc_dict, fmt=plistlib.FMT_BINARY)
    xpc_sig_raw = launchd_cache_mod.build_detached_signature(xpc_raw, orig_xpc_sig.read_bytes())
    xpc_sig_info = launchd_cache_mod.inspect_detached_signature(
        xpc_raw, xpc_sig_raw, 'launchd-' + hashlib.sha1(xpc_raw).hexdigest()
    )
    xpc_cdhash = bytes.fromhex(xpc_sig_info['cdhash'])
    xpc_z = zlib.compress(xpc_raw, 9)
    xpc_sig_z = zlib.compress(xpc_sig_raw, 9)
    xpc_bin_p = src_dir / 'stage3_xpc_launchd.bin'
    if not xpc_bin_p.is_file() or xpc_bin_p.read_bytes() != xpc_z:
        xpc_bin_p.write_bytes(xpc_z)
    xpc_sig_bin_p = src_dir / 'stage3_xpc_launchd_sig.bin'
    if not xpc_sig_bin_p.is_file() or xpc_sig_bin_p.read_bytes() != xpc_sig_z:
        xpc_sig_bin_p.write_bytes(xpc_sig_z)
    xpc_asm_p = write_if_changed(
        src_dir / 'stage3_xpc_launchd.S',
        '.section __DATA,__data\n'
        '.globl _stage3_xpc_launchd_z\n'
        '.globl _stage3_xpc_launchd_z_len\n'
        '.globl _stage3_xpc_launchd_raw_len\n'
        '.globl _stage3_xpc_launchd_sig_z\n'
        '.globl _stage3_xpc_launchd_sig_z_len\n'
        '.globl _stage3_xpc_launchd_sig_raw_len\n'
        '.globl _stage3_backlight_dylib_z\n'
        '.globl _stage3_backlight_dylib_z_len\n'
        '.globl _stage3_backlight_dylib_raw_len\n'
        '.globl _stage3_bb_dylib_z\n'
        '.globl _stage3_bb_dylib_z_len\n'
        '.globl _stage3_bb_dylib_raw_len\n'
        '.globl _stage3_layout_dylib_z\n'
        '.globl _stage3_layout_dylib_z_len\n'
        '.globl _stage3_layout_dylib_raw_len\n'
        '.globl _stage3_fp_dylib_z\n'
        '.globl _stage3_fp_dylib_z_len\n'
        '.globl _stage3_fp_dylib_raw_len\n'
        '.globl _stage3_bkdm1_dylib_z\n'
        '.globl _stage3_bkdm1_dylib_z_len\n'
        '.globl _stage3_bkdm1_dylib_raw_len\n'
        '.globl _stage3_backboardd_z\n'
        '.globl _stage3_backboardd_z_len\n'
        '.globl _stage3_backboardd_raw_len\n'
        '.p2align 3\n'
        '_stage3_xpc_launchd_z:\n'
        f'.incbin "{xpc_bin_p}"\n'
        '.p2align 3\n'
        '_stage3_xpc_launchd_z_len:\n'
        f'.quad {len(xpc_z)}\n'
        '_stage3_xpc_launchd_raw_len:\n'
        f'.quad {len(xpc_raw)}\n'
        '.p2align 3\n'
        '_stage3_xpc_launchd_sig_z:\n'
        f'.incbin "{xpc_sig_bin_p}"\n'
        '.p2align 3\n'
        '_stage3_xpc_launchd_sig_z_len:\n'
        f'.quad {len(xpc_sig_z)}\n'
        '_stage3_xpc_launchd_sig_raw_len:\n'
        f'.quad {len(xpc_sig_raw)}\n'
        '.p2align 3\n'
        '_stage3_backlight_dylib_z:\n'
        f'.incbin "{bl_bin_p}"\n'
        '.p2align 3\n'
        '_stage3_backlight_dylib_z_len:\n'
        f'.quad {len(bl_z)}\n'
        '_stage3_backlight_dylib_raw_len:\n'
        f'.quad {len(bl_raw)}\n'
        '.p2align 3\n'
        '_stage3_backboardd_z:\n'
        f'.incbin "{bb_zbin_p}"\n'
        '.p2align 3\n'
        '_stage3_backboardd_z_len:\n'
        f'.quad {len(bb_z)}\n'
        '_stage3_backboardd_raw_len:\n'
        f'.quad {len(bb_raw)}\n'
        '.p2align 3\n'
        '_stage3_bb_dylib_z:\n'
        f'.incbin "{ub_bin_p}"\n'
        '.p2align 3\n'
        '_stage3_bb_dylib_z_len:\n'
        f'.quad {len(ub_z)}\n'
        '_stage3_bb_dylib_raw_len:\n'
        f'.quad {len(ub_raw)}\n'
        '.p2align 3\n'
        '_stage3_layout_dylib_z:\n'
        f'.incbin "{lay_bin_p}"\n'
        '.p2align 3\n'
        '_stage3_layout_dylib_z_len:\n'
        f'.quad {len(lay_z)}\n'
        '_stage3_layout_dylib_raw_len:\n'
        f'.quad {len(lay_raw)}\n'
        '.p2align 3\n'
        '_stage3_fp_dylib_z:\n'
        f'.incbin "{fp_bin_p}"\n'
        '.p2align 3\n'
        '_stage3_fp_dylib_z_len:\n'
        f'.quad {len(fp_z)}\n'
        '_stage3_fp_dylib_raw_len:\n'
        f'.quad {len(fp_raw)}\n'
        '.p2align 3\n'
        '_stage3_bkdm1_dylib_z:\n'
        f'.incbin "{bkdm1_bin_p}"\n'
        '.p2align 3\n'
        '_stage3_bkdm1_dylib_z_len:\n'
        f'.quad {len(bkdm1_z)}\n'
        '_stage3_bkdm1_dylib_raw_len:\n'
        f'.quad {len(bkdm1_raw)}\n' + cam_asm + vpu_asm + fw70_asm,
    )
    xpc_obj_p = out / 'obj/stage3_xpc_launchd.o'
    run_cmd(['/opt/unixnu-linux/llvm/bin/clang-24', '--target=arm64e-apple-ios27.0', '-c', str(xpc_asm_p), '-o', str(xpc_obj_p)],
            src_dir, out / 'logs/compile-xpc-launchd.log')

    base_trust_path = args.owner_trust or (CLEAN / 'out/metal-addon-build/dist/owner-trust.bundle')
    base_trust_raw = base_trust_path.read_bytes()
    tcount = struct.unpack_from('<I', base_trust_raw, 0)[0]
    toffs = struct.unpack_from(f'<{tcount}I', base_trust_raw, 4)
    base_modules = [
        base_trust_raw[toffs[i]:(toffs[i + 1] if i + 1 < tcount else len(base_trust_raw))]
        for i in range(tcount)
    ]
    sup_bin_p = out / 'wifi-userspace/unixnu-wpa_supplicant'
    sup_cdhash = bytes.fromhex(codesign_mod.inspect(sup_bin_p)['cdhash'])
    own_cdhashes = sorted({xpc_cdhash, bl_cdhash, bb_cdhash, sup_cdhash, ub_cdhash, lay_cdhash, fp_cdhash, bkdm1_cdhash} | cam_cdhashes | vpu_cdhashes)
    if os.environ.get('PDX_DEV_SSH', '0') == '1':
        ssh_dir = Path(os.environ['PDX_DEV_SSH_DIR'])
        ssh_hashes = {bytes.fromhex(codesign_mod.inspect(ssh_dir / n)['cdhash'])
                      for n in ('dropbearmulti', 'pdx-shbox', 'sftp-server')}
        if len(ssh_hashes) != 3:
            raise ValueError('three distinct SSH signatures required')
        own_cdhashes = sorted(set(own_cdhashes) | ssh_hashes)
    xpc_uuid = uuid.uuid5(uuid.NAMESPACE_URL, 'org.blu-sharky.stage3-xpc:' + ''.join(h.hex() for h in own_cdhashes))
    xpc_mod = struct.pack('<I16sI', 2, xpc_uuid.bytes, len(own_cdhashes)) + b''.join(h + bytes([2, 0, 0, 0]) for h in own_cdhashes)
    all_modules = [xpc_mod, *base_modules]
    tcursor, tstarts = 4 + 4 * len(all_modules), []
    for mod in all_modules:
        tstarts.append(tcursor)
        tcursor += len(mod)
    stage3_trust_bytes = struct.pack(f'<{1 + len(all_modules)}I', len(all_modules), *tstarts) + b''.join(all_modules)
    stage3_trust_p = out / 'owner-trust.bundle'
    if not stage3_trust_p.is_file() or stage3_trust_p.read_bytes() != stage3_trust_bytes:
        stage3_trust_p.write_bytes(stage3_trust_bytes)
    print(f'Staged XPC launchd cache sig cdhash={xpc_cdhash.hex()} trustcache={stage3_trust_p} ({len(stage3_trust_bytes)} bytes)', flush=True)

    extra_objs = [
        str(XNU_OBJ / 'lastkerneldataconst.o'),
        str(XNU_OBJ / 'lastkernelconstructor.o'),
        str(XNU_OBJ / 'nonlto.o'),
        str(XNU_OBJ / 'version.o'),
        str(xpc_obj_p),
    ]
    extra_objs.extend(bt_build.objects(bt_root, out, cpp_rec, bsd_rec, build_cmd_from_record, run_cmd))
    linked = out / 'mach.development.bcm2837.stage3'
    if IS_16K:
        bad_4k = [p for p in (*new_files, *extra_objs, *archives, *ldflags)
                  if 'out/pdx234/ios-27.0.1-24A446-iphone14/pdx234_native27_probe/tree' in str(p)]
        if bad_4k:
            raise RuntimeError(f'16K link contaminated by 4K objects/archives: {bad_4k[:5]}')
    link_cmd = [
        *ldflags,
        '-filelist', str(stage_filelist),
        *extra_objs,
        '-o', str(linked),
        *archives,
    ]
    (out / 'link.command.json').write_text(json.dumps(link_cmd, indent=2) + '\n')
    link_env = dict(os.environ,
                    CROSS_CLANG='/opt/unixnu-linux/llvm/bin/clang-24',
                    CROSS_EXTRA_FLAGS='-Xclang -fptrauth-block-descriptor-pointers',
                    DARWIN_TRIPLE='arm64e-apple-ios27.0',
                    PATH='/opt/unixnu-linux/CommandLineTools/usr/bin:' + os.environ.get('PATH', ''))
    run_cmd(link_cmd, XNU_OBJ, out / 'logs/link.log', env=link_env)
    print(f'Linked {linked} ({linked.stat().st_size} bytes, sha256={sha(linked)})', flush=True)

    # 7. Strict fileset prelink (allow_missing=False, --expanded-native-data)
    stage_kit = out / 'XnuPrelink'
    if stage_kit.exists():
        shutil.rmtree(stage_kit)
    shutil.copytree(PRELINK_DIR, stage_kit, ignore=shutil.ignore_patterns('__pycache__'))
    fl_path = stage_kit / 'fileset_layout.py'
    fl_text = fl_path.read_text()
    fl_old1 = "        self.reserve('__DATA', self.roots['__DATA']['va'])\n"
    assert fl_text.count(fl_old1) == 1, 'Unexpected fileset_layout.py __DATA line'
    fl_text = fl_text.replace(fl_old1, '')
    fl_old_loop = """        for name in ('__KLDDATA', '__BOOTDATA'):
            segment = self.segment(name)
            address = self.allocate(segment['size'])
            self.reserve(name, address)
            self.roots[name] = dict(segment, va=address, fileoff=address-cache.base,
                                    filesize=segment['size'])
"""
    fl_new_loop = """        for name in ('__KLDDATA', '__BOOTDATA', '__DATA'):
            segment = self.segment(name)
            address = self.allocate(segment['size'])
            self.reserve(name, address)
            root_name = '__PDX_DATA' if name == '__DATA' else name
            sz = align(segment['size'])
            self.roots[root_name] = dict(segment, name=root_name, va=address,
                                         fileoff=address-cache.base, filesize=sz, size=sz)
"""
    assert fl_text.count(fl_old_loop) == 1, 'Unexpected fileset_layout.py tail loop'
    fl_text = fl_text.replace(fl_old_loop, fl_new_loop)
    fl_old2 = "address = self.end('__DATA') if segment['name'] == '__PRELINK_DATA' else self.end('__KLD')"
    fl_new2 = "address = self.roots['__DATA']['va'] if segment['name'] == '__PRELINK_DATA' else self.end('__KLD')"
    assert fl_text.count(fl_old2) == 1, 'Unexpected fileset_layout.py __PRELINK_DATA line'
    fl_text = fl_text.replace(fl_old2, fl_new2)
    fl_path.write_text(fl_text)
    fs_path = stage_kit / 'fileset_segmented.py'
    fs_text = fs_path.read_text()
    fs_old = "            source = self.layout.segment(name)\n"
    fs_new = "            source = self.layout.segment('__DATA' if name == '__PDX_DATA' else name)\n"
    assert fs_text.count(fs_old) == 1, 'Unexpected fileset_segmented.py segment lookup'
    fs_path.write_text(fs_text.replace(fs_old, fs_new))
    gfx_fixture = stage_kit / 'fixtures/fileset-24A446-d27-gfx-symbols.json'
    if gfx_fixture.exists():
        gfx_fixture.unlink()
    usb_fixture = stage_kit / 'fixtures/fileset-24A446-d27-usb-symbols.json'
    stage3_usb_builder.emit_d27_usb_symbols_fixture(
        kc_path=KERNELCACHE,
        native_macho=linked,
        prelink_dir=stage_kit,
        out_fixture_path=usb_fixture,
    )
    prelink_out = out / 'prelink/kernel.macho'
    probe_out = out / 'prelink/probe-gfx.macho'
    for stale in (
        prelink_out,
        prelink_out.with_suffix('.json'),
        prelink_out.with_suffix('.map.json'),
        probe_out,
        probe_out.with_suffix('.json'),
        probe_out.with_suffix('.map.json'),
    ):
        if stale.exists():
            stale.unlink()
    prelink_base = [
        sys.executable, '-u', '-B', str(stage_kit / 'emit_prelink.py'),
        '--kernel', str(linked),
        '--prelinked', str(KERNELCACHE),
        '--fileset-reference', str(REFERENCE),
        '--slide=0',
        '--root', 'com.apple.filesystems.apfs',
        '--root', 'com.apple.driver.AppleMobileFileIntegrity',
        '--root', 'com.apple.iokit.IOCryptoAcceleratorFamily',
        '--root', 'com.apple.security.AppleImage4',
        '--root', 'com.apple.kext.CoreTrust',
        '--root', 'com.apple.kec.corecrypto',
        '--root', 'com.apple.iokit.IOStorageFamily',
        '--root', 'com.apple.AppleFSCompression.AppleFSCompressionTypeZlib',
        '--root', 'com.apple.security.sandbox',
        '--root', 'com.apple.kext.AppleMatch',
        '--root', 'com.apple.iokit.IOSurface',
        '--root', 'com.apple.iokit.IOMobileGraphicsFamily',
        '--root', 'com.apple.iokit.IOGPUFamily',
        '--root', 'com.apple.iokit.IOHIDFamily',
        '--root', 'com.apple.iokit.IOUSBDeviceFamily',
        '--root', 'com.apple.driver.AppleUSBXDCI',
        '--root', 'com.apple.driver.AppleUSBDeviceMux',
        '--early-security-init', 'com.apple.driver.AppleMobileFileIntegrity=0xfffffff008e8fe7c',
    ]
    if ios=='1': prelink_base.extend(['--root','com.apple.iokit.IOAudio2Family'])
    # Speedup: inject immutable-input (kernelcache + reference) cache into copied stage_kit/fileset_match.py
    # (never touches read-only ${PDX_CLEAN_ROOT}; keyed by full SHA256 of inputs & matcher code/fixtures).
    fm_path = stage_kit / 'fileset_match.py'
    fm_text = fm_path.read_text()
    fm_anchor_imp = 'from pathlib import Path\n'
    fm_cache_helpers = """from pathlib import Path
import os as _os
import pickle as _pickle
import tempfile as _tempfile

_SIDE_FIELDS = (
    'fixups', 'mapped', 'exec_ranges', 'starts', 'checked_functions', 'functions',
    'callees', 'callers', 'symbol_names', 'symbol_addrs', 'named_functions',
    'string_owners', 'diversity',
)

def _side_code_sig():
    root = Path(__file__).parent
    d = hashlib.sha256()
    for p in (Path(__file__), root / 'kc_image.py', root / 'fileset_shape.py'):
        d.update(p.name.encode() + bytes([0]) + p.read_bytes())
    return d.hexdigest()

def _cache_dir():
    v = _os.environ.get('UNIXNU_PRELINK_CACHE_DIR')
    if not v:
        return None
    p = Path(v)
    p.mkdir(parents=True, exist_ok=True)
    return p

def _atomic_write_bytes(path: Path, data: bytes):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = None
    try:
        with _tempfile.NamedTemporaryFile(dir=path.parent, prefix='.' + path.name + '.', delete=False) as f:
            tmp = f.name
            f.write(data)
        _os.replace(tmp, path)
    finally:
        if tmp and _os.path.exists(tmp):
            _os.unlink(tmp)

def _load_or_build_side(cache_key: str, image, build_fixups, mapped):
    cdir = _cache_dir()
    cpath = (cdir / f'side-{cache_key}.pkl') if cdir else None
    if cpath and cpath.is_file():
        try:
            state = _pickle.loads(cpath.read_bytes())
            side = Side.__new__(Side)
            side.image = image
            for k in _SIDE_FIELDS:
                setattr(side, k, state[k])
            return side
        except Exception:
            pass
    fixups = build_fixups()
    side = Side(image, fixups, mapped)
    if cpath:
        try:
            state = {k: getattr(side, k) for k in _SIDE_FIELDS}
            _atomic_write_bytes(cpath, _pickle.dumps(state, protocol=4))
        except Exception:
            pass
    return side
"""
    assert fm_text.count(fm_anchor_imp) == 1, 'Unexpected fileset_match.py import anchor'
    fm_text = fm_text.replace(fm_anchor_imp, fm_cache_helpers, 1)

    fm_match_old = """    _, at = cache.entries[entry_name]
    entry = Image(raw, at)
    fixups = cache.fixups()
    original = Side(entry, fixups, entry.mapped())
    print(f'original: {len(original.functions)} functions, {len(original.diversity)} diversities')
    native_image = Image(native_data)
    native = Side(native_image, native_image.fixups(), native_image.mapped())
    print(f'native:   {len(native.functions)} functions, {len(native.diversity)} diversities')

    matcher = Matcher(original, native)
    inputs = {'kernelcache_sha256': hashlib.sha256(raw).hexdigest(),
              'native_sha256': hashlib.sha256(native_data).hexdigest(), 'entry': entry_name}
    print(f'reviewed anchors: {matcher.anchor_reviewed(inputs)}')
    if reference_data is not None:
        # Pure-leaf binds carry behaviour, not identity, so the naming reference must not use them.
        reference_pairing = match_images(raw, reference_data, entry_name, max_rounds, pure_leaves=False)
        reference_image = Image(reference_data)
        reference = Side(reference_image, reference_image.fixups(), reference_image.mapped())"""

    fm_match_new = """    _, at = cache.entries[entry_name]
    entry = Image(raw, at)
    raw_sha = hashlib.sha256(raw).hexdigest()
    native_sha = hashlib.sha256(native_data).hexdigest()
    code_sig = _side_code_sig()
    orig_key = hashlib.sha256(f'orig:{code_sig}:{raw_sha}:{entry_name}'.encode()).hexdigest()[:32]
    original = _load_or_build_side(orig_key, entry, cache.fixups, entry.mapped())
    fixups = original.fixups
    print(f'original: {len(original.functions)} functions, {len(original.diversity)} diversities')
    native_image = Image(native_data)
    if not pure_leaves:
        nat_key = hashlib.sha256(f'ref:{code_sig}:{native_sha}'.encode()).hexdigest()[:32]
        native = _load_or_build_side(nat_key, native_image, native_image.fixups, native_image.mapped())
    else:
        native = Side(native_image, native_image.fixups(), native_image.mapped())
    print(f'native:   {len(native.functions)} functions, {len(native.diversity)} diversities')

    matcher = Matcher(original, native)
    inputs = {'kernelcache_sha256': raw_sha,
              'native_sha256': native_sha, 'entry': entry_name}
    print(f'reviewed anchors: {matcher.anchor_reviewed(inputs)}')
    if reference_data is not None:
        ref_sha = hashlib.sha256(reference_data).hexdigest()
        cdir = _cache_dir()
        rp_key = hashlib.sha256(f'refpair:{MATCHER_VERSION}:{matcher_signature()}:{raw_sha}:{ref_sha}:{entry_name}:{max_rounds}'.encode()).hexdigest()[:32]
        rp_path = (cdir / f'refpair-{rp_key}.json') if cdir else None
        reference_pairing = None
        if rp_path and rp_path.is_file():
            try:
                reference_pairing = json.loads(rp_path.read_text())
            except Exception:
                reference_pairing = None
        if reference_pairing is None:
            # Pure-leaf binds carry behaviour, not identity, so the naming reference must not use them.
            reference_pairing = match_images(raw, reference_data, entry_name, max_rounds, pure_leaves=False)
            if rp_path:
                try:
                    _atomic_write_bytes(rp_path, json.dumps(reference_pairing).encode())
                except Exception:
                    pass
        reference_image = Image(reference_data)
        ref_key = hashlib.sha256(f'ref:{code_sig}:{ref_sha}'.encode()).hexdigest()[:32]
        reference = _load_or_build_side(ref_key, reference_image, reference_image.fixups, reference_image.mapped())"""

    assert fm_text.count(fm_match_old) == 1, 'Unexpected fileset_match.py match_images anchor'
    fm_text = fm_text.replace(fm_match_old, fm_match_new, 1)
    fm_path.write_text(fm_text)

    prelink_cache_dir = out / 'cache/prelink'
    prelink_cache_dir.mkdir(parents=True, exist_ok=True)
    prelink_env = dict(os.environ, UNIXNU_PRELINK_CACHE_DIR=str(prelink_cache_dir))

    gfx_cache = out / 'cache/fileset-24A446-d27-gfx-symbols.json'
    prelink_cmd = [*prelink_base, '--output', str(prelink_out)]
    used_gfx_cache = False
    if gfx_cache.is_file():
        shutil.copyfile(gfx_cache, gfx_fixture)
        try:
            run_cmd(prelink_cmd, stage_kit, out / 'logs/prelink.log', env=prelink_env)
            used_gfx_cache = True
            print(f'Strict prelink fast-path passed (cached gfx fixture)', flush=True)
        except Exception as exc:
            print(f'Cached gfx fixture miss ({exc}); falling back to full probe-gfx pass...', flush=True)
            for stale in (gfx_fixture, prelink_out, prelink_out.with_suffix('.json'), prelink_out.with_suffix('.map.json')):
                if stale.exists():
                    stale.unlink()
    if not used_gfx_cache:
        run_cmd([*prelink_base, '--allow-missing', '--output', str(probe_out)], stage_kit, out / 'logs/prelink-probe.log', env=prelink_env)
        stage3_display_builder.emit_d27_gfx_symbols_fixture(
            kc_path=KERNELCACHE,
            native_macho=linked,
            map_path=probe_out.with_suffix('.map.json'),
            missing_json_path=probe_out.with_suffix('.json'),
            prelink_dir=stage_kit,
            pdx_public=PDX_PUBLIC,
            out_fixture_path=gfx_fixture,
        )
        gfx_cache.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(gfx_fixture, gfx_cache)
        for stale in (probe_out, probe_out.with_suffix('.json'), probe_out.with_suffix('.map.json')):
            if stale.exists():
                stale.unlink()
        run_cmd(prelink_cmd, stage_kit, out / 'logs/prelink.log', env=prelink_env)
    print(f'Strict prelink passed: {prelink_out} ({prelink_out.stat().st_size} bytes)', flush=True)

    # 8. Inject --preserve-auth panic screen & Stage1/Stage2 entry bars + Seal with Stage3 boot-args
    final_kernel = out / 'kernel.macho'
    shutil.copyfile(prelink_out, final_kernel)
    run_cmd([
        sys.executable, '-B', str(CLEAN / 'tools/patch-clean-panic-screen.py'),
        '--kernel', str(final_kernel), '--preserve-auth'
    ], out, out / 'logs/panic-patch.log')
    seal_env = dict(os.environ, UNIXNU_XNU_ARCH='arm64e', UNIXNU_IOS_VERSION='27.0')
    run_cmd([
        sys.executable, '-B', str(MAINLINE / 'scripts/seal-source-crypto-kernel.py'),
        str(final_kernel)
    ], out, out / 'logs/seal.log', env=seal_env)
    print(f'FINAL STAGE3 KERNEL READY: {final_kernel} sha256={sha(final_kernel)}', flush=True)

if __name__ == '__main__':
    main()
