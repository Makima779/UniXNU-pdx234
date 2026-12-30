from pathlib import Path
def once(s,a,b):
    if s.count(a)!=1: raise ValueError('C49 drift: '+a)
    return s.replace(a,b)
def page(s):
    s=once(s,'bzero(&vm_pageout_stats[vm_pageout_next], sizeof(struct vm_pageout_stat));',
        '''if ((unsigned)vm_pageout_next>=sizeof(vm_pageout_stats)/sizeof(vm_pageout_stats[0]))
        panic("pageout ring index");
    vm_pageout_stats[vm_pageout_next]=(struct vm_pageout_stat){0};''')
    s=once(s,'TUNABLE_DT(vm_compressor_config_t, vm_compressor_mode,','TUNABLE_DT_WRITEABLE(vm_compressor_config_t, vm_compressor_mode,')
    return s+'''
/* KMEM initializes the same compressor and swap machinery for 2 and 32.
 * Only the freezer bit changes after mount, once, before launchd. */
int pdx_promote_freezer(void);
int pdx_promote_freezer(void) {
    extern int pdx_big_var_ready(void);
    extern void memorystatus_freeze_init(void);
    extern boolean_t vm_swapfile_create_needed;
    static int started;
    if (osenvironment_is_diagnostics() || osenvironment_is_device_recovery() ||
        !VM_CONFIG_SWAP_IS_PRESENT || !VM_CONFIG_COMPRESSOR_IS_ACTIVE || VM_CONFIG_SWAP_IS_ACTIVE ||
        vm_compressor_mode!=VM_PAGER_COMPRESSOR_NO_SWAP || !pdx_big_var_ready() ||
        __atomic_exchange_n(&started,1,__ATOMIC_ACQ_REL)) return 0;
    vm_compressor_mode=VM_PAGER_FREEZER_WITH_SWAP;
    __atomic_store_n(&vm_config.freezer_swap_is_active,TRUE,__ATOMIC_RELEASE);
    memorystatus_freeze_init();
    memorystatus_freeze_enabled=TRUE;
    thread_wakeup((event_t)&vm_swapfile_create_needed);
    return 1;
}
'''
def compressor(s):
    s=once(s,'memcpy(new_slot_array, old_slot_array,\\n\\t\\t\\t    sizeof(struct c_slot) * oldlen);'.replace('\\n','\n').replace('\\t','\t'),
        '''if (!new_slot_array || newlen<oldlen) panic("compressor slot capacity");
            for (unsigned i=0;i<oldlen;++i) new_slot_array[i]=old_slot_array[i];''')
    s=once(s,'if ((incore_compressed_pages >= c_segment_pages_compressed_limit)',"""if (VM_CONFIG_FREEZER_SWAP_IS_ACTIVE && pdx_freezer_live() &&
        incore_seg_count >= (3ULL<<30)/c_seg_allocsize) return true;
    if ((incore_compressed_pages >= c_segment_pages_compressed_limit)""")
    s='extern int pdx_freezer_live(void);\n'+s
    return once(s,'kr = vm_swap_get(c_seg, f_offset, io_size);','''if (VM_CONFIG_FREEZER_SWAP_IS_ACTIVE && current_task()!=kernel_task)
        set_thread_iotier_override(current_thread(), THROTTLE_LEVEL_TIER0);
    kr = vm_swap_get(c_seg, f_offset, io_size);''')
def backing(s):
    return once(s,'vm_swapfile_should_create(uint64_t now)\\n{'.replace('\\n','\n'),'''vm_swapfile_should_create(uint64_t now)
{
    if (!VM_CONFIG_FREEZER_SWAP_IS_ACTIVE) return false;''')
def policy(s):
    s=once(s,'memcpy(policy+at,c,(size_t)(e-c));','for (size_t i=0;i<(size_t)(e-c);++i)policy[at+i]=c[i];')
    s=once(s,'static int append_job_state(','''extern int pdx_dasd_enabled;
extern int pdx_freezer_live(void);
static int append_job_state(''')
    s=once(s,'if(e>c) {','''if (pdx_freezer_live() && pdx_dasd_enabled && e-c==14 && !memcmp(c,"com.apple.dasd",14)) {
  *cursor=*e?e+1:e;
  return 0;
 }
 if(e>c) {''')
    s=once(s,'if(!enabled && !jobs[0] && !enable_jobs[0] && !lite)return 0;','if(!enabled && !jobs[0] && !enable_jobs[0] && !lite && !(pdx_freezer_live() && pdx_dasd_enabled))return 0;')
    return once(s,'strlcat(policy,policy_tail,sizeof(policy));','''if(pdx_freezer_live() && pdx_dasd_enabled && strlcat(policy,"<key>com.apple.dasd</key><false/>",sizeof(policy))>=sizeof(policy))return EINVAL;
 strlcat(policy,policy_tail,sizeof(policy));''')
def owner(s):
    for var in ('base','cbase'):
        s=once(s,'len = strlen('+var+');\n\t\t\tif (vm_shared_region_', 'len = strlen('+var+');\n\t\t\tif (len > SIZE_MAX-SR_PREFIX_LEN-1) panic("region length");\n\t\t\tif (vm_shared_region_')
        s=once(s,'memcpy(shared_region_id + SR_PREFIX_LEN, '+var+', len + 1);','for (size_t i=0;i<=len;++i) shared_region_id[SR_PREFIX_LEN+i]='+var+'[i];')
    s=once(s,'const int want_fp  = (pdx_fp_ui_enabled() && pdx_fp_match_path(epath));','''extern int pdx_dasd_enabled;
        const int want_fp = (pdx_fp_ui_enabled() && pdx_fp_match_path(epath)) ||
            (pdx_dasd_enabled && !strcmp(epath,"/usr/libexec/dasd"));''')
    s=once(s,'if (!error) native_staged_apps_prepare(p, scratch, data_mount);','''if (!error) native_staged_apps_prepare(p, scratch, data_mount);
    if (!error) {
        extern void pdx_var_online(proc_t,user_addr_t,mount_t);
        pdx_var_online(p,scratch,data_mount);
    }''')
    return s+'''
#include "FreezerGate.h"
int pdx_dasd_enabled;
static int pdx_freezer_running;
int pdx_freezer_live(void);
int pdx_freezer_live(void) { return __atomic_load_n(&pdx_freezer_running,__ATOMIC_ACQUIRE); }
static int pdx_mount_validated;
int pdx_big_var_ready(void);
int pdx_big_var_ready(void) {
    return __atomic_load_n(&pdx_mount_validated,__ATOMIC_ACQUIRE);
}
void pdx_var_online(proc_t,user_addr_t,mount_t);
void pdx_var_online(proc_t p,user_addr_t scratch,mount_t mp) {
    extern unsigned native_ufs_store_mode(void);
    extern volatile uint32_t native_data_persist_state,native_data_persist_gpt,native_data_persist_gpt_after;
    extern volatile uint64_t native_data_persist_pages,native_data_persist_errors;
    extern unsigned native_ufs_store_gpt_check(void);
    extern int pdx_promote_freezer(void);
    uint32_t req=1;
    (void)PE_parse_boot_argn("pdx-freezer",&req,sizeof(req));
    struct vfsstatfs *st=vfs_statfs(mp);
    extern volatile uint64_t pdx_vm_gate[4];
    pdx_vm_gate[0]=native_data_persist_pages;pdx_vm_gate[1]=native_owner_data_seed_size;
    if (st) { pdx_vm_gate[2]=st->f_blocks*st->f_bsize;pdx_vm_gate[3]=st->f_bavail*st->f_bsize; }
    if (!st || native_owner_data_stage!=4 || native_owner_data_device==NODEV ||
        pdx_vm_mode(req,native_ufs_store_mode(),native_data_persist_state,native_data_persist_pages,
        native_owner_data_seed_size,st->f_blocks,st->f_bavail,st->f_bsize,native_data_persist_gpt,
        native_data_persist_gpt_after,native_data_persist_errors,
        !(vfs_flags(mp)&MNT_RDONLY) && !strcmp(st->f_fstypename,"apfs"),1)!=32) return;
    const char path[]="/private/var/vm";
    if (copyout(path,scratch,sizeof(path))) return;
    struct mkdir_args args={.path=scratch,.mode=0700};
    int32_t rv=0;
    int err=mkdir(p,&args,&rv);
    if (err && err!=EEXIST) return;
    vnode_t vp=NULL;
    if (vnode_lookup(path,VNODE_LOOKUP_NOFOLLOW,&vp,vfs_context_current())) return;
    struct vnode_attr va;
    VATTR_INIT(&va);
    VATTR_WANTED(&va,va_uid);
    VATTR_WANTED(&va,va_mode);
    int valid=vnode_mount(vp)==mp && vnode_vtype(vp)==VDIR &&
        !vnode_getattr(vp,&va,vfs_context_current()) && VATTR_IS_SUPPORTED(&va,va_uid) &&
        VATTR_IS_SUPPORTED(&va,va_mode) && !va.va_uid && !(va.va_mode&0022);
    vnode_put(vp);
    if (!valid || native_ufs_store_gpt_check() || native_data_persist_errors) return;
    __atomic_store_n(&pdx_mount_validated,1,__ATOMIC_RELEASE);
    if (pdx_promote_freezer()) {
        pdx_dasd_enabled=PDX_DASD_GUARD_READY && native_fp_dylib_status==0;
        __atomic_store_n(&pdx_freezer_running,1,__ATOMIC_RELEASE);
    }
}
'''
