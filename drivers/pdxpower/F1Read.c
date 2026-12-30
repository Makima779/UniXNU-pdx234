// SPDX-License-Identifier: BSD-2-Clause-Patent
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/proc_internal.h>
#include <sys/vnode_internal.h>
#include <sys/mount_internal.h>
#include <sys/fcntl.h>
#include <sys/stat.h>
#include "F1Load.h"
extern volatile int native_owner_data_status, native_owner_data_stage;
extern volatile uint32_t native_data_persist_state, native_data_persist_gpt, native_data_persist_gpt_after;
extern volatile uint64_t native_data_persist_errors;
extern volatile dev_t native_owner_data_device;
#define F1_ROOT "/private/var/ngpu/fp-ta"
int pdx_f1_mount_ready(void);
int pdx_f1_mount_ready(void) {
    return !native_owner_data_status && native_owner_data_stage==4 &&
           (native_data_persist_state==2 || native_data_persist_state==3) &&
           !native_data_persist_gpt && !native_data_persist_gpt_after &&
           !native_data_persist_errors && native_owner_data_device!=0;
}
static int f1Attr(vnode_t vp,vfs_context_t ctx,int dir,unsigned n) {
    struct vnode_attr a;
    VATTR_INIT(&a);
    VATTR_WANTED(&a,va_mode); VATTR_WANTED(&a,va_uid);
    VATTR_WANTED(&a,va_nlink); VATTR_WANTED(&a,va_data_size);
    if(vnode_getattr(vp,&a,ctx) || !VATTR_IS_SUPPORTED(&a,va_uid) ||
       !VATTR_IS_SUPPORTED(&a,va_mode) || !VATTR_IS_SUPPORTED(&a,va_nlink) ||
       (!dir && !VATTR_IS_SUPPORTED(&a,va_data_size))) return F1Perm;
    vnode_t dev=vfs_devvp(vnode_mount(vp));
    int same=dev && vnode_specrdev(dev)==native_owner_data_device;
    if(dev)vnode_put(dev);
    return f1Policy(dir,vnode_vtype(vp)==(dir?VDIR:VREG),same,a.va_uid,
                    a.va_mode,a.va_nlink,dir?0:a.va_data_size,n);
}
static int f1File(const char *path,uint8_t *dst,unsigned n) {
    int dir=!dst;
    vfs_context_t ctx=vfs_context_kernel();
    vnode_t vp=NULL;
    // XNU vn_open_auth rejects O_NOFOLLOW|O_NOFOLLOW_ANY with EINVAL;
    // O_NOFOLLOW_ANY alone sets NAMEI_NOFOLLOW_ANY (ni_loopcnt=MAXSYMLINKS),
    // rejecting symlinks at every path component including the leaf.
    int flags=FREAD|O_NOFOLLOW_ANY|O_NONBLOCK|(dir?O_DIRECTORY:0);
    int e=vnode_open(path,flags,0,0,&vp,ctx);
    if(e) return e==ENOENT?F1Missing:(e==ELOOP||e==EACCES||e==ENOTDIR||e==EPERM?F1Perm:F1Error);
    int rc=f1Attr(vp,ctx,dir,n);
    if(rc==F1Ok && !dir) {
        int resid=0;
        if(vn_rdwr(UIO_READ,vp,(caddr_t)dst,(int)n,0,UIO_SYSSPACE,0,
            vfs_context_ucred(ctx),&resid,vfs_context_proc(ctx)) || resid) rc=F1Error;
        else rc=f1Attr(vp,ctx,0,n);
    }
    return vnode_close(vp,FREAD,ctx)?F1Error:rc;
}
int pdx_f1_read(unsigned,uint8_t *,unsigned);
int pdx_f1_read(unsigned image,uint8_t *dst,unsigned n) {
    if(!pdx_f1_mount_ready()) return F1Wait;
    if(!dst || !n) return F1Error;
    if(n>0x400000U) return F1Size;
    int rc=f1File(F1_ROOT,NULL,0);
    if(rc!=F1Ok) return rc;
    return f1File(image?F1_ROOT "/egisap.mbn":F1_ROOT "/meta.v1",dst,n);
}
#include "F1Save.inc"
