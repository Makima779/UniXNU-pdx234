// PDX_F3B_AUTO_SECRET=0 never creates the local secret. Mode 1 additionally
// permits one exclusive first-save creation, independent of any TEE path.
static const char f3_secret_path[]="/private/var/.pdx-f3-secret-v1";
static int f3_owner_mount(vnode_t vp) {
    vnode_t dev=vfs_devvp(vnode_mount(vp));
    int same=dev && vnode_specrdev(dev)==native_owner_data_device;
    if(dev)vnode_put(dev);
    return same;
}
static int f3_secret_vnode(vnode_t vp,vfs_context_t ctx,unsigned size) {
    struct vnode_attr va;
    VATTR_INIT(&va);
    VATTR_WANTED(&va,va_uid);VATTR_WANTED(&va,va_mode);
    VATTR_WANTED(&va,va_nlink);VATTR_WANTED(&va,va_data_size);
    return f3_owner_mount(vp) && vnode_vtype(vp)==VREG && !vnode_getattr(vp,&va,ctx) &&
       VATTR_IS_SUPPORTED(&va,va_uid) && VATTR_IS_SUPPORTED(&va,va_mode) &&
       VATTR_IS_SUPPORTED(&va,va_nlink) && VATTR_IS_SUPPORTED(&va,va_data_size) &&
       va.va_uid==0 && (va.va_mode&07777)==0400 && va.va_nlink==1 && va.va_data_size==size;
}
static int f3_read_secret(uint8_t secret[32]) {
    vfs_context_t ctx=vfs_context_kernel();
    vnode_t vp=NULL;
    if(vnode_open(f3_secret_path,FREAD|O_NOFOLLOW|O_NONBLOCK,0,0,&vp,ctx))return -1;
    int rc=-1,resid=0;
    if(f3_secret_vnode(vp,ctx,32) &&
       !vn_rdwr(UIO_READ,vp,(caddr_t)secret,32,0,UIO_SYSSPACE,0,
                vfs_context_ucred(ctx),&resid,vfs_context_proc(ctx)) && !resid)rc=0;
    return vnode_close(vp,FREAD,ctx)?-1:rc;
}

extern int pdx_f3_identity(uint8_t [257],unsigned *);
static int f3_device_digest(uint8_t id[32]) {
    uint8_t raw[257]={0};
    unsigned n=0;
    int rc=pdx_f3_identity(raw,&n);
    if(!rc && n>=10 && n<=sizeof(raw))ccdigest(ccsha256_di(),n,raw,id);
    else rc=-1;
    f3_wipe(raw,sizeof(raw));
    return rc;
}
#include "F3HwKeys.h"
#if PDX_F3B_AUTO_SECRET
#include "F3Auto.inc"
#endif
