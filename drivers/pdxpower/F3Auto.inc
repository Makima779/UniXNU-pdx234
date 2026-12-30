// Local, opt-in provisioning only. This is NOT a KeyMint or TEE-backed key:
// the secret is a root-only APFS file, readable by anyone who can read the
// data volume. gFpLock serializes checkpoint I/O. Never replace a secret or
// create one beside a current, partial or quarantined record.
#include <kern/clock.h>
// The packaged ADT carries a fixed /chosen/random-seed. Defer creation until
// the kernel PRNG has mixed interrupt timing for a while after boot.
enum { F3_AUTO_MIN_UPTIME_S=300 };
static int f3_absent(const char *name, vfs_context_t ctx) {
    vnode_t v=NULL;
    int err=vnode_lookup(name,VNODE_LOOKUP_NOFOLLOW,&v,ctx);
    if(!err)vnode_put(v);
    return err==ENOENT;
}

// 0: secret present, continue. 1: no persistence for this call (RAM only),
// retry later. -1: refuse persistence for the rest of this boot.
static int f3_provision(int save,const char *record,const char *partial) {
    static int seen;
    vfs_context_t ctx=vfs_context_kernel();
    if(!f3_absent(f3_secret_path,ctx)){ seen=1;return 0; }
    if(seen || !f3_absent(record,ctx) || !f3_absent(partial,ctx) ||
       !f3_absent("/private/var/.pdx-f3b-v1.bad",ctx))return -1;
    uint64_t ns=0;
    absolutetime_to_nanoseconds(mach_absolute_time(),&ns);
    if(!save || ns<(uint64_t)F3_AUTO_MIN_UPTIME_S*NSEC_PER_SEC)return 1;

    // Check the directory before O_EXCL and the actual vnode again before I/O.
    vnode_t dir=NULL;
    if(vnode_lookup("/private/var",VNODE_LOOKUP_NOFOLLOW,&dir,ctx))return -1;
    int ok=vnode_vtype(dir)==VDIR && f3_owner_mount(dir);
    vnode_put(dir);
    if(!ok)return -1;
    uint8_t bytes[32]={0},check[32]={0};
    int result=-1,resid=0;
    vnode_t vp=NULL;
    // Hardware identity must work before anything is created.
    if(f3_device_digest(check))goto out;
    read_random(bytes,sizeof(bytes));
    if(!f3_material_ok(bytes))goto out;
    if(vnode_open(f3_secret_path,FWRITE|O_CREAT|O_EXCL|O_NOFOLLOW|O_NONBLOCK,
                  0400,0,&vp,ctx))goto out;
    // From here a file exists. Any failure leaves it for manual removal and
    // keeps persistence off; it is never rewritten automatically.
    seen=1;
    ok=f3_secret_vnode(vp,ctx,0) &&
       !vn_rdwr(UIO_WRITE,vp,(caddr_t)bytes,32,0,UIO_SYSSPACE,IO_UNIT|IO_SYNC,
                vfs_context_ucred(ctx),&resid,vfs_context_proc(ctx)) && !resid &&
       !VNOP_FSYNC(vp,MNT_WAIT,ctx);
    if(vnode_close(vp,FWRITE,ctx) || !ok)goto out;
    if(f3_read_secret(check))goto out;
    unsigned diff=0;
    for(unsigned i=0;i<32;++i)diff|=check[i]^bytes[i];
    if(!diff)result=0;
out:
    f3_wipe(check,sizeof(check));f3_wipe(bytes,sizeof(bytes));
    return result;
}
