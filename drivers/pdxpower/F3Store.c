#include <sys/param.h>
#include <sys/random.h>
// Volatile byte loop supplies explicit_bzero semantics on this XNU target.
static void f3_wipe(void *p,unsigned long n){volatile unsigned char *q=p;while(n--)*q++=0;}
#include <sys/systm.h>
#include <sys/proc_internal.h>
#include <sys/vnode_internal.h>
#include <sys/mount_internal.h>
#include <sys/fcntl.h>
#include <sys/stat.h>
#include <libkern/crypto/aes.h>
#include <libkern/crypto/rand.h>
#include <corecrypto/cchmac.h>
#include <corecrypto/ccsha2.h>
#include <kern/kalloc.h>
static void f3_nonce(uint8_t *p){read_random(p,12);}
static void f3_mac(const uint8_t *k,const uint8_t *p,unsigned n,uint8_t *tag) {
    cchmac(ccsha256_di(),32,k,n,p,tag);
}
static int f3_ctr(const uint8_t *key,const uint8_t *nonce,uint8_t *p,unsigned n) {
    aes_encrypt_ctx *ctx=kalloc_data(sizeof(*ctx),Z_WAITOK|Z_ZERO);
    if(!ctx)return 0;
    uint8_t ctr[16]={0},stream[16]={0};
    memcpy(ctr,nonce,12);
    int ok=aes_encrypt_key256(key,ctx)==0;
    for(unsigned j=0;ok && n;++j) {
        for(unsigned i=0;i<4;++i)ctr[15-i]=(uint8_t)(j>>(8*i));
        if(aes_encrypt(ctr,stream,ctx)){ok=0;break;}
        for(unsigned i=0;n && i<16;++i,--n)*p++^=stream[i];
    }
    f3_wipe(stream,sizeof(stream));f3_wipe(ctx,sizeof(*ctx));
    kfree_data(ctx,sizeof(*ctx));return ok;
}

extern unsigned native_ufs_store_mode(void);
extern volatile int native_owner_data_status,native_owner_data_stage;
extern volatile uint32_t native_data_persist_state,native_data_persist_gpt,native_data_persist_gpt_after;
extern volatile uint64_t native_data_persist_errors;
extern volatile dev_t native_owner_data_device;
extern uint8_t native_owner_data_seed_sha256[32];
// Bind during early initialization only. NULL selects RAM only. Never
// substitute the public ECID, a boot nonce, GK handle, or an embedded key.
#if PDX_F3B_HW_KEYS
#ifdef PDX_HOST_TEST
#error "Never build host fixtures into F3Store"
#endif
#include "F3Source.inc"
static int (*const pdx_f3_keys)(uint8_t [64])=f3_provider;
static int f3_disabled;
#else
SECURITY_READ_ONLY_LATE(int (*pdx_f3_keys)(uint8_t [64]));
#endif
#include "F3Seal.h"
static const char path[]="/private/var/.pdx-f3b-v1";
static const char temp[]="/private/var/.pdx-f3b-v1.tmp";
extern int pdx_f3_rename(const char *,const char *);
// Secret file attributes only (never content): "f3 avail sec size mode ino ctime prov".
static volatile int f3_prov_last=9;
unsigned pdx_f3_report(char *,unsigned);
int pdx_f3_provision_idle(void);
static int f3_store_ok(void) {
    return !native_owner_data_status && native_owner_data_stage==4 &&
       (native_data_persist_state==2 || native_data_persist_state==3) &&
       !native_data_persist_gpt && !native_data_persist_gpt_after && !native_data_persist_errors;
}
int pdx_f3_available(void);
int pdx_f3_available(void) {
#if PDX_F3B_HW_KEYS
    return PDX_F3B==1 && native_ufs_store_mode()==2 &&
           !__atomic_load_n(&f3_disabled,__ATOMIC_ACQUIRE);
#else
    return PDX_F3B==1 && native_ufs_store_mode()==2 && pdx_f3_keys!=NULL;
#endif
}
void pdx_f3_quarantine(void);
void pdx_f3_quarantine(void) {
    if (pdx_f3_rename(path,"/private/var/.pdx-f3b-v1.bad"))
        printf("F3b: cannot isolate invalid record\n");
}
int pdx_f3_io(int,uint8_t *,unsigned *);
int pdx_f3_io(int save,uint8_t *buf,unsigned *len) {
    if (!len) return -1;
    if (!pdx_f3_available()) { *len=0; return 0; }
    if( native_owner_data_status || native_owner_data_stage!=4 ||
       (native_data_persist_state!=2 && native_data_persist_state!=3) ||
       native_data_persist_gpt || native_data_persist_gpt_after || native_data_persist_errors ||
       !buf || *len>F3_MAX)return -1;
    uint8_t keys[64]={0};
    int result=-1,resid=0;
    vnode_t vp=NULL;
    vfs_context_t ctx=vfs_context_kernel();
    int flags=(save?FWRITE|O_CREAT:FREAD)|O_NOFOLLOW;
#if PDX_F3B_HW_KEYS && PDX_F3B_AUTO_SECRET
    int provision=f3_provision(save,path,temp);
    if(provision) {
        if(provision<0)__atomic_store_n(&f3_disabled,1,__ATOMIC_RELEASE);
        *len=0;result=0;goto done;
    }
#endif
    if(pdx_f3_keys(keys)!=0) {
#if PDX_F3B_HW_KEYS
        // Never overwrite an existing checkpoint after a transient failed load.
        __atomic_store_n(&f3_disabled,1,__ATOMIC_RELEASE);
        *len=0;result=0;
#endif
        goto done;
    }
    unsigned enc=0,mac=0,distinct=0;
    for(unsigned i=0;i<32;++i) {
        enc|=keys[i];mac|=keys[i+32];distinct|=keys[i]^keys[i+32];
    }
    if(!enc || !mac || !distinct)goto done;
#if PDX_F3B_HW_KEYS
    // Serialized by gFpLock. Refuse mid-session changes of either input even
    // when the next operation is a save (no old MAC would be checked then).
    if(!f3_same_epoch(keys)) {
        __atomic_store_n(&f3_disabled,1,__ATOMIC_RELEASE);
        *len=0;result=0;goto done;
    }
#endif
    int invalid=0;
    int err=vnode_open(save?temp:path,flags,0600,0,&vp,ctx);
    if(err){if(!save && err==ENOENT){*len=0;result=0;}goto done;}
    struct vnode_attr va;
    VATTR_INIT(&va);VATTR_WANTED(&va,va_uid);VATTR_WANTED(&va,va_mode);
    VATTR_WANTED(&va,va_nlink);VATTR_WANTED(&va,va_data_size);
    vnode_t dev=vfs_devvp(vnode_mount(vp));
    int same=dev && vnode_specrdev(dev)==native_owner_data_device;
    if(dev)vnode_put(dev);
    if(!same || vnode_vtype(vp)!=VREG || vnode_getattr(vp,&va,ctx) ||
       !VATTR_IS_SUPPORTED(&va,va_uid) || !VATTR_IS_SUPPORTED(&va,va_mode) ||
       !VATTR_IS_SUPPORTED(&va,va_nlink) || !VATTR_IS_SUPPORTED(&va,va_data_size) ||
       va.va_uid || (va.va_mode&077) || va.va_nlink!=1)goto close;
    if(!save) {
        if(va.va_data_size<F3_OVER+64 || va.va_data_size>F3_MAX+F3_OVER){invalid=1;goto close;}
        *len=(unsigned)va.va_data_size-F3_OVER;
    } else if(!f3_seal(1,buf,*len,keys,native_owner_data_seed_sha256))goto close;
    if(vn_rdwr(save?UIO_WRITE:UIO_READ,vp,(caddr_t)buf,(int)(*len+F3_OVER),0,
        UIO_SYSSPACE,save?IO_UNIT|IO_SYNC:0,vfs_context_ucred(ctx),&resid,vfs_context_proc(ctx)) || resid)goto close;
    if(save) {
        VATTR_INIT(&va);VATTR_SET(&va,va_data_size,*len+F3_OVER);
        if(vnode_setattr(vp,&va,ctx) || VNOP_FSYNC(vp,MNT_WAIT,ctx))goto close;
    } else if(!f3_seal(0,buf,*len,keys,native_owner_data_seed_sha256)){invalid=1;goto close;}
    result=0;
close:
    if(vnode_close(vp,save?FWRITE:FREAD,ctx))result=-1;
    else if(invalid) {
#if PDX_F3B_HW_KEYS
        // Wrong epoch/identity cannot be distinguished from tampering.
        // Preserve ciphertext, inhibit saving RAM state for this boot.
        __atomic_store_n(&f3_disabled,1,__ATOMIC_RELEASE);
#else
        pdx_f3_quarantine();
#endif
        *len=0;result=0;
    }
    else if(save && !result && pdx_f3_rename(temp,path)) result=-1;
done:
    f3_wipe(keys,sizeof(keys));return result;
}

// gFpLock held. Creates the local secret once, >=300 s after boot, under the
// very same refusal rules as the first save. 0 present, 1 retry later, -1 off.
int pdx_f3_provision_idle(void) {
#if PDX_F3B_HW_KEYS && PDX_F3B_AUTO_SECRET
    if(!pdx_f3_available())return f3_prov_last=-1;
    if(!f3_store_ok())return f3_prov_last=1;
    int rc=f3_provision(1,path,temp);
    if(rc<0)__atomic_store_n(&f3_disabled,1,__ATOMIC_RELEASE);
    return f3_prov_last=rc;
#else
    return f3_prov_last=-1;
#endif
}
unsigned pdx_f3_report(char *out,unsigned size) {
    int n=0;
#if PDX_F3B_HW_KEYS
    vfs_context_t ctx=vfs_context_kernel();
    vnode_t vp=NULL;
    struct vnode_attr va;
    int err=vnode_lookup(f3_secret_path,VNODE_LOOKUP_NOFOLLOW,&vp,ctx);
    VATTR_INIT(&va);
    if(!err) {
        VATTR_WANTED(&va,va_mode);VATTR_WANTED(&va,va_data_size);VATTR_WANTED(&va,va_fileid);VATTR_WANTED(&va,va_create_time);VATTR_WANTED(&va,va_modify_time);
        int strict=f3_secret_vnode(vp,ctx,32);
        err=vnode_getattr(vp,&va,ctx);
        vnode_put(vp);
        n=snprintf(out,size,"F3 avail=%d prov=%d secret=1 strict=%d mode=%o size=%llu ino=%llu ctime=%ld mtime=%ld err=%d\n",pdx_f3_available(),f3_prov_last,strict,
            va.va_mode&07777,va.va_data_size,va.va_fileid,(long)va.va_create_time.tv_sec,(long)va.va_modify_time.tv_sec,err);
    } else
#endif
        n=snprintf(out,size,"F3 avail=%d prov=%d secret=0\n",pdx_f3_available(),f3_prov_last);
    return n<0?0:(unsigned)n<size?(unsigned)n:size-1;
}
