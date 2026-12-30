// SPDX-License-Identifier: BSD-2-Clause-Patent
// NM-DAILY48: explicit local provisioning of the two files read above, plus reversible
// switches for the degradation test. Only F1_ROOT is ever touched. gFpLock is held.
#define F1_META F1_ROOT "/meta.v1"
#define F1_TA F1_ROOT "/egisap.mbn"
#define F1_HIDDEN F1_ROOT "/meta.off"
extern int pdx_f1_mkdir(const char *,int);
extern int pdx_f3_rename(const char *,const char *);
int pdx_f1_write(unsigned,const uint8_t *,unsigned);
int pdx_f1_switch(int);
unsigned pdx_f1_stat(char *,unsigned);
static int f1Mode(vnode_t vp,vfs_context_t ctx,int mode) {
    struct vnode_attr a;
    VATTR_INIT(&a);
    VATTR_SET(&a,va_mode,mode);VATTR_SET(&a,va_uid,0);VATTR_SET(&a,va_gid,0);
    int e=vnode_setattr(vp,&a,ctx);
    return e?e:VNOP_FSYNC(vp,MNT_WAIT,ctx);
}
static int f1SyncDir(void) {
    vfs_context_t ctx=vfs_context_kernel();
    vnode_t vp=NULL;
    int e=vnode_open(F1_ROOT,FREAD|O_NOFOLLOW_ANY|O_DIRECTORY,0,0,&vp,ctx);
    if(e)return e;
    e=VNOP_FSYNC(vp,MNT_WAIT,ctx);
    int c=vnode_close(vp,FREAD,ctx);
    return e?e:c;
}
// image 0 meta, 1 TA. Returns 0 or a positive errno; 900+F1State for a policy refusal.
int pdx_f1_write(unsigned image,const uint8_t *src,unsigned n) {
    static const char temp[]=F1_ROOT "/new.tmp";
    if(!pdx_f1_mount_ready())return EBUSY;
    if(!src || n!=(image?3563608U:(unsigned)F1MetaBytes))return EINVAL;
    int e=pdx_f1_mkdir("/private/var/ngpu",0755);
    if(e && e!=EEXIST)return e;
    e=pdx_f1_mkdir(F1_ROOT,0700);
    if(e && e!=EEXIST)return e;
    int rc=f1File(F1_ROOT,NULL,0);
    if(rc!=F1Ok)return 900+rc;
    vfs_context_t ctx=vfs_context_kernel();
    vnode_t vp=NULL;
    int resid=0;
    e=vnode_open(temp,FWRITE|O_CREAT|O_TRUNC|O_NOFOLLOW_ANY|O_NONBLOCK,0400,0,&vp,ctx);
    if(e)return e;
    e=vn_rdwr(UIO_WRITE,vp,(caddr_t)(uintptr_t)src,(int)n,0,UIO_SYSSPACE,IO_UNIT|IO_SYNC,
              vfs_context_ucred(ctx),&resid,vfs_context_proc(ctx));
    if(!e && resid)e=EIO;
    if(!e)e=f1Mode(vp,ctx,0400);
    if(!e && (rc=f1Attr(vp,ctx,0,n))!=F1Ok)e=900+rc;
    int c=vnode_close(vp,FWRITE,ctx);
    if(!e)e=c;
    if(!e)e=pdx_f3_rename(temp,image?F1_TA:F1_META);
    return e?e:f1SyncDir();
}
// 0 hide meta, 1 show meta, else chmod meta to that mode (0600 or 0400).
int pdx_f1_switch(int op) {
    if(!pdx_f1_mount_ready())return EBUSY;
    int e;
    if(op==0)e=pdx_f3_rename(F1_META,F1_HIDDEN);
    else if(op==1)e=pdx_f3_rename(F1_HIDDEN,F1_META);
    else {
        if(op!=0600 && op!=0400)return EINVAL;
        vnode_t vp=NULL;
        vfs_context_t ctx=vfs_context_kernel();
        e=vnode_lookup(F1_META,VNODE_LOOKUP_NOFOLLOW,&vp,ctx);
        if(!e){e=vnode_vtype(vp)==VREG?f1Mode(vp,ctx,op):EINVAL;vnode_put(vp);}
    }
    return e?e:f1SyncDir();
}
// Attributes only; file bytes are never printed.
unsigned pdx_f1_stat(char *out,unsigned size) {
    static const char *const path[]={F1_ROOT,F1_TA,F1_META,F1_HIDDEN};
    static const char *const label[]={"dir","ta","meta","off"};
    unsigned k=0;
    vfs_context_t ctx=vfs_context_kernel();
    for(unsigned i=0;i<4 && k<size;++i) {
        vnode_t vp=NULL;
        struct vnode_attr a;
        int w,e=vnode_lookup(path[i],VNODE_LOOKUP_NOFOLLOW,&vp,ctx);
        VATTR_INIT(&a);
        VATTR_WANTED(&a,va_mode);VATTR_WANTED(&a,va_uid);VATTR_WANTED(&a,va_gid);
        VATTR_WANTED(&a,va_nlink);VATTR_WANTED(&a,va_data_size);VATTR_WANTED(&a,va_fileid);
        if(!e){e=vnode_getattr(vp,&a,ctx);vnode_put(vp);}
        if(e)w=snprintf(out+k,size-k,"%s err=%d\n",label[i],e);
        else w=snprintf(out+k,size-k,"%s mode=%o uid=%u gid=%u nlink=%llu size=%llu ino=%llu\n",label[i],a.va_mode&07777,
            a.va_uid,a.va_gid,(uint64_t)a.va_nlink,a.va_data_size,a.va_fileid);
        if(w>0)k+=(unsigned)w;
    }
    return k<size?k:size-1;
}
