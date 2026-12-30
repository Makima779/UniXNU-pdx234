// The kernel table (kernel/PdxHotCdh.c, unchanged) with user-space stand-ins: commands, limits, lookup, sysctl handler, HOTCDH, threads.
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef pthread_mutex_t lck_spin_t;
#define LCK_GRP_DECLARE(a,b) int a __attribute__((unused))
#define LCK_SPIN_DECLARE(a,g) lck_spin_t a=PTHREAD_MUTEX_INITIALIZER
#define lck_spin_lock pthread_mutex_lock
#define lck_spin_unlock pthread_mutex_unlock
struct sysctl_req { char *oldptr; size_t oldlen; const char *newptr; size_t newlen; };
#define SYSCTL_HANDLER_ARGS (void *oidp,void *arg1,int arg2,struct sysctl_req *req)
#define SYSCTL_OUT(r,p,n) ((r)->oldptr ? (n)>(r)->oldlen ? ENOMEM : (memcpy((r)->oldptr,p,n),0) : 0)
#define SYSCTL_IN(r,p,n) (memcpy(p,(r)->newptr,n),0)
#define SYSCTL_PROC(...) _Static_assert(1,"")
static int root=1;
#define kauth_cred_get() 0
#define kauth_cred_issuser(x) ((void)(x),root)
#define PDX_HOT_ANCHOR 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20
// Overlay stand-in: one name, a vnode with an I/O count; purge and recycle are counted and must happen under that count.
struct vnode { int io,reg,purged,recycled; const char *fs; };
typedef struct vnode *vnode_t;
#define NULLVP ((vnode_t)0)
#define MFSNAMELEN 15
#define VNODE_LOOKUP_NOFOLLOW 1
#define vfs_context_current() 0
static struct vnode node; static const char *node_path; static int node_error,lookups;
static int vnode_lookup(const char *p,int flags,vnode_t *v,int ctx) { (void)ctx; assert(flags==VNODE_LOOKUP_NOFOLLOW); lookups++; if(node_error) return node_error; if(!node_path || strcmp(p,node_path)) return ENOENT; node.io++; *v=&node; return 0; }
static void vnode_put(vnode_t v) { assert(v->io-->0); }
static void vnode_vfsname(vnode_t v,char *b) { strcpy(b,v->fs); }
static int vnode_isreg(vnode_t v) { return v->reg; }
static void cache_purge(vnode_t v) { assert(v->io==1); v->purged++; }
static int vnode_recycle(vnode_t v) { assert(v->io==1); v->recycled++; return 0; }
#include "../kernel/PdxHotCdh.c"
static int set(const char *s,size_t n);
static void flush_checks(void) {
    char s[400]="flush:/usr/lib/"; int n;
    node=(struct vnode){0,1,0,0,"bindfs"}; node_path="/usr/lib/a.dylib";
    assert(!set("flush:/usr/lib/a.dylib",22) && node.purged==1 && node.recycled==1 && !node.io);
    assert(!set("flush:/usr/lib/a.dylib\n",24) && node.purged==2 && !node.io); // with the final zero and a newline
    assert(!set("flush:/usr/lib/none",19) && node.purged==2);
    node_path="/usr/libexec/t"; assert(!set("flush:/usr/libexec/t",20) && node.purged==3);
    node.fs="apfs"; assert(!set("flush:/usr/libexec/t",20) && node.purged==3 && !node.io); // the sealed volume is never touched
    node.fs="bindfs"; node.reg=0; assert(!set("flush:/usr/libexec/t",20) && node.purged==3 && node.recycled==3 && !node.io); // nor a directory
    node_error=EACCES; assert(set("flush:/usr/libexec/t",20)==EACCES); node_error=0;
    n=lookups; const char *bad[]={"flush:","flush:/","flush:/usr/lib","flush:/private/var/x","flush:usr/lib/x","flush:/System/x","FLUSH:/usr/lib/x"};
    for(unsigned i=0;i<sizeof bad/sizeof *bad;i++) assert(set(bad[i],strlen(bad[i]))==EINVAL);
    memset(s+15,'a',sizeof s-15); assert(!set(s,255) && set(s,256)==EINVAL && lookups==n+1);
}

static int set(const char *s,size_t n) { struct sysctl_req r={0,0,s,n}; return pdx_hot_sysctl(0,0,0,&r); }
static const char *get(void) { static char b[PDX_HOTCDH_TEXT]; struct sysctl_req r={b,sizeof b,0,0}; assert(!pdx_hot_sysctl(0,0,0,&r)); return b; }
static void name(char *s,const char *op,unsigned i) { sprintf(s,"%s%038x%02x",op,i,i&255); }
static void hash(uint8_t *h,unsigned i) { char s[48]; name(s,"",i); for(unsigned k=0;k<20;k++) { unsigned v; sscanf(s+2*k,"%2x",&v); h[k]=(uint8_t)v; } }
static void *hammer(void *arg) {
    unsigned id=(unsigned)(uintptr_t)arg; char s[64],o[768]; uint8_t h[20],a[20];
    for(unsigned i=0;i<20000;i++) {
        unsigned v=id*100+i%5+1; name(s,i&1 ? "del:" : "add:",v); int e=set(s,44); assert(!e || e==ENOSPC || e==ENOENT);
        hash(h,v); if(pdx_hot_lookup(h,a)) assert(a[0]==1 && a[19]==20);
        if(!(i%64)) assert(pdx_hot_ctl(" LIST",o,sizeof o)>10 && !strncmp(o,"OK slots=16 used=",17));
    }
    return NULL;
}
int main(void) {
    char s[64],o[768]; uint8_t h[20],a[20]={0};
    assert(!strcmp(get(),"slots=16 used=0\n")); hash(h,1); assert(!pdx_hot_lookup(h,a) && !a[0]);
    for(unsigned i=1;i<=16;i++) { name(s,"add:",i); assert(!set(s,44) && !set(s,45)); } // twice: no second slot; a final zero is accepted
    name(s,"add:",17); assert(set(s,44)==ENOSPC && !strncmp(get(),"slots=16 used=16\n",17) && strlen(get())==17+16*41);
    for(unsigned i=1;i<=16;i++) { hash(h,i); memset(a,0,20); assert(pdx_hot_lookup(h,a) && a[0]==1 && a[19]==20); for(int b=0;b<160;b++) { h[b/8]^=(uint8_t)(1<<b%8); assert(!pdx_hot_lookup(h,a)); h[b/8]^=(uint8_t)(1<<b%8); } }
    name(s,"del:",5); assert(!set(s,44) && set(s,44)==ENOENT); hash(h,5); assert(!pdx_hot_lookup(h,a)); hash(h,16); assert(pdx_hot_lookup(h,a));
    const char *bad[]={"","add:","add","clear ","clea","CLEAR","add:0000000000000000000000000000000000000000","add:000000000000000000000000000000000000000g","add:000000000000000000000000000000000000000A","ADD:0000000000000000000000000000000000000101","sub:0000000000000000000000000000000000000101","add:00000000000000000000000000000000000001010","add 0000000000000000000000000000000000000101"};
    for(unsigned i=0;i<sizeof bad/sizeof *bad;i++) assert(set(bad[i],strlen(bad[i]))==EINVAL);
    char big[4096]; memset(big,'a',sizeof big); assert(set(big,sizeof big)==EINVAL && set(big,47)==EINVAL && set(big,48)==EINVAL);
    root=0; assert(set("clear",5)==EPERM); struct sysctl_req r={big,sizeof big,0,0}; assert(pdx_hot_sysctl(0,0,0,&r)==EPERM && big[0]=='a'); root=1;
    r.oldlen=3; assert(pdx_hot_sysctl(0,0,0,&r)==ENOMEM);
    assert(!set("clear\n",6) && !strcmp(get(),"slots=16 used=0\n")); hash(h,16); assert(!pdx_hot_lookup(h,a));
    name(s," ADD ",33); assert(pdx_hot_ctl(s,o,sizeof o)>0 && !strncmp(o,"OK slots=16 used=1\n",19)); strcat(s,"\r\n"); s[1]='D'; s[2]='E'; s[3]='L'; assert(pdx_hot_ctl(s,o,sizeof o)>0 && !strcmp(o,"OK slots=16 used=0\n"));
    pdx_hot_ctl(s,o,sizeof o); assert(!strncmp(o,"ERR HOTCDH errno=2\n",19)); pdx_hot_ctl(" CLEAR",o,sizeof o); assert(!strncmp(o,"OK",2)); pdx_hot_ctl("",o,sizeof o); assert(!strncmp(o,"ERR",3)); pdx_hot_ctl(" LISTX",o,sizeof o); assert(!strncmp(o,"ERR",3)); assert(!pdx_hot_ctl(" LIST",o,64));
    flush_checks(); assert(!strcmp(get(),"slots=16 used=0\n"));
    pthread_t t[4]; for(uintptr_t i=0;i<4;i++) assert(!pthread_create(&t[i],0,hammer,(void *)(i+1)));
    for(int i=0;i<4;i++) pthread_join(t[i],0);
    puts("kernel table, overlay flush PASS"); return 0;
}
