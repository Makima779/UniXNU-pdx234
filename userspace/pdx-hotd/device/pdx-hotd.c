// Diagnostic session, version 3. --serve makes its own key; RUN starts fixed test tools, never a shell. Nothing runs on a timer while idle.
// v2 requests keep their formats. v3.h adds screen, hot push, process, file and telemetry requests.
#define _GNU_SOURCE
#include "frame.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <netinet/tcp.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#ifdef __APPLE__
#include <CommonCrypto/CommonHMAC.h>
#include <CommonCrypto/CommonDigest.h>
#include <sys/sysctl.h>
#else
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <sys/utsname.h>
#endif
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <sys/statvfs.h>
#include <sys/wait.h>
#include <strings.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#ifdef __APPLE__
#define WORK "/private/var/tmp"
#define KEYFILE WORK "/pdx_hotd.key"
#else
#define LAB_BASE "./work/pdx-hotd"
#endif
// Service directory and off switch. The lab build takes any private directory under LAB_BASE, so several can run side by side.
static char work_dir[256],off_path[300],lab_root[PATH_MAX];
static int store_fd;
enum { LIMIT=256*1024*1024, WORKERS=4, FILES=256, PREFIX=64+1+4, TAG=32 };
static int listener, active[WORKERS]={-1,-1,-1,-1}, stopping;
static pthread_mutex_t lock=PTHREAD_MUTEX_INITIALIZER;
static unsigned char secret[32];
static time_t started;
static time_t now(void) {
    struct timespec ts;
    if(clock_gettime(CLOCK_MONOTONIC,&ts)) abort();
    return ts.tv_sec;
}
static int disabled(void) {
    struct stat st;
    if(!lstat(off_path,&st) || errno!=ENOENT) return 1;
#ifdef __APPLE__
    char args[4096]={0};
    size_t n=sizeof args-1;
    if(!sysctlbyname("kern.bootargs",args,&n,NULL,0)) {
        char *save=NULL;
        for(char *p=strtok_r(args," \t",&save);p;p=strtok_r(NULL," \t",&save))
            if(!strcmp(p,"pdx-hotd=0")) return 1;
    } else return 1; // Fail closed if boot policy cannot be determined.
#endif
    return 0;
}
static atomic_int interrupted; // set by the signal handler and by a worker that finds the off switch
// Written once to end the service and never drained, so it wakes every thread that polls it. Nothing here runs on a timer while idle.
static int quit[2]={-1,-1};
static void stop(int signum) {
    int saved=errno;
    (void)signum; interrupted=1;
    ssize_t k=write(quit[1],"q",1); (void)k;
    errno=saved;
}
typedef struct {
    int fd;
    unsigned n;
    uint32_t seq;
    unsigned char wire[PREFIX+HEADER+CHUNK+1];
    unsigned char *data;
} Conn;

static int exact(int fd,void *p,size_t n,int sending) {
    unsigned char *b=p;
    while(n) {
        ssize_t k=sending ? send(fd,b,n,0) : recv(fd,b,n,0);
        if(k<=0) return 0;
        n-=(size_t)k; b+=k;
    }
    return 1;
}
static int mac(Conn *s,unsigned char direction,unsigned n,unsigned char *out) {
    if(s->seq==UINT32_MAX) return 0;
    s->wire[64]=direction;
    write32(s->wire+65,s->seq++);
#ifdef __APPLE__
    CCHmac(kCCHmacAlgSHA256,secret,sizeof secret,s->wire,PREFIX+HEADER+n,out);
    return 1;
#else
    unsigned size=0;
    return HMAC(EVP_sha256(),secret,sizeof secret,s->wire,PREFIX+HEADER+n,out,&size)!=NULL && size==TAG;
#endif
}
static int sendf(Conn *s,unsigned op,const void *data,unsigned n) {
    unsigned char *h=s->wire+PREFIX,tag[TAG];
    if(n>CHUNK) return 0;
    if(n && data!=s->data) memcpy(s->data,data,n);
    frame(h,op,s->data,n);
    return mac(s,'S',n,tag) && exact(s->fd,h,HEADER+n,1) && exact(s->fd,tag,TAG,1);
}
static unsigned receive(Conn *s) {
    unsigned char *h=s->wire+PREFIX,tag[TAG],want[TAG];
    if(!exact(s->fd,h,HEADER,0) || !valid(h)) return 0;
    s->n=read32(h+8);
    s->data[s->n]=0;
    if(!exact(s->fd,s->data,s->n,0) || !exact(s->fd,tag,TAG,0) || !mac(s,'C',s->n,want)) return 0;
#ifdef __APPLE__
    if(timingsafe_bcmp(tag,want,TAG)) return 0;
#else
    if(CRYPTO_memcmp(tag,want,TAG)) return 0;
#endif
    if(read32(h+12)!=checksum(h,s->data,s->n)) return 0;
    return read32(h+4);
}
static void fail(Conn *s) { sendf(s,ERROR,"rejected",8); }
#include "diagnostics.h"
extern int memorystatus_control(uint32_t,int32_t,uint32_t,void *,size_t);
static int name_ok(const char *name,size_t n) {
    const char *chars="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-";
    return n>0 && n<=96 && name[0]!='.' && strspn(name,chars)==n && !strstr(name,"..");
}
static int eligible(const struct stat *st) {
    return S_ISREG(st->st_mode) && st->st_nlink==1 && st->st_uid==geteuid() &&
           st->st_size>=0 && st->st_size<=LIMIT;
}
static unsigned list(char *out) {
    DIR *d=opendir(".");
    if(!d) return FILES;
    unsigned n=0;
    struct dirent *p;
    while((p=readdir(d))) {
        struct stat st;
        if(!name_ok(p->d_name,strlen(p->d_name)) || lstat(p->d_name,&st) || !eligible(&st)) continue;
        if(n>=FILES) break;
        if(out) out+=sprintf(out,"%s\n",p->d_name);
        ++n;
    }
    closedir(d);
    return n;
}
static int ingest(Conn *s,FILE *f,unsigned n) {
    while(n) {
        if(receive(s)!=DATA || !s->n || s->n>n) return 0;
        if(f && fwrite(s->data,1,s->n,f)!=s->n) return 0;
        n-=s->n;
    }
    return receive(s)==END && !s->n;
}
// lock covers the short reservation and publication phases only.
static char reserved[WORKERS][97];
static int held(const char *name) {
    for(int i=0;i<WORKERS;i++) if(!strcasecmp(reserved[i],name)) return 1;
    return 0;
}
static int checkpoint_exists(const char *name) {
    char path[128];
    struct stat st;
    const char *suffix[]={"idx","bak","dat","tmp"};
    for(unsigned i=0;i<4;i++) {
        snprintf(path,sizeof path,".r2-%s.%s",name,suffix[i]);
        if(!lstat(path,&st) || errno!=ENOENT) return 1;
    }
    return 0;
}
static void put(Conn *s,const char *name,unsigned n) {
    char tmp[]=".part-XXXXXX";
    int fd=mkstemp(tmp);
    if(fd<0) { fail(s); return; }
    FILE *f=fdopen(fd,"wb");
    if(!f) { close(fd); unlink(tmp); fail(s); return; }
    int done=sendf(s,OK,NULL,0) && ingest(s,f,n);
    if(fclose(f)) done=0;
    pthread_mutex_lock(&lock);
    struct stat st;
    int allowed=!lstat(name,&st) ? eligible(&st) : errno==ENOENT && list(NULL)<FILES;
    if(done && allowed && !held(name) && !checkpoint_exists(name)) done=!rename(tmp,name);
    else done=0;
    pthread_mutex_unlock(&lock);
    if(!done) { unlink(tmp); fail(s); return; }
    sendf(s,END,NULL,0);
}
static void emit(Conn *s,FILE *f,unsigned n) {
    unsigned char size[4];
    write32(size,n);
    if(!sendf(s,OK,size,4)) return;
    memset(s->data,0,CHUNK);
    while(n) {
        unsigned k=n>CHUNK ? CHUNK : n;
        if(f && fread(s->data,1,k,f)!=k) { fail(s); return; }
        if(!sendf(s,DATA,s->data,k)) return;
        n-=k;
    }
    sendf(s,END,NULL,0);
}
static int digest_prefix(Conn *s,FILE *f,unsigned count,unsigned char digest[32]) {
    if(fseek(f,0,SEEK_SET)) return 0;
#ifdef __APPLE__
    CC_SHA256_CTX ctx;
    int good=CC_SHA256_Init(&ctx);
#else
    EVP_MD_CTX *ctx=EVP_MD_CTX_new();
    unsigned len=0;
    int good=ctx && EVP_DigestInit_ex(ctx,EVP_sha256(),NULL);
#endif
    while(good && count) {
        unsigned n=count>CHUNK ? CHUNK : count;
        if(fread(s->data,1,n,f)!=n) { good=0; break; }
#ifdef __APPLE__
        good=CC_SHA256_Update(&ctx,s->data,n);
#else
        good=EVP_DigestUpdate(ctx,s->data,n);
#endif
        count-=n;
    }
#ifdef __APPLE__
    good=good && !ferror(f) && CC_SHA256_Final(digest,&ctx);
#else
    good=good && !ferror(f) && EVP_DigestFinal_ex(ctx,digest,&len) && len==32;
    EVP_MD_CTX_free(ctx);
#endif
    return good;
}
static void stat_object(Conn *s,FILE *f,struct stat st) {
    unsigned char digest[32];
    if(!digest_prefix(s,f,(unsigned)st.st_size,digest)) { fail(s); return; }
    char hex[65],buf[256];
    for(unsigned i=0;i<sizeof digest;i++) sprintf(hex+2*i,"%02x",digest[i]);
    int k=snprintf(buf,sizeof buf,"{\"size\":%lld,\"mode\":\"%03o\",\"mtime\":%lld,\"sha256\":\"%s\"}",
        (long long)st.st_size,st.st_mode&0777,(long long)st.st_mtime,hex);
    sendf(s,OK,buf,(unsigned)k);
}
#include "resume.h"
#include "syslog_stream.h"
#include "v3.h"
static void session(Conn *s) {
    s->data=s->wire+PREFIX+HEADER;
    s->seq=0;
    if(!exact(s->fd,s->wire,32,0)) return;
    arc4random_buf(s->wire+32,32);
    if(!exact(s->fd,s->wire+32,32,1) || receive(s)!=AUTH || s->n!=0) return;
    if(!sendf(s,OK,NULL,0)) return;
    unsigned op=receive(s);
    if(op==RPUT || op==RGET) { resume_request(s,op); return; }
    if(op==SPUT || op==SGET) { selective_request(s,op); return; }
    if(op==CHECKPOINT) { checkpoint_request(s); return; }
    if(!op) return;
    if(op==RUN) { run_tool(s); return; }
    if(op==SYSLOG) { syslog_session(s); return; }
    if(op>SYSLOG) { v3_request(s,op); return; }
    if(op==SYSREAD) { sysread(s); return; }
    if(op==PS && !s->n) { processes(s); return; }
    if(op==PING && !s->n) { ping(s); return; }
    if(op==LS && !s->n) {
        char names[FILES*256+1]={0};
        pthread_mutex_lock(&lock);
        list(names);
        pthread_mutex_unlock(&lock);
        sendf(s,OK,names,(unsigned)strlen(names)); return;
    }
    if((op==TX || op==RX) && s->n==4 && read32(s->data)<=LIMIT) {
        unsigned n=read32(s->data);
        if(op==TX) emit(s,NULL,n);
        else if(sendf(s,OK,NULL,0) && ingest(s,NULL,n)) sendf(s,END,NULL,0);
        return;
    }
    if((op!=STAT && op!=GET && op!=PUT) || s->n<=8 ||
       !name_ok((char*)s->data+8,s->n-8)) { fail(s); return; }
    unsigned offset=read32(s->data),n=read32(s->data+4);
    char name[97];
    memcpy(name,s->data+8,s->n-7);
    if(op==PUT) {
        if(!offset && n<=LIMIT) put(s,name,n); else fail(s);
        return;
    }
    int fd=open(name,O_RDONLY|O_NOFOLLOW|O_NONBLOCK);
    struct stat st;
    if(fd<0 || fstat(fd,&st) || !eligible(&st) ||
       offset>st.st_size) { if(fd>=0) close(fd); fail(s); return; }
    FILE *f=fdopen(fd,"rb");
    if(!f) { close(fd); fail(s); return; }
    if(op==STAT) stat_object(s,f,st);
    else if(fseek(f,offset,SEEK_SET)) fail(s);
    else {
        unsigned remaining=(unsigned)st.st_size-offset;
        emit(s,f,n<remaining?n:remaining);
    }
    fclose(f);
}
static Conn workers[WORKERS];
static void *worker(void *arg) {
    Conn *s=arg; // points into the fixed worker array
    int *slot=active+(s-workers);
    struct pollfd p[2]={{listener,POLLIN,0},{quit[0],POLLIN,0}};
    struct timeval timeout={5,0};
    for(;;) {
        int ready=poll(p,2,-1);
        if(ready<0 && errno==EINTR) continue;
        if(ready<0 || p[1].revents) break;
        pthread_mutex_lock(&lock);
        if(stopping) { pthread_mutex_unlock(&lock); break; }
#ifdef __APPLE__
        *slot=s->fd=accept(listener,NULL,NULL);
#else
        *slot=s->fd=accept4(listener,NULL,NULL,SOCK_CLOEXEC);
#endif
        int e=errno;
        pthread_mutex_unlock(&lock);
        if(s->fd<0) {
            // Another worker took the connection; anything else (such as no free descriptors) stays readable, so do not spin on it.
            if(e!=EAGAIN && e!=EWOULDBLOCK && e!=ECONNABORTED && e!=EINTR) usleep(100000);
            continue;
        }
        if(disabled()) { // the off switch is read here and at start, not on a timer
            pthread_mutex_lock(&lock); close(s->fd); *slot=-1; pthread_mutex_unlock(&lock);
            stop(0); break;
        }
        int one=1;
        if(!fcntl(s->fd,F_SETFL,0) && !fcntl(s->fd,F_SETFD,FD_CLOEXEC) &&
           !setsockopt(s->fd,IPPROTO_TCP,TCP_NODELAY,&one,sizeof one) &&
           !setsockopt(s->fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof timeout) &&
           !setsockopt(s->fd,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof timeout)) session(s);
        pthread_mutex_lock(&lock);
        close(s->fd); *slot=-1;
        pthread_mutex_unlock(&lock);
        collect_orphans();
        if(disabled()) { stop(0); break; } // switched off during the request
    }
    return NULL;
}
static int places(void) {
#ifdef __APPLE__
    strcpy(work_dir,WORK);
    root_fd=open("/",O_RDONLY|O_DIRECTORY|O_CLOEXEC);
#else
    const char *w=getenv("PDX_LAB_WORK"),*r=getenv("PDX_LAB_ROOT");
    snprintf(work_dir,sizeof work_dir,"%s",w ? w : LAB_BASE);
    if(strncmp(work_dir,LAB_BASE,strlen(LAB_BASE)) || strstr(work_dir,"..")) return 0;
    if(r) {
        if(strncmp(r,LAB_BASE "/",sizeof LAB_BASE) || strstr(r,"..") || strlen(r)>200) return 0;
        strcpy(lab_root,r);
        if((root_fd=open(r,O_RDONLY|O_DIRECTORY|O_CLOEXEC))<0) return 0;
    }
#endif
    snprintf(off_path,sizeof off_path,"%s/pdx_hotd_off",work_dir);
    return self_find();
}
int main(int argc,char **argv) {
    if(argc>2 && !strcmp(argv[1],"--helper3")) _exit(helper_main(argc,argv)); // nothing to tidy: the process owns only memory and one pipe
    int serve=0,app=argc==4 && !strcmp(argv[2],"--app-log-fd");
#ifdef __APPLE__
    serve=(argc==2 || app) && !strcmp(argv[1],"--serve");
#endif
    if((argc!=2 && !app) || (!serve && strcmp(argv[1],"--enable"))) return 2;
    if(!places()) return 4;
    if(disabled()) return 0;
    if(app) {
        char *sep=strchr(argv[3],':');
        if(!sep) return 2;
        *sep++=0;
        if(!configure_app(argv[3],sep)) return 2;
    }
#ifdef __APPLE__
    if(serve) arc4random_buf(secret,sizeof secret);
    else
#endif
    if(isatty(STDIN_FILENO) || fread(secret,1,sizeof secret,stdin)!=sizeof secret ||
       fgetc(stdin)!=EOF || ferror(stdin)) return 2;
    unsigned different=0;
    for(unsigned j=1;j<sizeof secret;j++) different|=secret[j]^secret[0];
    if(!different || disabled()) return 2;
    started=now();
    umask(077);
    signal(SIGPIPE,SIG_IGN);
    struct sockaddr_in addr={.sin_family=AF_INET,.sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
#ifdef __APPLE__
    addr.sin_len=sizeof addr;
    addr.sin_port=htons(27028);
#endif
    socklen_t n=sizeof addr;
    listener=socket(AF_INET,SOCK_STREAM,0);
    if(listener>=0) fcntl(listener,F_SETFD,FD_CLOEXEC);
    int reuse=1; if(listener>=0) setsockopt(listener,SOL_SOCKET,SO_REUSEADDR,&reuse,sizeof reuse);
#ifdef __APPLE__
    // The system killed the idle service once under compressor pressure (d3): keep it out of the idle band.
    struct {int32_t priority;uint64_t data;} band={180,0};
    if(memorystatus_control(2,getpid(),0,&band,sizeof band)) fprintf(stderr,"band errno=%d\n",errno);
#endif
    if(listener<0 || fcntl(listener,F_SETFL,O_NONBLOCK) || bind(listener,(struct sockaddr*)&addr,n) ||
       getsockname(listener,(struct sockaddr*)&addr,&n)) return 3;
#ifdef __APPLE__
    char dir[]=WORK "/pdx-hotd-files";
    if(mkdir(dir,0700) && errno!=EEXIST) return 4;
#else
    if(ntohs(addr.sin_port)<32768) return 3;
    char dir[320];
    snprintf(dir,sizeof dir,"%s/store-XXXXXX",work_dir);
    const char *store=getenv("PDX_LAB_STORE");
    if(store) {
        // Only an existing, private test directory directly under WORK is accepted.
        if(strlen(store)!=32 || strspn(store,"0123456789abcdef")!=32) return 4;
        snprintf(dir,sizeof dir,"%s/persist-%s",work_dir,store);
    } else if(!mkdtemp(dir)) return 4;
#endif
    int root=open(dir,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    struct stat st;
    if(root<0 || fstat(root,&st) || st.st_uid!=geteuid() || (st.st_mode&0777)!=0700 ||
       fchdir(root) || flock(root,LOCK_EX|LOCK_NB)) return 4;
    store_fd=root;
    if(disabled() || listen(listener,32)) return 3;
#ifdef __APPLE__
    if(serve) { // root-only file; the host reads it over the 27027 development port
        unlink(KEYFILE);
        int k=open(KEYFILE,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0600);
        if(k<0 || write(k,secret,sizeof secret)!=sizeof secret || close(k)) return 5;
    }
#endif
    if(pipe(quit) || fcntl(quit[0],F_SETFD,FD_CLOEXEC) || fcntl(quit[1],F_SETFD,FD_CLOEXEC) ||
       fcntl(quit[1],F_SETFL,O_NONBLOCK)) return 3;
    signal(SIGTERM,stop); signal(SIGINT,stop);
    pthread_t ids[WORKERS];
    int count=0;
    for(;count<WORKERS;count++) if(pthread_create(ids+count,NULL,worker,workers+count)) break;
    if(count==WORKERS) {
        printf("%u\n",ntohs(addr.sin_port)); fflush(stdout);
        struct pollfd p={quit[0],POLLIN,0};
        while(!interrupted) {
            time_t left=started+600-now();
            if(!serve && left<=0) break;
            if(poll(&p,1,serve ? -1 : (int)left*1000)<0 && errno!=EINTR) break;
        }
    }
    pthread_mutex_lock(&lock);
    stopping=1;
    stop(0); // also covers the ends that no signal started
    for(int i=0;i<WORKERS;i++) if(active[i]>=0) shutdown(active[i],SHUT_RDWR);
    pthread_mutex_unlock(&lock);
    for(int i=0;i<count;i++) pthread_join(ids[i],NULL);
    collect_orphans();
    close(listener);
    if(app_fd>=0) close(app_fd);
    if(root_fd>=0) close(root_fd);
    close(root);
#ifdef __APPLE__
    if(serve) unlink(KEYFILE);
    memset_s(secret,sizeof secret,0,sizeof secret);
#else
    OPENSSL_cleanse(secret,sizeof secret);
    if(store) return count==WORKERS ? 0 : 7;
    DIR *d=opendir(".");
    if(!d) return 5;
    struct dirent *p;
    while((p=readdir(d))) if(p->d_name[0]!='.' || !strncmp(p->d_name,".r2-",4) || !strncmp(p->d_name,".hotpush",8)) unlink(p->d_name);
    closedir(d);
    if(chdir(work_dir) || rmdir(dir)) return 6;
#endif
    return count==WORKERS ? 0 : 7;
}
