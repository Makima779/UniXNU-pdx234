#pragma once
#include "pdx_app_log.h"

// These are set once, before starting workers. No host-controlled path or FD.
static int app_fd=-1;
static const char *app_name;
static int configure_app(const char *name,const char *number) {
    if(!name_ok(name,strlen(name)) || !*number || strlen(number)>9 ||
       strspn(number,"0123456789")!=strlen(number)) return 0;
    int fd=(int)strtoul(number,NULL,10),type;
    struct sockaddr_storage ss={0};
    socklen_t n=sizeof type,m=sizeof ss;
    if(fd<3 || getsockopt(fd,SOL_SOCKET,SO_TYPE,&type,&n) || type!=SOCK_DGRAM ||
       getpeername(fd,(struct sockaddr *)&ss,&m) || ss.ss_family!=AF_UNIX ||
       fcntl(fd,F_SETFD,FD_CLOEXEC) || fcntl(fd,F_SETFL,O_NONBLOCK)) return 0;
    app_fd=fd;
    app_name=name;
    return 1;
}

// Single-line UTF-8. Exclude C0/C1, Unicode line separators and invalid scalars.
static int public_text(const unsigned char *p,size_t n) {
    for(size_t i=0;i<n;) {
        unsigned c=p[i++],more=0,min=0;
        if(c<128) { if(c<32 || c==127) return 0; continue; }
        if(c>=194 && c<224) { more=1; min=128; c&=31; }
        else if(c>=224 && c<240) { more=2; min=2048; c&=15; }
        else if(c>=240 && c<=244) { more=3; min=65536; c&=7; }
        else return 0;
        if(n-i<more) return 0;
        while(more--) {
            if((p[i]&192)!=128) return 0;
            c=(c<<6)|(p[i++]&63);
        }
        if(c<min || c<160 || (c>=0xd800 && c<=0xdfff) || c>0x10ffff ||
           c==0x2028 || c==0x2029) return 0;
    }
    return n>0;
}

static int grant_app(LogQueue *q,Conn *s) {
    memcpy(q->challenge,"PLA1",4);
    arc4random_buf(q->challenge+4,16);
    if(send(app_fd,q->challenge,20,MSG_DONTWAIT)!=20) return 0;
    uint64_t until=tick_ms()+1500;
    struct pollfd f[2]={{app_fd,POLLIN,0},{s->fd,POLLIN,0}};
    while(tick_ms()<until && !interrupted && !disabled()) {
        if(poll(f,2,10)<0) { if(errno==EINTR) continue; return 0; }
        if(f[1].revents || (f[0].revents&(POLLERR|POLLHUP|POLLNVAL))) return 0;
        if(!(f[0].revents&POLLIN)) continue;
        unsigned char b[PDX_HEAD+1];
        ssize_t n=recv(app_fd,b,sizeof b,MSG_DONTWAIT);
        if(n<20 || memcmp(q->challenge,b,20)) continue;
        if(n!=PDX_HEAD || b[20]!='A' || b[21] || !read32(b+22)) return 0;
        q->pid=read32(b+22);
        atomic_store(&q->lease,tick_ms()+5000);
        return 1;
    }
    return 0;
}

static void *read_app(void *arg) {
    LogQueue *q=arg;
    struct pollfd f={app_fd,POLLIN,0};
    static const char *levels[]={"Notice","Error","Fault","Info","Debug"};
    unsigned char b[PDX_HEAD+PDX_PUBLIC_MAX+1];
    while(!atomic_load(&q->stop) && tick_ms()<atomic_load(&q->lease)) {
        if(poll(&f,1,10)<0) { if(errno==EINTR) continue; break; }
        if(f.revents&(POLLERR|POLLHUP|POLLNVAL)) break;
        if(!(f.revents&POLLIN)) continue;
        ssize_t n=recv(app_fd,b,sizeof b,MSG_DONTWAIT);
        if(n<0 && (errno==EAGAIN || errno==EINTR)) continue;
        if(n<0) break;
        if(n<20 || memcmp(q->challenge,b,20)) continue; // stale session
        if(n<PDX_HEAD || (size_t)n>=sizeof b || read32(b+22)!=q->pid) break;
        unsigned op=b[20],level=b[21];
        if(op=='A' && n==PDX_HEAD && !level) {
            atomic_store(&q->lease,tick_ms()+5000);
            continue;
        }
        if(op=='X' || level>PDX_DEBUG) break;
        b[n]=0;
        const char *msg;
        if(op=='R' && n==PDX_HEAD) msg="<private>";
        else if(op=='P' && public_text(b+PDX_HEAD,(size_t)n-PDX_HEAD))
            msg=(char *)b+PDX_HEAD;
        else break; // malformed or private record with a value: fail closed
        if(level>=q->level+3 || !strstr(app_name,q->proc) || !strstr(msg,q->substr)) continue;
        time_t t=time(NULL);
        struct tm local;
        char stamp[32],line[ROW_MAX];
        if(!localtime_r(&t,&local) || !strftime(stamp,sizeof stamp,"%b %d %H:%M:%S",&local)) break;
        int len=snprintf(line,sizeof line,"%s iPhone %s(app)[%u] <%s>: %s\n",
                         stamp,app_name,q->pid,levels[level],msg);
        if(len<=0 || (size_t)len>=sizeof line || !enqueue(q,line,(unsigned)len)) break;
    }
    if(!atomic_load(&q->stop)) atomic_store(&q->lease,0);
    wake_reader(q);
    return NULL;
}
