#pragma once
// Service side of the helper process: checks the request, forwards records, ends the child with the connection.
#include "helper.h"
static atomic_flag shot_busy=ATOMIC_FLAG_INIT,stream_busy=ATOMIC_FLAG_INIT;
static atomic_int stream_on;
static char self_path[PATH_TEXT];
static int self_find(void) {
#ifdef __APPLE__
    extern int _NSGetExecutablePath(char *,uint32_t *);
    uint32_t n=sizeof self_path;
    return !_NSGetExecutablePath(self_path,&n);
#else
    ssize_t k=readlink("/proc/self/exe",self_path,sizeof self_path-1);
    return k>0;
#endif
}
static int helper_start(Child *c,char *const av[]) {
#ifdef __APPLE__
    char *env[]={"HOME=/private/var/root","TMPDIR=/private/var/tmp",NULL};
    return child_start(c,self_path,av,env,0);
#else
    extern char **environ; // PDX_FAKE_* and sanitizer options
    return child_start(c,self_path,av,environ,0);
#endif
}

typedef struct { int fin; uint64_t limit; } Peer; // fin: the host closed its sending side; limit then bounds the rest
enum { STALL_US=5000000, FIN_US=250000 };
// 1 still there, 0 gone. A half close asks for the current picture to be finished and for the closing statistics.
static int peer_read(Conn *s,Peer *p) {
    char c;
    ssize_t k=recv(s->fd,&c,1,MSG_DONTWAIT);
    if(k<0 && (errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR)) return 1;
    if(k) return 0;
    if(!p->fin) { p->fin=1; p->limit=mono_us()+FIN_US; }
    return 1;
}
// Like sendf() for data already in s->data, but gives up on a stalled or closed connection at once.
static int push_frame(Conn *s,Peer *peer,unsigned op,unsigned n) {
    unsigned char *p=s->wire+PREFIX,tag[TAG];
    if(n>CHUNK-TAG) return 0;
    frame(p,op,s->data,n);
    if(!mac(s,'S',n,tag)) return 0;
    memcpy(s->data+n,tag,TAG);
    size_t left=HEADER+n+TAG;
    uint64_t moved=mono_us();
    while(left) {
        ssize_t k=send(s->fd,p,left,MSG_DONTWAIT);
        if(k>0) { p+=k; left-=(size_t)k; moved=mono_us(); continue; }
        if(!k || (errno!=EAGAIN && errno!=EWOULDBLOCK && errno!=EINTR)) return 0;
        uint64_t t=mono_us();
        if(t-moved>=STALL_US || (peer->fin && t>=peer->limit)) return 0;
        struct pollfd f[2]={{s->fd,(short)(POLLOUT|(peer->fin ? 0 : POLLIN)),0},{quit[0],POLLIN,0}};
        if(poll(f,2,50)<0 && errno!=EINTR) return 0;
        if(f[1].revents || (f[0].revents&(POLLERR|POLLNVAL))) return 0;
        if(!peer->fin && (f[0].revents&(POLLIN|POLLHUP)) && !peer_read(s,peer)) return 0;
    }
    return 1;
}
// Waits for the child. 1 data, 0 end of data, -1 connection gone, -2 child too slow, -3 half close while idle.
static int pull(Conn *s,Peer *peer,int in,void *p,size_t n,int idle) {
    unsigned char *b=p;
    uint64_t end=mono_us()+10000000;
    for(size_t got=0;got<n;) {
        struct pollfd f[3]={{in,POLLIN,0},{peer->fin ? -1 : s->fd,POLLIN,0},{quit[0],POLLIN,0}};
        int k=poll(f,3,100);
        if(k<0 && errno!=EINTR) return -1;
        if(k>0 && f[2].revents) return -1;
        if(k>0 && f[1].revents && ((f[1].revents&(POLLERR|POLLNVAL)) || !peer_read(s,peer))) return -1;
        if(peer->fin && idle && !got) return -3;
        if(peer->fin && mono_us()>=peer->limit) return -1;
        if(k>0 && f[0].revents) {
            ssize_t r=read(in,b+got,n-got);
            if(r<0 && errno==EINTR) continue;
            if(r<=0) return 0;
            got+=(size_t)r;
        } else if(mono_us()>=end) return -2;
    }
    return 1;
}
// OK greeting, then every picture as DATA frames (a new picture always starts a new frame), then END with statistics.
static void helper_relay(Conn *s,Child *c,int stream) {
    Peer peer={0};
    uint64_t t0=mono_us(),checked=t0,bytes=0; unsigned frames=0; int greeted=0;
    for(;;) {
        uint32_t h[2]={0};
        int k=pull(s,&peer,c->out,h,sizeof h,1);
        if(k==-1) return;
        if(k==-2) { reject(s,"screen-timeout"); return; }
        if(k==-3 && !greeted) return;
        if(!k && (!greeted || stream)) { reject(s,"helper-died"); return; }
        if(k<=0) break;
        if(h[0]=='F' && greeted && h[1]) {
            for(uint32_t left=h[1];left;) {
                unsigned n=left<CHUNK-TAG ? left : CHUNK-TAG;
                k=pull(s,&peer,c->out,s->data,n,0);
                if(k!=1) { if(!k) reject(s,"helper-died"); if(k==-2) reject(s,"screen-timeout"); return; }
                if(!push_frame(s,&peer,DATA,n)) return;
                left-=n;
            }
            frames++; bytes+=h[1];
            uint64_t t=mono_us();
            if(t-checked>=250000) { checked=t; if(disabled()) return; } // the worker then ends the service
            continue;
        }
        if(!h[1] || h[1]>4096 || pull(s,&peer,c->out,s->data,h[1],0)!=1) { reject(s,"helper-died"); return; }
        if(h[0]!='H' || greeted) { sendf(s,ERROR,s->data,h[1]); return; }
        if(!sendf(s,OK,s->data,h[1])) return;
        greeted=1;
    }
    int k=snprintf((char *)s->data,256,"{\"frames\":%u,\"bytes\":%" PRIu64 ",\"ms\":%" PRIu64 "}",frames,bytes,(mono_us()-t0)/1000);
    push_frame(s,&peer,END,(unsigned)k);
}
static void helper_session(Conn *s,char *const av[],int stream) {
    Child c;
    int e=helper_start(&c,av),st;
    if(e) { char m[40]; snprintf(m,sizeof m,"helper-spawn errno=%d",e); reject(s,m); return; }
    helper_relay(s,&c,stream);
    child_stop(&c,&st);
}
// source=WxH is the size the render server draws; anything but the default is reduced to 1096x2560 first.
static int source_size(Args *a,unsigned *w,unsigned *h) {
    const char *v=arg(a,"source"); char text[16],*x; uint64_t n[2];
    *w=SHOW_W; *h=SHOW_H;
    if(!v) return 1;
    if(strlen(v)>=sizeof text) return 0;
    strcpy(text,v);
    if(!(x=strchr(text,'x'))) return 0;
    *x++=0;
    if(!number(text,10,n) || !number(x,10,n+1) || n[0]<SHOW_W || n[0]>4096 || n[1]<SHOW_H || n[1]>8192) return 0;
    *w=(unsigned)n[0]; *h=(unsigned)n[1];
    return 1;
}
static void screen_request(Conn *s,Args *a,int stream) {
    uint64_t step,fps=0,probe=0; unsigned w,h; const char *fmt="gsc2";
    char t[4][12];
    int ok=arg_num(a,"step",2,1,4,&step) && source_size(a,&w,&h);
    if(stream) ok=ok && arg_num(a,"fps",30,5,60,&fps);
    else {
        const char *v=arg(a,"fmt");
        if(v) fmt=v;
        ok=ok && arg_num(a,"probe",0,0,1,&probe) && (!strcmp(fmt,"gsc2") || !strcmp(fmt,"bgra") || !strcmp(fmt,"zbgra"));
    }
    if(!ok || !args_ok(a)) { reject(s,"bad-arguments"); return; }
    atomic_flag *flag=stream ? &stream_busy : &shot_busy;
    // A host that reopens the stream with other settings may arrive before the old one has been taken down.
    for(int i=0;atomic_flag_test_and_set(flag);i++) {
        if(i==60 || interrupted) { reject(s,"busy"); return; }
        usleep(5000);
    }
    snprintf(t[0],sizeof t[0],"%u",(unsigned)step); snprintf(t[1],sizeof t[1],"%u",(unsigned)(stream ? fps : probe));
    snprintf(t[2],sizeof t[2],"%u",w); snprintf(t[3],sizeof t[3],"%u",h);
    if(stream) {
        atomic_store(&stream_on,1);
        char *av[]={self_path,"--helper3","stream",t[0],t[1],t[2],t[3],NULL};
        helper_session(s,av,1);
        atomic_store(&stream_on,0);
    } else {
        char *av[]={self_path,"--helper3","shot",t[0],(char *)fmt,t[2],t[3],t[1],NULL};
        helper_session(s,av,0);
    }
    atomic_flag_clear(flag);
}
static void app_open(Conn *s,Args *a) {
    const char *bundle=arg(a,"bundle"),*url=arg(a,"url"),*v=bundle ? bundle : url;
    int ok=args_ok(a) && !bundle!=!url && *v && strlen(v)<=2048;
    if(ok && bundle) ok=strspn(v,"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-")==strlen(v);
    if(ok && url) {
        size_t k=strspn(v,"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+.-");
        ok=k && v[k]==':' && ((v[0]|32)>='a' && (v[0]|32)<='z');
        for(const char *p=v;ok && *p;p++) if(*p<=32 || *p>126) ok=0;
    }
    if(!ok) { reject(s,"bad-arguments"); return; }
    char *av[]={self_path,"--helper3","open",bundle ? "bundle" : "url",(char *)v,NULL};
    helper_session(s,av,0);
}
