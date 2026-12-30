#pragma once
#include <stdatomic.h>
enum { CAPACITY=2*1024*1024-4096, BATCH=32768, ROW_MAX=3328 };
typedef struct { uint64_t at; unsigned len, reserved; } RowHeader;
typedef struct {
    pthread_mutex_t mu;
    int notify[2],burst,done,failed;
    atomic_int stop;
    _Atomic uint64_t lease;
    unsigned char challenge[20];
    unsigned pid,secs,level,head,used,bytes;
    uint64_t dropped;
    char proc[97],substr[129];
    unsigned char ring[CAPACITY];
} LogQueue;
_Static_assert(sizeof(LogQueue)<=2*1024*1024,"queue exceeds budget");
_Static_assert(BATCH+ROW_MAX+TAG<=CHUNK,"insufficient wire space");
static atomic_flag streaming=ATOMIC_FLAG_INIT;

static uint64_t tick_ms(void) {
    struct timespec t;
    if(clock_gettime(CLOCK_MONOTONIC,&t)) abort();
    return (uint64_t)t.tv_sec*1000+t.tv_nsec/1000000;
}

// One key=value per line. Reject duplicate keys, control bytes and unknown flags.
static int options(LogQueue *q,Conn *s) {
    if(!s->n || s->n>512 || s->data[s->n-1]=='\n') return 0;
    for(unsigned i=0;i<s->n;i++) {
        unsigned c=s->data[i];
        if((c<32 && c!='\n') || c==127) return 0;
    }
    char *rest=(char *)s->data,*p;
    unsigned seen=0;
    while((p=strsep(&rest,"\n"))) {
        char *v=strchr(p,'=');
        if(!v || !v[1]) return 0;
        *v++=0;
        unsigned field;
        if(!strcmp(p,"secs")) {
            field=1;
            if(strlen(v)>4 || strspn(v,"0123456789")!=strlen(v)) return 0;
            q->secs=(unsigned)strtoul(v,NULL,10);
            if(q->secs>3600) return 0;
        } else if(!strcmp(p,"level")) {
            field=2;
            if(!strcmp(v,"info")) q->level=1;
            else if(!strcmp(v,"debug")) q->level=2;
            else if(strcmp(v,"default")) return 0;
        } else if(!strcmp(p,"proc")) {
            field=4;
            if(strlen(v)>=sizeof q->proc) return 0;
            strcpy(q->proc,v);
        } else if(!strcmp(p,"substr")) {
            field=8;
            if(strlen(v)>=sizeof q->substr) return 0;
            strcpy(q->substr,v);
        } else if(!strcmp(p,"flags") && !strcmp(v,"0")) field=16;
        else return 0;
        if(seen&field) return 0;
        seen|=field;
    }
    return (seen&1)!=0;
}

static void wake_reader(LogQueue *q) {
    while(write(q->notify[1],"!",1)<0 && errno==EINTR) {}
}
static void append_bytes(LogQueue *q,const void *src,unsigned n) {
    unsigned at=(q->head+q->used)%CAPACITY;
    unsigned k=n<CAPACITY-at ? n : CAPACITY-at;
    memcpy(q->ring+at,src,k);
    memcpy(q->ring,(const unsigned char *)src+k,n-k);
    q->used+=n;
}
static void peek_bytes(LogQueue *q,void *dst,unsigned n) {
    unsigned k=n<CAPACITY-q->head ? n : CAPACITY-q->head;
    memcpy(dst,q->ring+q->head,k);
    memcpy((unsigned char *)dst+k,q->ring,n-k);
}
static void discard_bytes(LogQueue *q,unsigned n) {
    q->head=(q->head+n)%CAPACITY;
    q->used-=n;
}
static unsigned pop_row(LogQueue *q,unsigned char *dst) {
    RowHeader h;
    peek_bytes(q,&h,sizeof h);
    discard_bytes(q,sizeof h);
    if(dst) peek_bytes(q,dst,h.len);
    discard_bytes(q,h.len);
    q->bytes-=h.len;
    return h.len;
}
static int enqueue(LogQueue *q,const char *line,unsigned n) {
    if(!n || n>=ROW_MAX || atomic_load(&q->stop)) return 0;
    RowHeader h={tick_ms(),n,0};
    pthread_mutex_lock(&q->mu);
    if(atomic_load(&q->stop)) { pthread_mutex_unlock(&q->mu); return 0; }
    while(CAPACITY-q->used<sizeof h+n) {
        pop_row(q,NULL);
        q->dropped++;
    }
    int notify=!q->used || (q->bytes<BATCH && q->bytes+n>=BATCH);
    append_bytes(q,&h,sizeof h);
    append_bytes(q,line,n);
    q->bytes+=n;
    pthread_mutex_unlock(&q->mu);
    if(notify) wake_reader(q);
    return 1;
}
#include "app_source.h"
#if defined(PDX_FIXTURE) && defined(__linux__)
#include "fixture.h"
#endif

// Never wait for a slow reader while holding the ring lock. One authenticated
// record may be in flight. A FIN requests final stats, a reset aborts the stream.
typedef struct { uint64_t until; int finish; } Deadline;
static void finish_by(Deadline *d,uint64_t when) {
    if(!d->finish || when<d->until) d->until=when;
    d->finish=1;
}
static int wait_output(Conn *s,LogQueue *q,Deadline *d,int writing,int timeout) {
    struct pollfd f[2]={{d->finish && !writing ? -1 : s->fd,(short)((d->finish?0:POLLIN)|(writing?POLLOUT:0)),0},
                        {q->notify[0],writing?0:POLLIN,0}};
    if(poll(f,2,timeout)<0) return errno==EINTR;
    if(f[0].revents&(POLLERR|POLLNVAL)) return 0;
    if(!d->finish && f[0].revents&(POLLIN|POLLHUP)) { // Darwin may report a half close as POLLHUP: only recv() can tell
        char c;
        if(recv(s->fd,&c,1,MSG_DONTWAIT)!=0) return 0;
        finish_by(d,tick_ms()+100);
    }
    if(f[1].revents&POLLIN) {
        char wakeups[64];
        if(read(q->notify[0],wakeups,sizeof wakeups)<0 && errno!=EINTR) return 0;
    }
    if(interrupted || disabled() || tick_ms()>=atomic_load(&q->lease)) return 0;
    if(!d->finish && tick_ms()>=d->until) finish_by(d,d->until+100);
    return !d->finish || tick_ms()<d->until;
}
static int stream_send(Conn *s,LogQueue *q,Deadline *d,unsigned op,unsigned n) {
    unsigned char *p=s->wire+PREFIX,tag[TAG];
    frame(p,op,s->data,n);
    if(!mac(s,'S',n,tag)) return 0;
    // Batches are deliberately smaller than CHUNK, leaving room for the tag.
    memcpy(s->data+n,tag,TAG);
    size_t left=HEADER+n+TAG;
    while(left) {
        if(tick_ms()>=atomic_load(&q->lease)) return 0;
        ssize_t k=send(s->fd,p,left,MSG_DONTWAIT);
        if(k>0) { p+=k; left-=(size_t)k; continue; }
        if(k==0 || (errno!=EAGAIN && errno!=EINTR)) return 0;
        if(!wait_output(s,q,d,1,10)) return 0;
    }
    return 1;
}
static void stream_rows(Conn *s,LogQueue *q) {
    Deadline d={q->secs ? tick_ms()+1000*q->secs : UINT64_MAX,0};
    uint64_t sent=0;
    while(wait_output(s,q,&d,0,0)) {
        unsigned n=0,lines=0;
        pthread_mutex_lock(&q->mu);
        int done=q->done,failed=q->failed;
        if(d.finish) atomic_store(&q->stop,1);
        RowHeader first={0};
        if(q->used) peek_bytes(q,&first,sizeof first);
        if(q->used && (d.finish || done || q->bytes>=BATCH || tick_ms()-first.at>=40)) {
            while(q->used && n<BATCH) {
                n+=pop_row(q,s->data+n);
                lines++;
            }
        }
        uint64_t dropped=q->dropped;
        pthread_mutex_unlock(&q->mu);
        if(failed) { stream_send(s,q,&d,ERROR,0); return; }
        if(n) {
            if(!stream_send(s,q,&d,DATA,n)) return;
            sent+=lines;
        } else if(done || d.finish) {
            int len=snprintf((char *)s->data,128,"lines=%" PRIu64 " dropped=%" PRIu64,sent,dropped);
            stream_send(s,q,&d,END,(unsigned)len);
            return;
        } else if(!wait_output(s,q,&d,0,10)) return;
    }
}
static void syslog_session(Conn *s) {
    LogQueue *q=calloc(1,sizeof *q);
    if(!q || !options(q,s) || pthread_mutex_init(&q->mu,NULL)) { // a refused request never occupies the stream
        fail(s);
        free(q);
        return;
    }
    if(atomic_flag_test_and_set(&streaming)) {
        sendf(s,ERROR,"busy",4);
        pthread_mutex_destroy(&q->mu);
        free(q);
        return;
    }
    atomic_init(&q->stop,0);
    atomic_init(&q->lease,UINT64_MAX);
    void *(*produce)(void *)=read_app;
    const char *hello="app-log-v1";
#if defined(PDX_FIXTURE) && defined(__linux__)
    if(app_fd<0 && getenv("PDX_PATTERN")) {
        q->burst=!strcmp(getenv("PDX_PATTERN"),"burst");
        produce=generate_samples;
        hello="fixture-v1";
    }
#endif
    if(produce==read_app && (app_fd<0 || !grant_app(q,s))) {
        sendf(s,ERROR,"no-consent",10);
        goto destroy;
    }
    if(pipe(q->notify)) { fail(s); goto destroy; }
    int cap=32768;
    pthread_t producer;
    if(fcntl(q->notify[0],F_SETFL,O_NONBLOCK) || fcntl(q->notify[1],F_SETFL,O_NONBLOCK) ||
       fcntl(q->notify[0],F_SETFD,FD_CLOEXEC) || fcntl(q->notify[1],F_SETFD,FD_CLOEXEC) ||
       setsockopt(s->fd,SOL_SOCKET,SO_SNDBUF,&cap,sizeof cap) ||
       pthread_create(&producer,NULL,produce,q)) fail(s);
    else {
        if(sendf(s,OK,hello,(unsigned)strlen(hello))) stream_rows(s,q);
        atomic_store(&q->stop,1);
        pthread_join(producer,NULL);
    }
    close(q->notify[0]);
    close(q->notify[1]);
destroy:
    pthread_mutex_destroy(&q->mu);
    free(q);
    atomic_flag_clear(&streaming);
}
