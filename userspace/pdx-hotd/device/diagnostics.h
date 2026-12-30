#pragma once
// Included by pdx-hotd.c. Only fixed, non-identifying sysctl keys are exposed.
#include <inttypes.h>

static void printable(char *p) {
    for(;*p;p++) if((unsigned char)*p<32 || (unsigned char)*p>126 || *p=='"' || *p=='\\') *p='_';
}

static void sysread(Conn *s) {
    static const char *keys[]={"kern.ostype","kern.osrelease","hw.machine","hw.ncpu","hw.pagesize","hw.memsize"};
    unsigned i=0;
    while(i<sizeof keys/sizeof *keys && (s->n!=strlen(keys[i]) || memcmp(s->data,keys[i],s->n))) ++i;
    if(i==sizeof keys/sizeof *keys) { fail(s); return; }
    char text[256]={0},value[300],reply[448];
    uint64_t number=0;
#ifdef __APPLE__
    size_t size=i<3 ? sizeof text-1 : sizeof number;
    if(sysctlbyname(keys[i],i<3 ? (void*)text : (void*)&number,&size,NULL,0) ||
       (i>=3 && size!=4 && size!=8)) { fail(s); return; }
#else
    if(i<3) {
        struct utsname u;
        if(uname(&u)) { fail(s); return; }
        snprintf(text,sizeof text,"%s",i==0 ? u.sysname : i==1 ? u.release : u.machine);
    } else {
        long pages=sysconf(_SC_PHYS_PAGES),size=sysconf(_SC_PAGESIZE),cpus=sysconf(_SC_NPROCESSORS_ONLN);
        if(pages<=0 || size<=0 || cpus<=0) { fail(s); return; }
        number=i==3 ? (uint64_t)cpus : i==4 ? (uint64_t)size : (uint64_t)pages*(uint64_t)size;
    }
#endif
    if(i<3) { printable(text); snprintf(value,sizeof value,"\"%s\"",text); }
    else snprintf(value,sizeof value,"%" PRIu64,number);
    int n=snprintf(reply,sizeof reply,"{\"name\":\"%s\",\"type\":\"%s\",\"value\":%s}",
                   keys[i],i<3 ? "string" : i==5 ? "uint64" : "uint32",value);
    if(n<=0 || (size_t)n>=sizeof reply) fail(s);
    else sendf(s,OK,reply,(unsigned)n);
}

#ifdef __APPLE__
// 24A446 xnu-work/bsd/sys/proc_info.h:127..146,732; libproc.h:96.
// The public SDK exports the function but omits the private structure declaration.
extern int proc_pidinfo(int,int,uint64_t,void *,int);
static int64_t resident(int pid) {
    struct task_info_layout { uint64_t vm,rss,time[4]; int32_t counts[12]; } t={0};
    _Static_assert(sizeof t==96,"PROC_PIDTASKINFO layout");
    return proc_pidinfo(pid,4,0,&t,sizeof t)==(int)sizeof t ? (int64_t)t.rss : -1;
}
#else
static int64_t resident(int pid) {
    char path[64];
    snprintf(path,sizeof path,"/proc/%d/statm",pid);
    FILE *f=fopen(path,"r");
    if(!f) return -1;
    long vm,pages;
    int rc=fscanf(f,"%ld%ld",&vm,&pages);
    fclose(f);
    return rc==2 ? (int64_t)pages*sysconf(_SC_PAGESIZE) : -1;
}
#endif

static void rss_string(char *dst,int pid) {
    int64_t rss=resident(pid);
    if(rss<0) strcpy(dst,"null");
    else snprintf(dst,32,"%" PRId64,rss);
}

static int row(Conn *s,unsigned *used,int pid,int ppid,char *name) {
    if(*used>CHUNK-256) {
        if(!sendf(s,DATA,s->data,*used)) return 0;
        *used=0;
    }
    char rss[32];
    printable(name);
    rss_string(rss,pid);
    int n=snprintf((char*)s->data+*used,256,
        "{\"pid\":%d,\"ppid\":%d,\"rss\":%s,\"name\":\"%.64s\"}\n",pid,ppid,rss,name);
    if(n<=0 || n>=256) return 0;
    *used+=(unsigned)n;
    return 1;
}

static void processes(Conn *s) {
    unsigned used=0;
#ifdef __APPLE__
    int mib[]={CTL_KERN,KERN_PROC,KERN_PROC_ALL,0};
    struct kinfo_proc *buf=NULL;
    size_t n=0;
    for(int attempt=0;attempt<3;attempt++) {
        if(sysctl(mib,4,NULL,&n,NULL,0) || !n || n>8*1024*1024) break;
        n+=32*sizeof *buf;
        buf=malloc(n);
        if(!buf) break;
        if(!sysctl(mib,4,buf,&n,NULL,0)) break;
        int error=errno;
        free(buf); buf=NULL;
        if(error!=ENOMEM) break;
    }
    if(!buf || !n || n%sizeof *buf) { free(buf); fail(s); return; }
    int good=sendf(s,OK,NULL,0);
    for(size_t i=0;good && i<n/sizeof *buf;i++) {
        char name[sizeof buf[i].kp_proc.p_comm+1]={0};
        memcpy(name,buf[i].kp_proc.p_comm,sizeof name-1);
        good=row(s,&used,buf[i].kp_proc.p_pid,buf[i].kp_eproc.e_ppid,name);
    }
    free(buf);
#else
    DIR *d=opendir("/proc");
    if(!d) { fail(s); return; }
    int good=sendf(s,OK,NULL,0);
    struct dirent *p;
    while(good && (p=readdir(d))) {
        if(p->d_name[0]<'0' || p->d_name[0]>'9') continue;
        int pid=atoi(p->d_name),ppid=-1;
        char path[64],line[256],name[65]={0};
        snprintf(path,sizeof path,"/proc/%d/status",pid);
        FILE *f=fopen(path,"r");
        if(!f) continue;
        while(fgets(line,sizeof line,f)) {
            if(!strncmp(line,"Name:\t",6)) {
                snprintf(name,sizeof name,"%.64s",line+6);
                name[strcspn(name,"\n")]=0;
            }
            if(sscanf(line,"PPid: %d",&ppid)==1) break;
        }
        fclose(f);
        if(ppid>=0 && name[0]) good=row(s,&used,pid,ppid,name);
    }
    closedir(d);
#endif
    if(good && (!used || sendf(s,DATA,s->data,used))) sendf(s,END,NULL,0);
}
