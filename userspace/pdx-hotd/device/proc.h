#pragma once
// PROC_KILL ends processes by exact name or number and watches for launchd's replacement. PROC_INFO describes them.
#ifdef __APPLE__
extern int proc_pidpath(int,void *,uint32_t);
#endif
typedef struct { int pid,ppid; unsigned uid; char comm[64]; } Proc;
static int proc_path(int pid,char *path,size_t cap) {
#ifdef __APPLE__
    int k=proc_pidpath(pid,path,(uint32_t)cap); // libproc refuses less than 1024 bytes; the length never includes the final zero
    if(k>=(int)cap) k=(int)cap-1;
#else
    char link[64]; snprintf(link,sizeof link,"/proc/%d/exe",pid);
    ssize_t k=readlink(link,path,cap-1);
#endif
    path[k>0 ? k : 0]=0;
    return k>0;
}
static int proc_all(Proc **list) {
    int n=0; *list=NULL;
#ifdef __APPLE__
    int mib[]={CTL_KERN,KERN_PROC,KERN_PROC_ALL,0}; struct kinfo_proc *buf=NULL; size_t size=0;
    for(int i=0;i<3 && !buf;i++) {
        if(sysctl(mib,4,NULL,&size,NULL,0) || !size || size>8*1024*1024) return -1;
        size+=32*sizeof *buf;
        if(!(buf=malloc(size))) return -1;
        if(sysctl(mib,4,buf,&size,NULL,0)) { free(buf); buf=NULL; if(errno!=ENOMEM) return -1; }
    }
    if(!buf || !(*list=calloc(size/sizeof *buf+1,sizeof **list))) { free(buf); return -1; }
    for(;(size_t)n<size/sizeof *buf;n++) {
        Proc *p=*list+n;
        p->pid=buf[n].kp_proc.p_pid; p->ppid=buf[n].kp_eproc.e_ppid; p->uid=buf[n].kp_eproc.e_ucred.cr_uid;
        memcpy(p->comm,buf[n].kp_proc.p_comm,sizeof buf[n].kp_proc.p_comm<63 ? sizeof buf[n].kp_proc.p_comm : 63);
    }
    free(buf);
#else
    DIR *d=opendir("/proc"); struct dirent *e; int cap=0;
    if(!d) return -1;
    while((e=readdir(d))) {
        if(e->d_name[0]<'0' || e->d_name[0]>'9') continue;
        char path[300],line[256]; Proc p={.pid=atoi(e->d_name)};
        snprintf(path,sizeof path,"/proc/%s/status",e->d_name);
        FILE *f=fopen(path,"r");
        if(!f) continue;
        while(fgets(line,sizeof line,f)) {
            if(!strncmp(line,"Name:\t",6)) { snprintf(p.comm,sizeof p.comm,"%.63s",line+6); p.comm[strcspn(p.comm,"\n")]=0; }
            if(!strncmp(line,"State:\tZ",8)) p.pid=0; // already gone for this purpose
            if(sscanf(line,"PPid: %d",&p.ppid)==1) continue;
            if(sscanf(line,"Uid: %u",&p.uid)==1) break;
        }
        fclose(f);
        if(!p.pid) continue;
        if(n==cap) { Proc *q=realloc(*list,sizeof p*(size_t)(cap+=256)); if(!q) { closedir(d); return -1; } *list=q; }
        (*list)[n++]=p;
    }
    closedir(d);
#endif
    return n;
}
static const char *base(const char *path) { const char *p=strrchr(path,'/'); return p ? p+1 : path; }
// The kernel's short name can be stale or cut, so the file name of the program counts as well.
static int proc_named(const Proc *p,const char *name) {
    char path[PATH_TEXT];
    return !strcmp(p->comm,name) || (proc_path(p->pid,path,sizeof path) && !strcmp(base(path),name));
}
static int proc_protected(const Proc *p) {
    return p->pid<=1 || p->pid==getpid() || proc_named(p,"launchd") || proc_named(p,"kernel_task") || proc_named(p,"pdx-hotd");
}
static int proc_select(Conn *s,Args *a,Proc *found,int max,char name[128]) {
    const char *who=arg(a,"name"),*pid=arg(a,"pid"); uint64_t number_=0;
    name[0]=0;
    if(!who==!pid || (who && (!*who || strlen(who)>127 || strchr(who,'/'))) || (pid && (!number(pid,10,&number_) || number_>INT32_MAX))) { reject(s,"bad-arguments"); return -1; }
    Proc *l; int n=proc_all(&l),k=0;
    for(int i=0;i<n;i++) if(who ? proc_named(l+i,who) : l[i].pid==(int)number_) { if(k<max) found[k]=l[i]; k++; }
    free(l);
    if(n<0) { reject(s,"process-list-failed"); return -1; }
    if(!k) { reject(s,"no-such-process"); return -1; }
    if(k>max) { reject(s,"too-many-matches"); return -1; }
    char path[PATH_TEXT];
    if(who) strcpy(name,who); else snprintf(name,128,"%.127s",proc_path(found[0].pid,path,sizeof path) ? base(path) : found[0].comm);
    return k;
}
static void proc_kill(Conn *s,Args *a) {
    enum { MAX=32 }; Proc found[MAX]; char name[128]; uint64_t wait,all; const char *v=arg(a,"sig");
    int sig=!v || !strcmp(v,"TERM") ? SIGTERM : !strcmp(v,"KILL") ? SIGKILL : 0;
    int ok=arg_num(a,"wait_ms",0,0,30000,&wait) && arg_num(a,"all",0,0,1,&all) && sig;
    const char *pid=arg(a,"pid"); uint64_t low;
    if(pid && number(pid,10,&low) && low<=1) { reject(s,"protected-process"); return; }
    arg(a,"name");
    if(!ok || !args_ok(a)) { reject(s,"bad-arguments"); return; }
    const char *who=arg(a,"name");
    if(who && (!strcmp(who,"launchd") || !strcmp(who,"kernel_task") || !strcmp(who,"pdx-hotd"))) { reject(s,"protected-process"); return; }
    int n=proc_select(s,a,found,MAX,name);
    if(n<0) return;
    for(int i=0;i<n;i++) if(proc_protected(found+i)) { reject(s,"protected-process"); return; }
    if(n>1 && !all) { reject(s,"ambiguous-name"); return; }
#ifndef __APPLE__ // the test host runs other people's processes
    for(int i=0;i<n;i++) { char path[PATH_TEXT]; if(!proc_path(found[i].pid,path,sizeof path) || strncmp(path,LAB_BASE "/",sizeof LAB_BASE)) { reject(s,"outside-lab"); return; } }
#endif
    char text[2048]; Out o={text,0,sizeof text,0};
    uint64_t t0=mono_us(),end=t0+wait*1000; int left=0,fresh=0;
    putf(&o,"{\"name\":"); put_str(&o,name); putf(&o,",\"signal\":\"%s\",\"pids\":[",sig==SIGKILL ? "KILL" : "TERM");
    for(int i=0;i<n;i++) {
        if(kill(found[i].pid,sig) && errno!=ESRCH) { reject(s,why(errno)); return; }
        putf(&o,"%s%d",i ? "," : "",found[i].pid);
    }
    for(;;) { // first every old process has to go, then a new one with the same name may appear
        Proc *l; int k=proc_all(&l); left=0; fresh=0;
        for(int i=0;i<k;i++) {
            int old=0;
            for(int j=0;j<n;j++) if(found[j].pid==l[i].pid) old=1;
            if(old) left++; else if(!fresh && l[i].pid>1 && proc_named(l+i,name)) fresh=l[i].pid;
        }
        free(l);
        if((!left && fresh) || mono_us()>=end) break;
        struct pollfd p[2]={{s->fd,POLLIN,0},{quit[0],POLLIN,0}};
        if(poll(p,2,20)>0) return; // the host left or the service is ending
    }
    putf(&o,"],\"gone\":%s,\"new_pid\":",left ? "false" : "true");
    if(!left && fresh) putf(&o,"%d",fresh); else putf(&o,"null");
    putf(&o,",\"waited_ms\":%" PRIu64 "}",(mono_us()-t0)/1000);
    send_out(s,OK,&o);
}
static void proc_info(Conn *s,Args *a) {
    enum { MAX=64 }; Proc found[MAX]; char name[128],path[PATH_TEXT],rss[32];
    arg(a,"name"); arg(a,"pid");
    if(!args_ok(a)) { reject(s,"bad-arguments"); return; }
    int n=proc_select(s,a,found,MAX,name);
    if(n<0 || !sendf(s,OK,NULL,0)) return;
    Out o=rows(s);
    for(int i=0;i<n;i++) {
        rss_string(rss,found[i].pid);
        putf(&o,"{\"pid\":%d,\"ppid\":%d,\"uid\":%u,\"rss\":%s,\"name\":",found[i].pid,found[i].ppid,found[i].uid,rss); put_str(&o,found[i].comm);
        putf(&o,",\"path\":");
        if(proc_path(found[i].pid,path,sizeof path)) put_str(&o,path); else putf(&o,"null");
        putf(&o,"}");
        if(!row_end(s,&o)) return;
    }
    if(rows_end(s,&o)) sendf(s,END,NULL,0);
}
