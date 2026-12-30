#pragma once
// Read-only health data, filtered sysctl access, crash report listing and log tails.
#ifdef __APPLE__
#include <mach/mach.h>
#endif
// Names and values that identify the phone, its owner or its network are refused, not masked.
static int sysctl_private(const char *name) {
    static const char *const words[]={"serial","udid","uuid","unique","ecid","chipid","chip_id","imei","meid","iccid","imsi","macaddr","mac_addr",
        "hostname","hostid","nodename","bootargs","bootsession","kern.proc","procargs","net.route","pcblist","net.link","nonce","random","entropy","secret","password","token",NULL};
    for(int i=0;words[i];i++) if(strcasestr(name,words[i])) return 1;
    return 0;
}
static int value_private(const char *v) {
    unsigned digits=0,hex=0;
    for(const char *p=v;*p;p++) {
        digits=*p>='0' && *p<='9' ? digits+1 : 0;
        if(digits>=14) return 1; // IMEI and the like
        hex=isxdigit((unsigned char)*p) ? hex+1 : 0;
        if(hex>=24) return 1; // UDID, long hashes
    }
    for(const char *p=v;*p;p++) { // UUID or MAC address anywhere in the text
        static const char uuid[]="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx",mac_[]="xx:xx:xx:xx:xx:xx"; const char *m[]={uuid,mac_};
        for(int k=0;k<2;k++) {
            size_t i=0;
            while(m[k][i] && p[i] && (m[k][i]=='x' ? isxdigit((unsigned char)p[i])!=0 : p[i]==m[k][i])) i++;
            if(!m[k][i]) return 1;
        }
    }
    return 0;
}
typedef struct { char type; char text[1025]; int64_t number; size_t size; } Value; // type: i number, s text, o opaque
#ifdef __APPLE__
static int sysctl_get(const char *name,Value *v) {
    int mib[CTL_MAXNAME],ask[CTL_MAXNAME+2]={0,4}; size_t n=CTL_MAXNAME,k; struct { unsigned kind; char fmt[64]; } f={0};
    memset(v,0,sizeof *v);
    if(sysctlnametomib(name,mib,&n)) return errno;
    memcpy(ask+2,mib,n*sizeof *mib); k=sizeof f;
    if(sysctl(ask,(unsigned)n+2,&f,&k,NULL,0)) return errno;
    unsigned kind_=f.kind&0xf; // CTLTYPE_INT 2, STRING 3, QUAD 4
    if(kind_==3) {
        k=sizeof v->text-1;
        if(sysctl(mib,(unsigned)n,v->text,&k,NULL,0)) return errno;
        v->type='s'; v->size=k; return 0;
    }
    if(kind_==2 || kind_==4) {
        union { int32_t i; uint32_t u; int64_t q; } x={0}; k=sizeof x;
        if(sysctl(mib,(unsigned)n,&x,&k,NULL,0)) return errno;
        v->type='i'; v->size=k; v->number=k==4 ? (f.fmt[0]=='I' && f.fmt[1]=='U' ? (int64_t)x.u : x.i) : x.q; return 0;
    }
    if(kind_==1) return EISDIR;
    if(sysctl(mib,(unsigned)n,NULL,&k,NULL,0)) return errno;
    v->type='o'; v->size=k; return 0;
}
static int sysctl_put(const char *name,const Value *old,const char *text) {
    if(old->type=='s') return sysctlbyname(name,NULL,NULL,(void *)(uintptr_t)text,strlen(text)) ? errno : 0;
    int64_t q=strtoll(text,NULL,10); int32_t i=(int32_t)q;
    if(old->type!='i' || (old->size!=4 && old->size!=8)) return EINVAL;
    return sysctlbyname(name,NULL,NULL,old->size==4 ? (void *)&i : (void *)&q,old->size) ? errno : 0;
}
#else
// The lab tree has one file per key.
static int sysctl_open(const char *name,int flags) {
    char path[320]; snprintf(path,sizeof path,"lab-sysctl/%s",name);
    return openat(root_fd,path,flags|O_CLOEXEC|O_NOFOLLOW);
}
static int sysctl_get(const char *name,Value *v) {
    memset(v,0,sizeof *v);
    int fd=sysctl_open(name,O_RDONLY);
    if(fd<0) return errno;
    ssize_t k=read(fd,v->text,sizeof v->text-1); close(fd);
    if(k<0) return EIO;
    v->text[k]=0; v->size=(size_t)k; char *end; v->number=strtoll(v->text,&end,10); v->type=k && !*end ? 'i' : 's';
    return 0;
}
static int sysctl_put(const char *name,const Value *old,const char *text) {
    (void)old;
    int fd=sysctl_open(name,O_WRONLY|O_TRUNC);
    if(fd<0) return errno;
    int ok=write(fd,text,strlen(text))==(ssize_t)strlen(text); close(fd);
    return ok ? 0 : EIO;
}
#endif
static void value_json(Out *o,const Value *v) {
    if(v->type=='i') putf(o,"%" PRId64,v->number);
    else if(v->type=='s' && !value_private(v->text)) put_str(o,v->text);
    else putf(o,"null");
}
static void sysctl_rw(Conn *s,Args *a) {
    const char *name=arg(a,"name"),*text=arg(a,"value"),*signs=text; Value v,after;
    static const char *const writable[]={"debug.pdx_","vm.compressor_","kern.maxvnodes","kern.maxfiles",NULL};
    if(!name || !*name || strlen(name)>200 || !args_ok(a) || strstr(name,"..") ||
       strspn(name,"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-")!=strlen(name)) { reject(s,"bad-arguments"); return; }
    if(sysctl_private(name)) { reject(s,"private-key"); return; }
    int may=0;
    for(int i=0;writable[i];i++) if(!strncmp(name,writable[i],strlen(writable[i]))) may=1;
    if(text && !may) { reject(s,"write-not-allowed"); return; }
    int e=sysctl_get(name,&v);
    if(!e && text) {
        if(*signs=='-') signs++;
        if(strlen(text)>1024 || (v.type=='i' && (!*signs || strlen(signs)>18 || strspn(signs,"0123456789")!=strlen(signs)))) { reject(s,"bad-value"); return; }
        if(v.type=='i' && v.size==4) { long long q=strtoll(text,NULL,10); if(q<INT32_MIN || q>UINT32_MAX) { reject(s,"bad-value"); return; } }
        e=sysctl_put(name,&v,text);
        if(!e) e=sysctl_get(name,&after);
    }
    if(e) { reject(s,e==EISDIR ? "is-a-node" : e==EINVAL ? "bad-value" : why(e)); return; }
    char buf[8192]; Out o={buf,0,sizeof buf,0};
    putf(&o,"{\"name\":\"%s\",\"type\":\"%s\",\"size\":%zu,\"private\":%s,\"value\":",name,v.type=='i' ? "number" : v.type=='s' ? "string" : "opaque",v.size,
        v.type=='s' && value_private(v.text) ? "true" : "false");
    value_json(&o,text ? &after : &v);
    if(text) { putf(&o,",\"before\":"); value_json(&o,&v); }
    putf(&o,"}"); send_out(s,OK,&o);
}

static const char *const crash_dirs[]={"/private/var/mobile/Library/Logs/CrashReporter","/private/var/Logs/CrashReporter",NULL};
typedef struct { char name[256]; int dir; int64_t size,at; } Crash;
static int crash_name(const char *p) {
    size_t n=strlen(p);
    return p[0]!='.' && ((n>4 && !strcmp(p+n-4,".ips")) || (n>6 && !strcmp(p+n-6,".crash")));
}
// Newest first. Returns how many are stored; total and recent count everything seen.
static unsigned crashes(Crash *top,unsigned max,unsigned *total,unsigned *recent) {
    unsigned n=0; time_t day=time(NULL)-86400;
    *total=*recent=0;
    for(int d=0;crash_dirs[d];d++) {
        int fd=path_open(crash_dirs[d],O_RDONLY|O_DIRECTORY); DIR *dir=fd>=0 ? fdopendir(fd) : NULL; struct dirent *e;
        if(!dir) { if(fd>=0) close(fd); continue; }
        while((e=readdir(dir))) {
            struct stat st;
            if(!crash_name(e->d_name) || fstatat(fd,e->d_name,&st,AT_SYMLINK_NOFOLLOW) || !S_ISREG(st.st_mode)) continue;
            ++*total; *recent+=st.st_mtime>=day;
            unsigned at=n;
            while(at && top[at-1].at<st.st_mtime) at--;
            if(at>=max) continue;
            if(n<max) n++;
            memmove(top+at+1,top+at,(n-1-at)*sizeof *top);
            snprintf(top[at].name,sizeof top[at].name,"%s",e->d_name); top[at].dir=d; top[at].size=st.st_size; top[at].at=st.st_mtime;
        }
        closedir(dir);
    }
    return n;
}
static void crash_list(Conn *s,Args *a) {
    uint64_t max; unsigned total,recent; char path[PATH_TEXT],text[128];
    if(!arg_num(a,"n",20,1,500,&max) || !args_ok(a)) { reject(s,"bad-arguments"); return; }
    Crash *c=calloc(max+1,sizeof *c);
    if(!c) { reject(s,"no-memory"); return; }
    unsigned n=crashes(c,(unsigned)max,&total,&recent); int ok=sendf(s,OK,NULL,0); Out o=rows(s);
    for(unsigned i=0;ok && i<n;i++) {
        snprintf(path,sizeof path,"%s/%s",crash_dirs[c[i].dir],c[i].name);
        putf(&o,"{\"path\":"); put_str(&o,path); putf(&o,",\"name\":"); put_str(&o,c[i].name);
        putf(&o,",\"size\":%" PRId64 ",\"mtime\":%" PRId64 "}",c[i].size,c[i].at);
        ok=row_end(s,&o);
    }
    free(c);
    if(!ok || !rows_end(s,&o)) return;
    int k=snprintf(text,sizeof text,"{\"total\":%u,\"last_24h\":%u}",total,recent); sendf(s,END,text,(unsigned)k);
}

// lines=N gives the end of a file; offset=N (with the ino of the previous answer) continues it. A replaced or shortened file starts over.
static void log_tail(Conn *s,Args *a) {
    enum { LONGEST=16*1024*1024 };
    char path[PATH_TEXT],text[256]; uint64_t lines,offset,limit,ino,from=0; struct stat st; int restarted=0;
    if(!get_path(s,a,path,0)) return;
    int follow=arg(a,"offset")!=NULL;
    if((follow && arg(a,"lines")) || !arg_num(a,"lines",100,1,100000,&lines) || !arg_num(a,"offset",0,0,INT64_MAX,&offset) ||
       !arg_num(a,"limit",4194304,1,LONGEST,&limit) || !arg_num(a,"ino",0,0,INT64_MAX,&ino) || !args_ok(a)) { reject(s,"bad-arguments"); return; }
    int fd=open_regular(s,path,&st);
    if(fd<0) return;
    uint64_t size=(uint64_t)st.st_size;
    if(follow) {
        from=offset;
        if(offset>size || (ino && ino!=((uint64_t)st.st_ino&INT64_MAX))) { from=0; restarted=1; }
    } else {
        // The newline that ends the last line does not count as another line.
        uint64_t at=size,want=lines; from=0;
        while(at && size-at<limit && !from) {
            size_t n=at<CHUNK ? (size_t)at : CHUNK;
            if(!read_at(fd,s->data,n,(off_t)(at-n))) { close(fd); reject(s,"io-error"); return; }
            for(size_t i=n;i--;) if(s->data[i]=='\n' && at-n+i+1<size && !--want) { from=at-n+i+1; break; }
            at-=n;
        }
        if(size-from>limit) from=size-limit;
    }
    uint64_t length=size-from<limit ? size-from : limit;
    int k=snprintf(text,sizeof text,"{\"size\":%" PRIu64 ",\"offset\":%" PRIu64 ",\"ino\":%" PRIu64 ",\"restarted\":%s}",size,from,(uint64_t)st.st_ino&INT64_MAX,restarted ? "true" : "false");
    if(sendf(s,OK,text,(unsigned)k) && send_range(s,fd,from,length,NULL)) {
        k=snprintf(text,sizeof text,"{\"next\":%" PRIu64 "}",from+length); sendf(s,END,text,(unsigned)k);
    }
    close(fd);
}

static void sysctl_json(Out *o,const char *key,const char *name) {
    Value v;
    putf(o,"%s\"%s\":",o->p[o->n-1]=='{' ? "" : ",",key);
    if(sysctl_get(name,&v)) putf(o,"null"); else value_json(o,&v);
}
static int cpu_ticks(uint64_t t[4]) { // user, system, idle, nice
#ifdef __APPLE__
    host_cpu_load_info_data_t c; mach_msg_type_number_t n=HOST_CPU_LOAD_INFO_COUNT; mach_port_t host=mach_host_self();
    kern_return_t e=host_statistics(host,HOST_CPU_LOAD_INFO,(host_info_t)&c,&n);
    mach_port_deallocate(mach_task_self(),host);
    for(int i=0;i<4;i++) t[i]=e ? 0 : c.cpu_ticks[i];
    return !e;
#else
    FILE *f=fopen("/proc/stat","r"); unsigned long long v[4]={0};
    int ok=f && fscanf(f,"cpu %llu %llu %llu %llu",v,v+3,v+1,v+2)==4;
    if(f) fclose(f);
    for(int i=0;i<4;i++) t[i]=v[i];
    return ok;
#endif
}
static void memory_json(Out *o) {
#ifdef __APPLE__
    vm_statistics64_data_t v; mach_msg_type_number_t n=HOST_VM_INFO64_COUNT; mach_port_t host=mach_host_self();
    kern_return_t e=host_statistics64(host,HOST_VM_INFO64,(host_info64_t)&v,&n);
    mach_port_deallocate(mach_task_self(),host);
    uint64_t total=0,page=vm_kernel_page_size; size_t k=sizeof total;
    sysctlbyname("hw.memsize",&total,&k,NULL,0);
    if(e) { putf(o,"null"); return; }
    putf(o,"{\"total\":%" PRIu64 ",\"free\":%" PRIu64 ",\"active\":%" PRIu64 ",\"inactive\":%" PRIu64 ",\"wired\":%" PRIu64 ",\"purgeable\":%" PRIu64
        ",\"compressor\":%" PRIu64 ",\"compressed_data\":%" PRIu64 ",\"swapins\":%" PRIu64 ",\"swapouts\":%" PRIu64 "}",total,page*v.free_count,page*v.active_count,
        page*v.inactive_count,page*v.wire_count,page*v.purgeable_count,page*v.compressor_page_count,page*v.total_uncompressed_pages_in_compressor,(uint64_t)v.swapins,(uint64_t)v.swapouts);
#else
    FILE *f=fopen("/proc/meminfo","r"); char line[128]; unsigned long long total=0,free_=0,v;
    while(f && fgets(line,sizeof line,f)) { if(sscanf(line,"MemTotal: %llu",&v)==1) total=v; if(sscanf(line,"MemAvailable: %llu",&v)==1) free_=v; }
    if(f) fclose(f);
    putf(o,"{\"total\":%llu,\"free\":%llu}",total*1024,free_*1024);
#endif
}
static void telem(Conn *s,Args *a) {
    uint64_t sample,t0[4],t1[4]; double load[3]={-1,-1,-1}; struct statvfs v; char rss[32]; unsigned total,recent; struct timespec boot;
    if(!arg_num(a,"sample_ms",100,0,1000,&sample) || !args_ok(a)) { reject(s,"bad-arguments"); return; }
    Out o={(char *)s->data,0,CHUNK,0};
#ifdef __APPLE__
    int first=cpu_ticks(t0); clock_gettime(CLOCK_MONOTONIC_RAW,&boot);
#else
    int first=cpu_ticks(t0); clock_gettime(CLOCK_BOOTTIME,&boot);
#endif
    if(sample) usleep((useconds_t)sample*1000);
    int second=cpu_ticks(t1);
    if(getloadavg(load,3)!=3) load[0]=load[1]=load[2]=-1;
    putf(&o,"{\"time\":%lld,\"uptime\":%lld,\"loadavg\":[%.2f,%.2f,%.2f],\"cpus\":%ld,\"cpu\":",(long long)time(NULL),(long long)boot.tv_sec,load[0],load[1],load[2],sysconf(_SC_NPROCESSORS_ONLN));
    uint64_t sum=0; for(int i=0;i<4;i++) sum+=t1[i]-t0[i];
    if(first && second && sample && sum) putf(&o,"{\"user\":%.1f,\"system\":%.1f,\"idle\":%.1f}",100.0*(double)(t1[0]+t1[3]-t0[0]-t0[3])/(double)sum,100.0*(double)(t1[1]-t0[1])/(double)sum,100.0*(double)(t1[2]-t0[2])/(double)sum);
    else putf(&o,"null");
    putf(&o,",\"memory\":"); memory_json(&o);
    putf(&o,",\"compressor\":{");
    sysctl_json(&o,"mode","vm.compressor.mode"); sysctl_json(&o,"active","vm.compressor.is_active"); sysctl_json(&o,"bytes_used","vm.compressor_bytes_used");
    sysctl_json(&o,"compressed_bytes","vm.compressor_compressed_bytes"); sysctl_json(&o,"input_bytes","vm.compressor_input_bytes");
    putf(&o,"},\"freezer\":{");
    sysctl_json(&o,"enabled","kern.memorystatus_freeze_enabled"); sysctl_json(&o,"frozen","kern.memorystatus_freeze_count"); sysctl_json(&o,"level","kern.memorystatus_level");
    putf(&o,"},\"disk\":");
    if(disk("/private/var",&v)) disk_json(&o,&v); else putf(&o,"null");
    Proc *l; int n=proc_all(&l); int64_t best[10]={0}; int who[10]={0},k=0;
    for(int i=0;i<n;i++) {
        int64_t r=resident(l[i].pid); int at=k;
        if(r<=0) continue;
        while(at && best[at-1]<r) at--;
        if(at>=10) continue;
        if(k<10) k++;
        for(int j=k-1;j>at;j--) { best[j]=best[j-1]; who[j]=who[j-1]; }
        best[at]=r; who[at]=i;
    }
    putf(&o,",\"processes\":{\"total\":%d,\"top_rss\":[",n);
    for(int i=0;i<k;i++) {
        char path[PATH_TEXT];
        putf(&o,"%s{\"pid\":%d,\"rss\":%" PRId64 ",\"name\":",i ? "," : "",l[who[i]].pid,best[i]);
        put_str(&o,proc_path(l[who[i]].pid,path,sizeof path) ? base(path) : l[who[i]].comm); putf(&o,"}");
    }
    free(l);
    Crash newest[2]; unsigned c=crashes(newest,1,&total,&recent);
    putf(&o,"]},\"crashes\":{\"total\":%u,\"last_24h\":%u,\"newest\":",total,recent);
    if(c) put_str(&o,newest[0].name); else putf(&o,"null");
    rss_string(rss,getpid());
    putf(&o,"},\"hotd\":{\"version\":3,\"pid\":%d,\"uptime\":%ld,\"rss\":%s,\"streaming\":%s},\"hotload\":",getpid(),(long)(now()-started),rss,atomic_load(&stream_on) ? "true" : "false");
    hotload_json(&o); putf(&o,"}");
    send_out(s,OK,&o);
}
