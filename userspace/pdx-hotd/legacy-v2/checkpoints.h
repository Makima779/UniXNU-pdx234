#pragma once
// store_fd is the locked private directory descriptor, unchanged until all workers stop.
static int store_fd;
// Fault hooks exist only in the separate WSL test binary. No protocol controls them.
static int commit_sync(int fd) {
#if defined(PDX_FAULT_TEST) && defined(__linux__)
    if(getenv("LAB_ENOSPC")) { errno=ENOSPC; return -1; }
#endif
    return fsync(fd);
}
static void post_rename(void) {
#if defined(PDX_FAULT_TEST) && defined(__linux__)
    if(getenv("LAB_POWER_LOSS")) raise(SIGKILL);
#endif
}
static pthread_mutex_t catalog=PTHREAD_MUTEX_INITIALIZER;
enum { ID_BYTES=145, MAX_CATALOG=64 };
static void paths_for(Checkpoint *cp,const char *name) {
    snprintf(cp->index,sizeof cp->index,".r2-%s.idx",name);
    snprintf(cp->backup,sizeof cp->backup,".r2-%s.bak",name);
    snprintf(cp->temp,sizeof cp->temp,".r2-%s.tmp",name);
    snprintf(cp->data,sizeof cp->data,".r2-%s.dat",name);
}
static int safe_entry(const char *path,struct stat *st) {
    if(lstat(path,st)) return errno==ENOENT ? 0 : -1;
    return eligible(st) && (st->st_mode&0777)==0600 ? 1 : -1;
}
static int erase_stage(Checkpoint *cp) {
    const char *p[]={cp->data,cp->temp,cp->backup,cp->index};
    struct stat st;
    for(int i=0;i<4;i++) if(safe_entry(p[i],&st)<0) return 0;
    for(int i=0;i<4;i++) if(unlink(p[i]) && errno!=ENOENT) return 0;
    return !fsync(store_fd);
}
// -2 unsafe/I/O failure, -1 malformed, 0 absent, 1 complete.
static int read_identity(const char *path,const char *name,unsigned char id[ID_BYTES]) {
    int fd=open(path,O_RDONLY|O_NONBLOCK|O_NOFOLLOW);
    if(fd<0) return errno==ENOENT ? 0 : -2;
    struct stat st;
    int safe=eligible_private(fd) && !fstat(fd,&st);
    ssize_t n=safe ? read(fd,id,ID_BYTES) : -1;
    close(fd);
    if(n<0) return -2;
    if(st.st_size!=ID_BYTES || n!=ID_BYTES || memcmp(id,"RSM2",4) ||
       read32(id+4)>LIMIT || read32(id+141)!=crc32(0,id,141) ||
       strncmp((char*)id+40,name,101)) return -1;
    return 1;
}
static int publish_identity(Checkpoint *cp,const char *dest,const unsigned char *id) {
    struct stat st;
    int tmp=safe_entry(cp->temp,&st);
    if(tmp<0 || (tmp && unlink(cp->temp))) return 0;
    int fd=open(cp->temp,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0600);
    if(fd<0) return 0;
    int ok=write(fd,id,ID_BYTES)==ID_BYTES && !fsync(fd);
    int saved=errno;
    if(close(fd)) { saved=errno; ok=0; }
    if(!ok) { unlink(cp->temp); errno=saved; return 0; }
    return !rename(cp->temp,dest) && !fsync(store_fd);
}
static int inspect_manifest(Checkpoint *cp,const char *name,unsigned total,
                            const unsigned char sha[32],int create) {
    unsigned char identity[ID_BYTES]={0},a[ID_BYTES],b[ID_BYTES];
    memcpy(identity,"RSM2",4);
    write32(identity+4,total);
    memcpy(identity+8,sha,32);
    memcpy(identity+40,name,strlen(name));
    write32(identity+141,(uint32_t)crc32(0,identity,141));
    int x=read_identity(cp->index,name,a),y=read_identity(cp->backup,name,b);
    if(x==-2 || y==-2) return -1;
    if(x==1 && y==1 && memcmp(a,b,ID_BYTES)) return -3;
    if(x==1 || y==1) {
        if(memcmp(identity,x==1?a:b,ID_BYTES)) return -2;
    } else {
        struct stat st;
        if(x || y || safe_entry(cp->data,&st)!=0) return -3;
        if(!create) return 0;
    }
    if(create && ((x!=1 && !publish_identity(cp,cp->index,identity)) ||
                  (y!=1 && !publish_identity(cp,cp->backup,identity))))
        return errno==ENOSPC ? -4 : -1;
    return 1;
}
static int inventory(char names[][97]) {
    DIR *dir=opendir(".");
    if(!dir) return -1;
    int count=0;
    for(;;) {
        errno=0;
        struct dirent *p=readdir(dir);
        if(!p) { if(errno) count=-1; break; }
        const char *path=p->d_name;
        size_t len=strlen(path);
        if(len<9 || len>104 || strncmp(path,".r2-",4)) continue;
        const char *ext=path+len-4;
        if(strcmp(ext,".idx") && strcmp(ext,".bak") && strcmp(ext,".dat") && strcmp(ext,".tmp")) continue;
        char name[97]={0};
        memcpy(name,path+4,len-8);
        if(!name_ok(name,len-8)) continue;
        int i=0;
        while(i<count && strcmp(names[i],name)) i++;
        if(i==count) {
            if(count==MAX_CATALOG) { count=-1; break; }
            strcpy(names[count++],name);
        }
    }
    closedir(dir);
    return count;
}
static const char *describe(Checkpoint *cp,const char *name,unsigned *bytes,time_t *latest) {
    const char *paths[]={cp->data,cp->index,cp->backup,cp->temp};
    for(int i=0;i<4;i++) {
        struct stat st;
        int v=safe_entry(paths[i],&st);
        if(v<0) return "unsafe";
        if(v==1) {
            if(!i) *bytes=(unsigned)st.st_size;
            if(st.st_mtime>*latest) *latest=st.st_mtime;
        }
    }
    unsigned char a[ID_BYTES],b[ID_BYTES];
    int x=read_identity(cp->index,name,a),y=read_identity(cp->backup,name,b);
    if(x==-2 || y==-2) return "unsafe";
    if(x!=1 && y!=1) return "corrupt";
    if(x==1 && y==1 && memcmp(a,b,ID_BYTES)) return "conflict";
    unsigned total=read32((x==1?a:b)+4);
    if(*bytes>total) return "corrupt";
    if(*bytes!=total && *bytes%CHUNK) return "partial-tail";
    return x==1 && y==1 ? "ready" : "degraded";
}
// op = 0 list, 1 prune, 2 discard. Destructive requests require an explicit apply bit.
static void checkpoint_request(Conn *s) {
    if(s->n<6) { fail(s); return; }
    unsigned action=s->data[0],apply=s->data[1],ttl=read32(s->data+2);
    if(action>2 || apply>1 || (!action && apply) || (action==1 && ttl<3600) ||
       (action==2 ? !name_ok((char*)s->data+6,s->n-6) : s->n!=6)) { fail(s); return; }
    char names[MAX_CATALOG][97],out[16384];
    size_t used=0;
    time_t current=time(NULL);
    pthread_mutex_lock(&catalog);
    int n;
    if(action==2) { strcpy(names[0],(char*)s->data+6); n=1; }
    else n=inventory(names);
    for(int i=0;i<n;i++) {
        char *name=names[i];
        Checkpoint cp={0};
        paths_for(&cp,name);
        unsigned bytes=0;
        time_t latest=0;
        int slot=reserve_upload(name);
        const char *state=slot<0 ? "active" : describe(&cp,name,&bytes,&latest);
        long long age=latest && current>latest ? (long long)(current-latest) : 0;
        int match=slot>=0 && latest>0 && strcmp(state,"unsafe") &&
                  (action==2 || (action==1 && age>=ttl));
        const char *result=!match ? "kept" : !apply ? "would-remove" :
                           erase_stage(&cp) ? "removed" : "failed";
        if(slot>=0) {
            pthread_mutex_lock(&lock);
            reserved[slot][0]=0;
            pthread_mutex_unlock(&lock);
        }
        int k=snprintf(out+used,sizeof out-used,
             "{\"name\":\"%s\",\"state\":\"%s\",\"bytes\":%u,\"age_s\":%lld,\"action\":\"%s\"}\n",
             name,!latest && slot>=0 && strcmp(state,"unsafe") ? "absent" : state,bytes,age,result);
        if(k<=0 || (size_t)k>=sizeof out-used) { n=-1; break; }
        used+=(size_t)k;
    }
    pthread_mutex_unlock(&catalog);
    if(n<0) fail(s);
    else sendf(s,OK,out,(unsigned)used);
}

// Only read a verified destination on an ambiguous retry. Never rewrite it.
static int committed(Conn *s,const char *name,unsigned total,const unsigned char sha[32]) {
    struct stat st;
    if(lstat(name,&st) || !eligible(&st) || st.st_size!=total) return 0;
    int fd=open(name,O_RDONLY|O_NONBLOCK|O_NOFOLLOW);
    if(fd<0) return -1;
    FILE *f=fdopen(fd,"rb");
    if(!f) { close(fd); return -1; }
    unsigned char digest[32];
    struct stat current;
    int ok=!fstat(fd,&current) && current.st_dev==st.st_dev && current.st_ino==st.st_ino &&
           digest_prefix(s,f,total,digest);
    fclose(f);
    return ok ? !memcmp(digest,sha,32) : -1;
}
