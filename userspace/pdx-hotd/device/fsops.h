#pragma once
// v3 file requests. Paths are checked by paths.h; a file becomes visible only complete, by rename.
static const char *kind(mode_t m) {
    return S_ISREG(m) ? "file" : S_ISDIR(m) ? "dir" : S_ISLNK(m) ? "link" : S_ISCHR(m) || S_ISBLK(m) ? "device" : S_ISFIFO(m) ? "fifo" : S_ISSOCK(m) ? "socket" : "other";
}
static void stat_json(Out *o,const struct stat *st) {
    putf(o,"\"type\":\"%s\",\"size\":%lld,\"mode\":\"%04o\",\"uid\":%u,\"gid\":%u,\"nlink\":%u,\"mtime\":%lld,\"ino\":%llu",kind(st->st_mode),
        (long long)st->st_size,(unsigned)st->st_mode&07777,(unsigned)st->st_uid,(unsigned)st->st_gid,(unsigned)st->st_nlink,
        (long long)st->st_mtime,(unsigned long long)st->st_ino);
}
static int get_path(Conn *s,Args *a,char path[PATH_TEXT],int write) {
    const char *v=arg(a,"path");
    if(!v || !path_clean(v,path)) { reject(s,"bad-path"); return 0; }
    if(!(write ? path_writable(path) : path_readable(path))) { reject(s,"path-not-allowed"); return 0; }
    return 1;
}
static void fs_ls(Conn *s,Args *a) {
    char path[PATH_TEXT],link[PATH_TEXT]; int fd=-1; DIR *d; struct dirent *e; unsigned total=0;
    if(!get_path(s,a,path,0)) return;
    if(!args_ok(a)) { reject(s,"bad-arguments"); return; }
    if((fd=path_open(path,O_RDONLY|O_DIRECTORY))<0 || !(d=fdopendir(fd))) { reject(s,why(errno)); if(fd>=0) close(fd); return; }
    int ok=sendf(s,OK,NULL,0);
    Out o=rows(s);
    while(ok && (e=readdir(d))) {
        struct stat st;
        if(!strcmp(e->d_name,".") || !strcmp(e->d_name,"..") || fstatat(fd,e->d_name,&st,AT_SYMLINK_NOFOLLOW)) continue;
        putf(&o,"{\"name\":"); put_str(&o,e->d_name); putf(&o,","); stat_json(&o,&st);
        if(S_ISLNK(st.st_mode)) {
            ssize_t k=readlinkat(fd,e->d_name,link,sizeof link-1);
            if(k>=0) { link[k]=0; putf(&o,",\"target\":"); put_str(&o,link); }
        }
        putf(&o,"}"); total++;
        ok=row_end(s,&o);
    }
    closedir(d);
    if(ok && rows_end(s,&o)) { int k=snprintf(link,sizeof link,"{\"entries\":%u}",total); sendf(s,END,link,(unsigned)k); }
}
static void fs_stat(Conn *s,Args *a) {
    char path[PATH_TEXT],leaf[256],link[PATH_TEXT],hex[65]; struct stat st; uint64_t sum; unsigned char h[32];
    if(!get_path(s,a,path,0)) return;
    if(!arg_num(a,"sha",0,0,1,&sum) || !args_ok(a)) { reject(s,"bad-arguments"); return; }
    int dir=path_parent(path,leaf);
    if(dir<0 || fstatat(dir,leaf,&st,AT_SYMLINK_NOFOLLOW)) { reject(s,why(errno)); if(dir>=0) close(dir); return; }
    char text[8192]; Out o={text,0,sizeof text,0};
    putf(&o,"{\"path\":"); put_str(&o,path); putf(&o,","); stat_json(&o,&st);
    if(S_ISLNK(st.st_mode)) {
        ssize_t k=readlinkat(dir,leaf,link,sizeof link-1);
        if(k>=0) { link[k]=0; putf(&o,",\"target\":"); put_str(&o,link); }
    } else if(sum && S_ISREG(st.st_mode)) {
        int fd=openat(dir,leaf,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
        if(fd<0 || fstat(fd,&st) || fd_is_key(&st) || !sha_fd(fd,s->data,CHUNK,h)) { if(fd>=0) close(fd); close(dir); reject(s,"io-error"); return; }
        close(fd); hex_text(hex,h,32); putf(&o,",\"sha256\":\"%s\"",hex);
    }
    close(dir);
    putf(&o,"}"); send_out(s,OK,&o);
}
static int open_regular(Conn *s,const char *path,struct stat *st) {
    int fd=path_open(path,O_RDONLY);
    if(fd<0) { reject(s,why(errno)); return -1; }
    if(fstat(fd,st) || !S_ISREG(st->st_mode) || fd_is_key(st)) { close(fd); reject(s,"not-a-regular-file"); return -1; }
    return fd;
}
// Sends length bytes from offset as DATA. 0 when the connection or the file failed; the file case has been reported.
static int send_range(Conn *s,int fd,uint64_t offset,uint64_t length,Sha *sum) {
    while(length) {
        size_t n=length<CHUNK ? (size_t)length : CHUNK;
        ssize_t k=pread(fd,s->data,n,(off_t)offset);
        if(k<0 && errno==EINTR) continue;
        if(k<=0) { reject(s,k ? "io-error" : "file-changed"); return 0; }
        if((sum && !sha_add(sum,s->data,(size_t)k)) || !sendf(s,DATA,s->data,(unsigned)k)) return 0;
        offset+=(uint64_t)k; length-=(uint64_t)k;
    }
    return 1;
}
static void fs_get(Conn *s,Args *a) {
    char path[PATH_TEXT],text[512],hex[65]; struct stat st; uint64_t offset,length; unsigned char h[32]; Sha sum;
    if(!get_path(s,a,path,0)) return;
    if(!arg_num(a,"offset",0,0,INT64_MAX,&offset) || !arg_num(a,"length",INT64_MAX,0,INT64_MAX,&length) || !args_ok(a)) { reject(s,"bad-arguments"); return; }
    int fd=open_regular(s,path,&st);
    if(fd<0) return;
    if(offset>(uint64_t)st.st_size) { close(fd); reject(s,"bad-offset"); return; }
    if(length>(uint64_t)st.st_size-offset) length=(uint64_t)st.st_size-offset;
    Out o={text,0,sizeof text,0};
    putf(&o,"{\"offset\":%" PRIu64 ",\"length\":%" PRIu64 ",",offset,length); stat_json(&o,&st); putf(&o,"}");
    if(!sha_init(&sum)) { sha_drop(&sum); reject(s,"no-memory"); }
    else if(send_out(s,OK,&o) && send_range(s,fd,offset,length,&sum)) {
        if(sha_end(&sum,h)) { hex_text(hex,h,32); int k=snprintf(text,sizeof text,"{\"sha256\":\"%s\"}",hex); sendf(s,END,text,(unsigned)k); }
    } else sha_drop(&sum);
    close(fd);
}

// An upload in a private file next to its destination.
typedef struct { int dir,fd; char leaf[256],tmp[32]; unsigned char sha[32]; } Upload;
static void upload_drop(Upload *u) {
    if(u->fd>=0) { close(u->fd); unlinkat(u->dir,u->tmp,0); }
    if(u->dir>=0) close(u->dir);
    u->fd=u->dir=-1;
}
// want is NULL or the expected SHA-256. Reports its own errors.
static int upload(Conn *s,Upload *u,const char *path,uint64_t size,const unsigned char *want) {
    struct statvfs v; Sha sum;
    u->fd=-1;
    if((u->dir=path_parent(path,u->leaf))<0) { reject(s,why(errno)); return 0; }
    if(!fstatvfs(u->dir,&v) && (uint64_t)v.f_bavail*v.f_frsize<size+16777216) { reject(s,"no-space"); return 0; }
    if((u->fd=temp_at(u->dir,u->tmp))<0) { reject(s,why(errno)); return 0; }
    if(!sha_init(&sum)) { sha_drop(&sum); reject(s,"no-memory"); return 0; }
    if(!sendf(s,OK,NULL,0)) { sha_drop(&sum); return 0; }
    const char *bad=NULL;
    while(size && !bad) {
        if(receive(s)!=DATA || !s->n || s->n>size) { sha_drop(&sum); return 0; }
        for(unsigned at=0;at<s->n && !bad;) {
            ssize_t k=write(u->fd,s->data+at,s->n-at);
            if(k<0 && errno==EINTR) continue;
            if(k<=0) bad=why(k ? errno : ENOSPC); else at+=(unsigned)k;
        }
        if(!sha_add(&sum,s->data,s->n)) bad="io-error";
        size-=s->n;
    }
    if(bad) { sha_drop(&sum); reject(s,bad); return 0; }
    if(receive(s)!=END || s->n) { sha_drop(&sum); return 0; }
    if(!sha_end(&sum,u->sha)) { reject(s,"io-error"); return 0; }
    if(want && memcmp(want,u->sha,32)) { reject(s,"sha256-mismatch"); return 0; }
    return 1;
}
// Owner and mode of the finished file: those of the file it replaces, else the directory's owner and the given default.
static const char *upload_finish(Upload *u,const struct stat *old,int has_mode,unsigned mode) {
    struct stat st;
    if(!old && fstat(u->dir,&st)) return why(errno);
    if(old) { st=*old; if(!has_mode) mode=(unsigned)old->st_mode&0777; }
    if((fchown(u->fd,st.st_uid,st.st_gid) && errno!=EPERM) || fchmod(u->fd,(mode_t)mode) || fsync(u->fd)) return why(errno);
    return NULL;
}
static int sha_arg(Args *a,unsigned char want[32],int *given) {
    const char *v=arg(a,"sha256");
    *given=v!=NULL;
    return !v || hex_bytes(v,want,32);
}
static void fs_put(Conn *s,Args *a) {
    char path[PATH_TEXT],hex[65]; uint64_t size; unsigned mode; unsigned char want[32]; int given; struct stat st;
    if(!get_path(s,a,path,1)) return;
    int has_mode=arg(a,"mode")!=NULL;
    if(!arg(a,"size") || !arg_num(a,"size",0,0,(uint64_t)1<<40,&size) || !arg_mode(a,"mode",0644,&mode) || !sha_arg(a,want,&given) || !args_ok(a)) { reject(s,"bad-arguments"); return; }
    Upload u;
    if(!upload(s,&u,path,size,given ? want : NULL)) { upload_drop(&u); return; }
    int exists=!fstatat(u.dir,u.leaf,&st,AT_SYMLINK_NOFOLLOW);
    const char *bad=exists && !S_ISREG(st.st_mode) ? "not-a-regular-file" : upload_finish(&u,exists ? &st : NULL,has_mode,mode);
    if(!bad && renameat(u.dir,u.tmp,u.dir,u.leaf)) bad=why(errno);
    if(bad) { reject(s,bad); upload_drop(&u); return; }
    close(u.fd); u.fd=-1;
    fsync(u.dir); upload_drop(&u);
    hex_text(hex,u.sha,32);
    char text[256]; int k=snprintf(text,sizeof text,"{\"size\":%" PRIu64 ",\"sha256\":\"%s\",\"replaced\":%s}",size,hex,exists ? "true" : "false");
    sendf(s,END,text,(unsigned)k);
}
// FS_RM removes one file, link or empty directory. FS_MKDIR makes one directory. FS_CHMOD changes permission bits only.
static void fs_change(Conn *s,Args *a,unsigned op) {
    char path[PATH_TEXT],leaf[256]; unsigned mode=0755; struct stat st; int e=0;
    if(!get_path(s,a,path,1)) return;
    if((op==FS_CHMOD && !arg(a,"mode")) || (op!=FS_RM && !arg_mode(a,"mode",0755,&mode)) || !args_ok(a)) { reject(s,"bad-arguments"); return; }
    int dir=path_parent(path,leaf);
    if(dir<0) { reject(s,why(errno)); return; }
    if(op==FS_MKDIR) {
        struct stat up;
        if(mkdirat(dir,leaf,(mode_t)mode)) e=errno;
        else {
            int fd=openat(dir,leaf,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC); // the service umask is 077
            if(fd<0 || fstat(dir,&up) || (fchown(fd,up.st_uid,up.st_gid) && errno!=EPERM) || fchmod(fd,(mode_t)mode)) e=errno;
            if(fd>=0) close(fd);
        }
    } else if(fstatat(dir,leaf,&st,AT_SYMLINK_NOFOLLOW)) e=errno;
    else if(op==FS_RM) { if(unlinkat(dir,leaf,S_ISDIR(st.st_mode) ? AT_REMOVEDIR : 0)) e=errno; }
    else {
        int fd=openat(dir,leaf,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
        if(fd<0) e=errno;
        else if(fstat(fd,&st) || (!S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode)) || fd_is_key(&st)) e=EPERM;
        else if(fchmod(fd,(mode_t)mode)) e=errno;
        if(fd>=0) close(fd);
    }
    if(!e) fsync(dir);
    close(dir);
    if(e) reject(s,why(e)); else sendf(s,OK,"{}",2);
}
static void disk_json(Out *o,const struct statvfs *v) {
    uint64_t unit=v->f_frsize;
    putf(o,"{\"total\":%" PRIu64 ",\"free\":%" PRIu64 ",\"available\":%" PRIu64 ",\"used\":%" PRIu64 ",\"files\":%" PRIu64 ",\"files_free\":%" PRIu64 "}",
        unit*v->f_blocks,unit*v->f_bfree,unit*v->f_bavail,unit*(v->f_blocks-v->f_bfree),(uint64_t)v->f_files,(uint64_t)v->f_ffree);
}
static int disk(const char *path,struct statvfs *v) {
    int fd=path_open(path,O_RDONLY);
    int ok=fd>=0 && !fstatvfs(fd,v),saved=errno;
    if(fd>=0) close(fd);
    errno=saved;
    return ok;
}
static void fs_df(Conn *s,Args *a) {
    char path[PATH_TEXT]="/private/var",text[512]; struct statvfs v; const char *p=arg(a,"path");
    if(p && !get_path(s,a,path,0)) return;
    if(!args_ok(a)) { reject(s,"bad-arguments"); return; }
    if(!disk(path,&v)) { reject(s,why(errno)); return; }
    Out o={text,0,sizeof text,0}; disk_json(&o,&v); send_out(s,OK,&o);
}
