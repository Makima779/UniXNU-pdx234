#pragma once
// Absolute device paths for the v3 file requests. Every component is opened with O_NOFOLLOW from a fixed root,
// so a link anywhere in the path is refused, not followed. The lab build puts the same tree under its own directory.
enum { PATH_TEXT=1024 };
static int root_fd=-1;
#define HOT_LIB "/private/var/ngpu/display-lib/"
#define HOT_BIN "/private/var/ngpu/display-bin/"
static const char *const hot_roots[]={HOT_LIB,HOT_BIN,"/private/var/ngpu/video-dec/","/private/var/ngpu/fp-ta/","/private/var/tmp/",NULL};
static const char *const read_roots[]={"/private/var/","/usr/","/System/","/Library/",NULL};
static const char *const write_roots[]={"/private/var/tmp/","/private/var/ngpu/","/private/var/mobile/Library/Logs/",
    "/private/var/mobile/Library/Preferences/","/private/var/mobile/Library/Caches/",NULL};

static int path_clean(const char *in,char out[PATH_TEXT]) {
    const char *head="";
    if(!strncmp(in,"/var/",5) || !strcmp(in,"/var")) head="/private";
    else if(!strncmp(in,"/tmp/",5) || !strcmp(in,"/tmp")) head="/private/var";
    size_t n=strlen(in);
    if(n>1 && in[n-1]=='/') n--;
    if(n<2 || in[0]!='/' || n+strlen(head)>=PATH_TEXT) return 0;
    snprintf(out,PATH_TEXT,"%s%.*s",head,(int)n,in);
    for(const char *p=out;*p;) {
        const char *e=strchr(++p,'/');
        size_t k=e ? (size_t)(e-p) : strlen(p);
        if(!k || k>255 || (k==1 && p[0]=='.') || (k==2 && !memcmp(p,"..",2))) return 0;
        p+=k;
    }
    return 1;
}
// self=1 also accepts a root directory itself (listing it, never changing it).
static int path_under(const char *path,const char *const *roots,int self) {
    for(;*roots;roots++) {
        size_t n=strlen(*roots);
        if(!strncmp(path,*roots,n) && path[n]) return 1;
        if(self && strlen(path)==n-1 && !strncmp(path,*roots,n-1)) return 1;
    }
    return 0;
}
static int path_has(const char *path,const char *name) {
    size_t n=strlen(name);
    for(const char *p=path;(p=strchr(p,'/'));) if(!strncasecmp(++p,name,n) && (!p[n] || p[n]=='/')) return 1;
    return 0;
}
// Key material and the off switch are never reachable, whatever the spelling. The transfer store has its own requests.
// Two non-ASCII letters fold to k and s on a case-insensitive volume, so a path with one of them counts as secret too.
static int path_secret(const char *path) {
    if(strstr(path,"\xe2\x84\xaa") || strstr(path,"\xc5\xbf")) return 1;
    return path_has(path,"Keychains") || path_has(path,"pdx_hotd.key");
}
static int path_readable(const char *path) { return path_under(path,read_roots,1) && !path_secret(path); }
static int path_writable(const char *path) { // plain ASCII names only
    for(const char *p=path;*p;p++) if(*p<32 || *p>126) return 0;
    return path_under(path,write_roots,0) && !path_secret(path) && !path_has(path,"pdx_hotd_off") && !path_has(path,"pdx-hotd-files");
}
static int path_parent(const char *path,char leaf[256]) {
    int fd=fcntl(root_fd,F_DUPFD_CLOEXEC,3);
    while(fd>=0) {
        const char *e=strchr(++path,'/');
        size_t k=e ? (size_t)(e-path) : strlen(path);
        memcpy(leaf,path,k); leaf[k]=0;
        if(!e) return fd;
        int next=openat(fd,leaf,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC),saved=errno;
        close(fd); errno=saved;
        fd=next; path=e;
    }
    return -1;
}
static int path_open(const char *path,int flags) {
    char leaf[256];
    int dir=path_parent(path,leaf);
    if(dir<0) return -1;
    int fd=openat(dir,leaf,flags|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC),saved=errno;
    close(dir); errno=saved;
    return fd;
}
// A second name for the key file (hard link) is the key file.
static int fd_is_key(const struct stat *st) {
    struct stat key;
    int fd=path_open("/private/var/tmp/pdx_hotd.key",O_RDONLY);
    int same=fd>=0 && !fstat(fd,&key) && key.st_dev==st->st_dev && key.st_ino==st->st_ino;
    if(fd>=0) close(fd);
    return same;
}
static const char *why(int e) {
    switch(e) {
        case ENOENT: return "not-found";
        case ENOTDIR: return "not-a-directory"; // Darwin and Linux also report this for a linked parent directory
        case ELOOP: return "symlink-refused";
        case EACCES: case EPERM: return "permission-denied";
        case ENOSPC: case EDQUOT: return "no-space";
        case ENOTEMPTY: return "directory-not-empty";
        case EEXIST: return "exists";
        case EROFS: return "read-only-filesystem";
        case EISDIR: return "is-a-directory";
        default: return "io-error";
    }
}
static int temp_at(int dir,char name[32]) {
    unsigned char r[8]; char hex[17];
    arc4random_buf(r,sizeof r); hex_text(hex,r,sizeof r);
    snprintf(name,32,".hot-%s",hex);
    return openat(dir,name,O_RDWR|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
}
