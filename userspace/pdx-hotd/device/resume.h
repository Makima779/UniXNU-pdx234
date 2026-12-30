#pragma once
// Each authenticated upload owns one staging file and immutable identity manifest.
// The OS file length is only a hint. Resume needs matching full and prefix SHA-256.
typedef struct {
    char data[128],index[128],temp[128],backup[128];
    FILE *file;
    unsigned offset;
} Checkpoint;

static void resume_error(Conn *s,const char *code) {
    sendf(s,ERROR,code,(unsigned)strlen(code));
}
static int reserve_upload(const char *name) {
    int slot=-1;
    pthread_mutex_lock(&lock);
    if(!held(name)) {
        for(int i=0;i<WORKERS;i++) if(!reserved[i][0]) { slot=i; break; }
        if(slot>=0) strcpy(reserved[slot],name);
    }
    pthread_mutex_unlock(&lock);
    return slot;
}
static int eligible_private(int fd) {
    struct stat st;
    return !fstat(fd,&st) && eligible(&st) && (st.st_mode&0777)==0600;
}
#include "checkpoints.h"
static int allow_checkpoint(const char *name) {
    struct stat st;
    if(!lstat(name,&st)) {
        if(!eligible(&st)) return 0;
    } else if(errno!=ENOENT || list(NULL)>=FILES) return 0;
    if(checkpoint_exists(name)) return 1;
    char names[MAX_CATALOG][97];
    int n=inventory(names);
    return n>=0 && n<FILES;
}
#include "chunks.h"
static void resume_upload(Conn *s,const char *name,unsigned total,const unsigned char sha[32],
                          const unsigned char *hashes,int repair) {
    Checkpoint cp={0};
    paths_for(&cp,name);
    int slot=reserve_upload(name);
    if(slot<0) { resume_error(s,"busy"); return; }
    const char *error="rejected";
    unsigned char reply[4+MAP_BYTES]={0},got[32];
    unsigned reply_size=hashes ? 4+(blocks(total)+7)/8 : 36;
    struct stat st,path,dst,original={0};
    if(repair && (lstat(name,&original) || !eligible(&original) || original.st_size!=total)) {
        error="repair-target"; goto finish;
    }
    // Manifest creation and quota accounting are serialized, bulk I/O is not.
    int status=inspect_manifest(&cp,name,total,sha,0);
    if(status<0) {
        if(status==-2) error="source-changed";
        if(status==-3) error="metadata-corrupt";
        goto finish;
    }
    int same=committed(s,name,total,sha);
    if(same<0) goto finish;
    if(same) {
        write32(reply,total);
        if(!hashes) memcpy(reply+4,sha,32);
        if(!sendf(s,OK,reply,reply_size) || receive(s)!=END || s->n) goto finish;
        if(fsync(store_fd) || !erase_stage(&cp)) goto finish;
        error=NULL;
        sendf(s,END,sha,32);
        goto finish;
    }
    pthread_mutex_lock(&catalog);
    status=allow_checkpoint(name) ? inspect_manifest(&cp,name,total,sha,1) : -1;
    pthread_mutex_unlock(&catalog);
    if(status<0) { if(status==-4) error="no-space"; goto finish; }
    int fd=open(cp.data,O_RDWR|O_CREAT|O_NOFOLLOW|O_NONBLOCK,0600);
    if(fd<0) { if(errno==ENOSPC) error="no-space"; goto finish; }
    if(!eligible_private(fd) || fstat(fd,&st) || st.st_size>total || !(cp.file=fdopen(fd,"r+b"))) {
        close(fd); goto finish;
    }
    cp.offset=(unsigned)st.st_size;
    if(cp.offset!=total) cp.offset-=cp.offset%CHUNK;
    if((st.st_size!=cp.offset && ftruncate(fd,cp.offset)) || fsync(store_fd)) goto finish;
    if(repair && !seed_repair(s,&cp,name,total,&original)) goto finish;
    write32(reply,cp.offset);
    if(hashes) {
        unsigned char *local=malloc(32*(blocks(cp.offset)+1));
        if(!local) goto finish;
        int valid=hash_range(s,cp.file,cp.offset,local);
        if(valid) mismatch_map(reply+4,total,hashes,cp.offset,local);
        free(local);
        if(!valid) goto finish;
    } else if(!digest_prefix(s,cp.file,cp.offset,reply+4) || fseek(cp.file,cp.offset,SEEK_SET)) goto finish;
    error=NULL;
    if(!sendf(s,OK,reply,reply_size)) goto finish;
    unsigned written=0;
    for(unsigned i=hashes ? 0 : cp.offset/CHUNK;i<blocks(total);i++) {
        if(hashes ? !selected(reply+4,i) : cp.offset==total) continue;
        unsigned op=receive(s);
        if(!op) goto finish;
        unsigned n=block_len(total,i);
        if(op!=DATA || s->n!=n) { error="rejected"; goto finish; }
        if(hashes && (!block_hash(s->data,n,got) || memcmp(got,hashes+32*i,32))) {
            error="chunk-mismatch"; goto finish;
        }
        if(fseek(cp.file,i*CHUNK,SEEK_SET)) { error="rejected"; goto finish; }
        if(fwrite(s->data,1,n,cp.file)!=n || fflush(cp.file)) {
            error=errno==ENOSPC ? "no-space" : "rejected"; goto finish;
        }
        written+=n;
        if(written%(4*1024*1024)==0 && fsync(fd)) {
            error=errno==ENOSPC ? "no-space" : "rejected"; goto finish;
        }
    }
    if(receive(s)!=END || s->n) goto finish;
    error="rejected";
    if(commit_sync(fd)) { if(errno==ENOSPC) error="no-space"; goto finish; }
    if(!digest_prefix(s,cp.file,total,got)) goto finish;
    if(memcmp(got,sha,32)) {
        error="digest-mismatch";
        if(!hashes) erase_stage(&cp);
        goto finish;
    }
    if(fstat(fd,&st) || !eligible(&st) || st.st_size!=total || lstat(cp.data,&path) ||
       path.st_dev!=st.st_dev || path.st_ino!=st.st_ino) goto finish;
    int closed=fclose(cp.file);
    cp.file=NULL;
    if(closed) goto finish;
    pthread_mutex_lock(&lock);
    int allowed=!lstat(name,&dst) ? eligible(&dst) : errno==ENOENT && list(NULL)<FILES;
    if(repair) allowed=!lstat(name,&dst) && eligible(&dst) && dst.st_dev==original.st_dev &&
                       dst.st_ino==original.st_ino && dst.st_size==original.st_size &&
                       dst.st_mtime==original.st_mtime;
    int done=allowed && !rename(cp.data,name);
    pthread_mutex_unlock(&lock);
    if(done) {
        post_rename();
        error="commit-uncertain";
        if(!fsync(store_fd) && erase_stage(&cp)) { error=NULL; sendf(s,END,got,sizeof got); }
    }
finish:
    if(cp.file) fclose(cp.file);
    pthread_mutex_lock(&lock);
    reserved[slot][0]=0;
    pthread_mutex_unlock(&lock);
    if(error) resume_error(s,error);
}
static void resume_download(Conn *s,const char *name,unsigned total,const unsigned char sha[32],
                            unsigned offset,const unsigned char prefix[32]) {
    int fd=open(name,O_RDONLY|O_NOFOLLOW|O_NONBLOCK);
    struct stat st;
    if(fd<0 || fstat(fd,&st) || !eligible(&st)) {
        if(fd>=0) close(fd);
        fail(s); return;
    }
    FILE *f=fdopen(fd,"rb");
    if(!f) { close(fd); fail(s); return; }
    unsigned char got[32];
    if(st.st_size!=total || !digest_prefix(s,f,total,got) || memcmp(got,sha,32))
        resume_error(s,"source-changed");
    else if(!digest_prefix(s,f,offset,got) || memcmp(got,prefix,32))
        resume_error(s,"prefix-mismatch");
    else emit(s,f,total-offset);
    fclose(f);
}
static void resume_request(Conn *s,unsigned op) {
    unsigned header=op==RPUT ? 36 : 72;
    if(s->n<=header || !name_ok((char*)s->data+header,s->n-header)) { fail(s); return; }
    unsigned total=read32(s->data);
    if(total>LIMIT) { fail(s); return; }
    char name[97];
    unsigned char sha[32],prefix[32];
    memcpy(name,s->data+header,s->n-header+1);
    memcpy(sha,s->data+4,32);
    if(op==RGET) {
        unsigned offset=read32(s->data+36);
        if(offset>total) { fail(s); return; }
        memcpy(prefix,s->data+40,32);
        resume_download(s,name,total,sha,offset,prefix);
    } else {
        resume_upload(s,name,total,sha,NULL,0);
    }
}
static void selective_request(Conn *s,unsigned op) {
    if(s->n<=40) { fail(s); return; }
    unsigned total=read32(s->data),arg=read32(s->data+36);
    if(total>LIMIT || (op==SPUT ? arg>1 : arg>total || (arg!=total && arg%CHUNK))) {
        fail(s); return;
    }
    unsigned bytes=32*blocks(op==SPUT ? total : arg),header=40+bytes;
    if(s->n<=header || !name_ok((char*)s->data+header,s->n-header)) { fail(s); return; }
    char name[97];
    unsigned char sha[32],*hashes=malloc(bytes+1);
    if(!hashes) { fail(s); return; }
    memcpy(name,s->data+header,s->n-header+1);
    memcpy(sha,s->data+4,32);
    memcpy(hashes,s->data+40,bytes);
    if(op==SPUT) resume_upload(s,name,total,sha,hashes,(int)arg);
    else selective_download(s,name,total,sha,arg,hashes);
    free(hashes);
}
