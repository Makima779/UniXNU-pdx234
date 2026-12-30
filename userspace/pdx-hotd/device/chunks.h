#pragma once
// All vectors are authenticated by the normal PDX2 frame MAC. Block i always
// refers to file offset i*CHUNK. No peer-provided offsets are used as write addresses.
enum { MAX_BLOCKS=(LIMIT+CHUNK-1)/CHUNK, MAP_BYTES=(MAX_BLOCKS+7)/8 };
static unsigned blocks(unsigned size) { return (size+CHUNK-1)/CHUNK; }
static unsigned block_len(unsigned size,unsigned i) {
    unsigned n=size-i*CHUNK;
    return n<CHUNK ? n : CHUNK;
}
static int block_hash(const void *p,unsigned n,unsigned char out[32]) {
#ifdef __APPLE__
    return CC_SHA256(p,n,out)!=NULL;
#else
    unsigned len=0;
    return EVP_Digest(p,n,out,&len,EVP_sha256(),NULL) && len==32;
#endif
}
static int hash_range(Conn *s,FILE *f,unsigned size,unsigned char *hashes) {
    if(fseek(f,0,SEEK_SET)) return 0;
    for(unsigned i=0;i<blocks(size);i++) {
        unsigned n=block_len(size,i);
        if(fread(s->data,1,n,f)!=n || !block_hash(s->data,n,hashes+i*32)) return 0;
    }
    return 1;
}
static void mismatch_map(unsigned char *bits,unsigned size,const unsigned char *source,
                         unsigned have,const unsigned char *local) {
    memset(bits,0,MAP_BYTES);
    for(unsigned i=0;i<blocks(size);i++)
        if(i>=blocks(have) || memcmp(source+32*i,local+32*i,32))
            bits[i/8]|=(unsigned char)(1u<<(i%8));
}
static int selected(const unsigned char *bits,unsigned i) {
    return bits[i/8]&(1u<<(i%8));
}
// Copy the local candidate to a private file. Repairs never modify the published inode.
static int seed_repair(Conn *s,Checkpoint *cp,const char *name,unsigned total,struct stat *original) {
    int fd=open(name,O_RDONLY|O_NONBLOCK|O_NOFOLLOW);
    if(fd<0) return 0;
    FILE *src=fdopen(fd,"rb");
    if(!src) { close(fd); return 0; }
    int ok=!fstat(fd,original) && eligible(original) && original->st_size==total &&
           !fseek(src,cp->offset,SEEK_SET) && !fseek(cp->file,cp->offset,SEEK_SET);
    while(ok && cp->offset<total) {
        unsigned n=block_len(total,cp->offset/CHUNK);
        ok=fread(s->data,1,n,src)==n && fwrite(s->data,1,n,cp->file)==n;
        if(ok) cp->offset+=n;
    }
    fclose(src);
    return ok && !fflush(cp->file);
}

static void selective_download(Conn *s,const char *name,unsigned total,const unsigned char sha[32],
                               unsigned have,const unsigned char *local) {
    int fd=open(name,O_RDONLY|O_NONBLOCK|O_NOFOLLOW);
    if(fd<0) { fail(s); return; }
    FILE *f=fdopen(fd,"rb");
    if(!f) { close(fd); fail(s); return; }
    struct stat st;
    unsigned char digest[32],bits[MAP_BYTES];
    unsigned char *hashes=malloc(32*(blocks(total)+1));
    if(!hashes || fstat(fd,&st) || !eligible(&st) || st.st_size!=total ||
       !digest_prefix(s,f,total,digest) || memcmp(digest,sha,32) || !hash_range(s,f,total,hashes)) {
        resume_error(s,"source-changed"); goto done;
    }
    mismatch_map(bits,total,hashes,have,local);
    if(!sendf(s,OK,hashes,32*blocks(total))) goto done;
    for(unsigned i=0;i<blocks(total);i++) {
        if(!selected(bits,i)) continue;
        unsigned n=block_len(total,i);
        if(fseek(f,i*CHUNK,SEEK_SET) || fread(s->data,1,n,f)!=n ||
           !block_hash(s->data,n,digest) || memcmp(digest,hashes+32*i,32)) {
            resume_error(s,"source-changed"); goto done;
        }
        if(!sendf(s,DATA,s->data,n)) goto done;
    }
    sendf(s,END,sha,32);
done:
    free(hashes);
    fclose(f);
}
