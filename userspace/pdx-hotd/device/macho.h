#pragma once
// Code directory hash of a thin 64-bit Mach-O, chosen the way the kernel does: the strongest hash type wins.
// Every page hash is checked first, so a file damaged after signing is refused before it can be loaded.
static uint32_t le32(const unsigned char *p) { return (uint32_t)p[3]<<24 | (uint32_t)p[2]<<16 | (uint32_t)p[1]<<8 | p[0]; }
static int read_at(int fd,void *p,size_t n,off_t at) {
    unsigned char *b=p;
    while(n) {
        ssize_t k=pread(fd,b,n,at);
        if(k<0 && errno==EINTR) continue;
        if(k<=0) return 0;
        b+=k; n-=(size_t)k; at+=k;
    }
    return 1;
}
static int cd_hash(unsigned type,const void *p,size_t n,unsigned char out[48]) {
    if(type==4) return hash384(p,n,out);
    Sha c;
    return sha_init(&c) && sha_add(&c,p,n) && sha_end(&c,out);
}
static const char *cd_verify(int fd,off_t file,const unsigned char *cd,uint32_t len,uint32_t sig_at,unsigned char *page) {
    uint32_t hashes=read32(cd+16),special=read32(cd+24),slots=read32(cd+28),limit=read32(cd+32);
    unsigned size=cd[36],type=cd[37],shift=cd[39];
    unsigned full=type==4 ? 48 : type==3 ? 20 : 32;
    if(size!=full || shift<12 || shift>16 || limit>sig_at || limit>file || special>64) return "bad-code-directory";
    if((uint64_t)special*size>hashes || hashes>len || (uint64_t)slots*size>len-hashes ||
       slots!=(uint32_t)(((uint64_t)limit+(1u<<shift)-1)>>shift)) return "bad-code-directory";
    for(uint32_t i=0;i<slots;i++) {
        uint64_t at=(uint64_t)i<<shift;
        uint32_t n=limit-at<(1u<<shift) ? (uint32_t)(limit-at) : 1u<<shift;
        unsigned char h[48];
        if(!read_at(fd,page,n,(off_t)at) || !cd_hash(type,page,n,h)) return "io-error";
        if(memcmp(h,cd+hashes+(size_t)i*size,size)) return "page-hash-mismatch";
    }
    return NULL;
}
// NULL when hash holds the result, otherwise the reason. "not-macho" files are plain data.
static const char *macho_cdhash(int fd,off_t file,unsigned char hash[20]) {
    unsigned char h[32]; const char *bad=NULL;
    if(file<32 || !read_at(fd,h,32,0)) return "not-macho";
    if(read32(h)==0xcafebabe || read32(h)==0xcafebabf) return "fat-macho";
    if(le32(h)!=0xfeedfacf) return "not-macho";
    if(le32(h+4)!=0x0100000c) return "wrong-architecture";
    uint32_t count=le32(h+16),bytes=le32(h+20),at=0,len=0;
    if(bytes>1048576 || bytes>file-32 || count>4096) return "bad-macho";
    unsigned char *cmds=malloc(bytes+1),*sig=NULL,*page=NULL;
    if(!cmds || !read_at(fd,cmds,bytes,32)) { free(cmds); return "io-error"; }
    for(uint32_t i=0,k=0;i<count;i++) {
        if(bytes-k<8) { bad="bad-macho"; break; }
        uint32_t n=le32(cmds+k+4);
        if(n<8 || n>bytes-k) { bad="bad-macho"; break; }
        if(le32(cmds+k)==0x1d && n>=16) { at=le32(cmds+k+8); len=le32(cmds+k+12); }
        k+=n;
    }
    free(cmds);
    if(bad) return bad;
    if(!at || len<12) return "unsigned";
    if(at>file || len>file-at || len>16777216) return "bad-signature";
    sig=malloc(len); page=malloc(65536);
    if(!sig || !page || !read_at(fd,sig,len,at)) bad="io-error";
    else if(read32(sig)!=0xfade0cc0 || read32(sig+4)>len || read32(sig+8)>(len-12)/8) bad="bad-signature";
    else {
        static const unsigned char rank[5]={0,0,3,2,4}; // SHA-1 alone is no longer accepted
        const unsigned char *best=NULL; uint32_t size=0;
        for(uint32_t i=0;i<read32(sig+8);i++) {
            uint32_t type=read32(sig+12+8*i),where=read32(sig+16+8*i);
            if(type && (type<0x1000 || type>0x1005)) continue;
            if(where>len-44 || len<44 || read32(sig+where)!=0xfade0c02 || read32(sig+where+4)<44 || read32(sig+where+4)>len-where) { bad="bad-signature"; break; }
            unsigned kind=sig[where+37];
            if(kind<5 && rank[kind] && (!best || rank[kind]>rank[best[37]])) { best=sig+where; size=read32(best+4); }
        }
        unsigned char full[48];
        if(!bad && !best) bad="unsupported-hash";
        if(!bad) bad=cd_verify(fd,file,best,size,at,page);
        if(!bad && !cd_hash(best[37],best,size,full)) bad="io-error";
        if(!bad) memcpy(hash,full,20);
    }
    free(sig); free(page);
    return bad;
}
