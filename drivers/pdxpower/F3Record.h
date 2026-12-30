#pragma once
#include <stdint.h>
#include <string.h>
// Plaintext exists only in the gFpLock transaction. No HAT, raw sensor
// buffers, GK secret, directory entries, or arbitrary GPFS files.
namespace f3 {
constexpr unsigned cap=4*1024*1024+4096, handle=58, first=64;
inline void put(uint8_t *p,unsigned n){for(unsigned i=0;i<4;++i)p[i]=uint8_t(n>>(8*i));}
inline unsigned get(const uint8_t *p){unsigned n=0;for(unsigned i=4;i;--i)n=(n<<8)|p[i-1];return n;}
inline bool valid(const char *path) {
    if (!path || *path!='/') return false;
    const char *leaf=path+1;
    for(const char *q=leaf;*q;++q){
        if(*q=='/'){ if(q==leaf)return false; leaf=q+1; }
        else if(!((*q>='0'&&*q<='9')||(*q>='a'&&*q<='z')||(*q>='A'&&*q<='Z')||
            *q=='_'||*q=='-'||(*q=='.'&&q!=leaf))) return false;
    }
    size_t n=strlen(leaf);
    return n>16 && !memcmp(leaf,"User-0-",7) && !strcmp(leaf+n-9,".template");
}
template<class V> unsigned pack(const V& v,const uint8_t *g,uint8_t *buf) {
    unsigned off=first,count=0;
    memset(buf,0,first);
    for (const auto& file:v.files) {
        if(!file.used || file.unlinked)continue;
        if(!valid(file.path)) {
            size_t n=strlen(file.path);
            if(n>=9 && !strcmp(file.path+n-9,".template")) return 0;
            continue;
        }
        size_t path=strlen(file.path)+1;
        if(++count>10 || !file.data || !file.size || file.size>V::kMaxSingleFileBytes ||
           path>256 || cap-off<8+path+file.size)return 0;
        put(buf+off,unsigned(path));put(buf+off+4,unsigned(file.size));off+=8;
        memcpy(buf+off,file.path,path);off+=unsigned(path);
        memcpy(buf+off,file.data,file.size);off+=unsigned(file.size);
    }
    if(count && !g)return 0;
    if(count)memcpy(buf+4,g,handle);
    put(buf,count);return off;
}
template<class V> bool unpack(V& v,uint8_t *g,const uint8_t *buf,unsigned len) {
    if(len<first || len>cap || v.stats().fileCount || get(buf)>10)return false;
    unsigned off=first;
    for(unsigned i=0;i<get(buf);++i) {
        if(len-off<8)goto bad;
        unsigned m=get(buf+off),n=get(buf+off+4);off+=8;
        if(!m || m>256 || m>len-off || !n || n>V::kMaxSingleFileBytes || n>len-off-m)goto bad;
        const char *path=reinterpret_cast<const char *>(buf+off);
        if(path[m-1] || strlen(path)!=m-1 || !valid(path) || v.findFile(path)>=0)goto bad;
        int k=v.allocFileSlot(path);
        if(k<0 || v.writeFileAt(v.files[k],0,buf+off+m,n)!=int(n))goto bad;
        off+=m+n;
    }
    if(off==len) { memcpy(g,buf+4,handle);return true; }
bad:
    v.reset();v.seedDefaultDirs();return false;
}
}
