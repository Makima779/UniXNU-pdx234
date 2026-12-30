#pragma once
#include <stdint.h>
#include <string.h>
#ifndef PDX_PERSIST
#define PDX_PERSIST 0
#endif
// Zero initializes only a blank window. Positive N permits a single
// reset of generation N, not the newly created N+1.
#ifndef PDX_RESET_GENERATION
#define PDX_RESET_GENERATION 0
#endif
#ifndef PDX_RESET
#define PDX_RESET 0
#endif
#if PDX_PERSIST < 0 || PDX_PERSIST > 2 || PDX_RESET < 0 || PDX_RESET > 1 || (PDX_RESET && PDX_PERSIST != 2)
#error Invalid persistence profile
#endif
namespace pdxstore {
inline unsigned mode(unsigned requested) {
    return requested > 2 ? 0 : (requested < PDX_PERSIST ? requested : PDX_PERSIST);
}
inline bool layout(uint64_t start, uint64_t last, uint64_t bytes, uint64_t reserve, uint64_t blocks, bool whole=false) {
    if (!start || last < start || last >= 0xffffffffULL || !bytes || !blocks || reserve != 262144) return false;
    uint64_t count = last - start + 1;
    uint64_t root = bytes / 4096 + !!(bytes % 4096);
    return blocks <= (whole ? count : count / 4) && reserve <= count - blocks && root + 1024 <= count - blocks - reserve;
}
inline uint32_t get(const uint8_t *p) {
    uint32_t v=0;
    for (unsigned i=4;i;--i) v=(v<<8)|p[i-1];
    return v;
}
inline uint64_t wide(const uint8_t *p) { return get(p) | (uint64_t(get(p+4))<<32); }
inline void put(uint8_t *p,uint32_t v) { for (unsigned i=0;i<4;++i) p[i]=uint8_t(v>>(8*i)); }
inline uint32_t crc(const uint8_t *p,uint32_t n) {
    uint32_t c=~0U;
    while(n--) {
        c^=*p++;
        for(unsigned i=0;i<8;++i) c=(c>>1)^((0U-(c&1))&0xedb88320U);
    }
    return ~c;
}
template<class G,class IO>
unsigned gpt(const G& g, IO& io, uint8_t *h, uint8_t *table) {
    if (!g.entryCount || g.entryCount>128 || g.entriesLba!=2) return 1;
    unsigned bytes=g.entryCount*128, blocks=(bytes+4095)/4096;
    uint64_t backup=0;
    uint8_t common[32];
    for (unsigned i=0;i<2;++i) {
        if (!io.read(i?backup:1,1,h)) return 2;
        uint32_t n=get(h+12), expected=get(h+16);
        put(h+16,0);
        if (memcmp(h,"EFI PART",8) || n<92 || n>4096 || expected!=crc(h,n) ||
            (!i && expected!=g.headerCrc) || get(h+80)!=g.entryCount ||
            get(h+84)!=128 || get(h+88)!=g.entriesCrc) return 3;
        if (!i) {
            backup=wide(h+32);
            if (backup>0xffffffffULL || backup<=blocks || wide(h+40)<2+blocks ||
                wide(h+40)>g.first || wide(h+48)<g.last || wide(h+48)>=backup-blocks) return 4;
            memcpy(common,h+40,32);
        }
        uint64_t lba=wide(h+72);
        if (memcmp(common,h+40,32) || wide(h+24)!=(i?backup:1) || wide(h+32)!=(i?1:backup)
            || lba!=(i?backup-blocks:2) || !io.read(lba,blocks,table)) return 5;
        if (crc(table,bytes)!=g.entriesCrc) return 6;
    }
    return 0;
}
// Fixed tail, outside the logical overlay. Each write is a redo transaction.
// FUA for payload, intent, destination and clear, in that order. A torn
// intent with invalid CRC is quarantined, never treated as an empty slot.
struct Journal {
    static constexpr unsigned run=32, extra=run+1;
    uint64_t limit;
    uint8_t *head,*buf;
    bool pending; // previous transaction may still need replay
    template<class IO> bool recover(IO& io,bool writable) {
        if (!io.read(limit+run,1,head)) return false;
        unsigned i=0;
        while (i<4096 && !head[i]) ++i;
        if (i==4096) return true;
        uint32_t b=get(head+8), n=get(head+12);
        if (!writable || get(head)!=0x32584450 || get(head+4)!=limit ||
            !n || n>run || b>=limit || n>limit-b || get(head+20)!=crc(head,20) ||
            !io.read(limit,n,buf) || crc(buf,n*4096)!=get(head+16) ||
            !io.write(b,n,buf)) return false;
        memset(head,0,4096);
        return io.write(limit+run,1,head);
    }
    template<class IO> bool drain(IO& io,bool writable) {
        for(unsigned i=0;i<3;++i)
            if(recover(io,writable)) { pending=false; return true; }
        return false;
    }
    // One transaction per <=128 KiB. Never reuse payload space before a
    // possible intent is validated and replayed. Only trim whole edge blocks.
    template<class IO> bool chunk(IO& io,uint64_t b,unsigned n,const uint8_t *p) {
        if(pending && !drain(io,true)) return false;
        if(n>=2 && io.read(b,n,buf)) {
            unsigned i=0;
            while(i<n && !memcmp(buf+i*4096,p+i*4096,4096)) ++i;
            if(i==n) return true;
            while(n>i && !memcmp(buf+(n-1)*4096,p+(n-1)*4096,4096)) --n;
            b+=i; n-=i; p+=i*4096;
        }
        pending=true;
        if(!io.write(limit,n,p)) return false;
        memset(head,0,4096);
        put(head,0x32584450); put(head+4,uint32_t(limit)); put(head+8,uint32_t(b));
        put(head+12,n); put(head+16,crc(p,n*4096)); put(head+20,crc(head,20));
        if(!io.write(limit+run,1,head) || !io.write(b,n,p)) return false;
        memset(head,0,4096);
        if(!io.write(limit+run,1,head)) return false;
        pending=false;
        return true;
    }
    template<class IO> bool save(IO& io,uint64_t b,uint32_t n,const uint8_t *p) {
        if(!p || !n || b>=limit || n>limit-b) return false;
        while(n) {
            unsigned k=n>run?run:n;
            unsigned attempt=0;
            while(!chunk(io,b,k,p)) if(++attempt==3) return false;
            b+=k; n-=k; p+=4096*k;
        }
        return true;
    }
};
}
