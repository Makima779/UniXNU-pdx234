// PDX234 0x1400d0 only. The build verifies SHA-256 before emitting immutable
// arrays. CRC here detects damage, it does not authorize arbitrary firmware.
#pragma once
#include <stdint.h>
#include <stddef.h>
namespace pdx { namespace haptics {
constexpr uint32_t State=0x28015b8, Heart=State+4, Stop=0x2801744,
    F0=0x2801918, ReDC=0x280191c, WaveCount=0x2800b58;
enum Kind { Image, Waves, Audio, Cal };
struct Blob { const uint8_t *p; size_t n; };
inline uint32_t le(const uint8_t *p){
    return p[0]|(uint32_t(p[1])<<8)|(uint32_t(p[2])<<16)|(uint32_t(p[3])<<24);
}
inline uint32_t be(const uint8_t *p){
    return p[3]|(uint32_t(p[2])<<8)|(uint32_t(p[1])<<16)|(uint32_t(p[0])<<24);
}
inline uint32_t crc(Blob b){
    uint32_t x=~0u;
    for(size_t i=0;i<b.n;i++){
        x^=b.p[i];
        for(int j=0;j<8;j++) x=(x>>1)^((0u-(x&1))&0xedb88320);
    }
    return ~x;
}
inline uint32_t packed24(const uint8_t *p,unsigned word){
    uint32_t x=0;
    for(unsigned j=0;j<3;++j) x|=uint32_t(p[(word*3+j)^3])<<(j*8);
    return x;
}
inline bool match(const uint8_t *s,const char *name){
    unsigned i=0;
    for(;i<s[0];i++) if (!name[i] || s[i+1]!=name[i]) return false;
    return !name[i];
}
struct Audit { unsigned blocks=0, controls=0, found=0, data=0; };
inline bool symbols(Blob b,Audit &a){
    if(b.n<16) return false;
    const uint32_t id=le(b.p);
    size_t j=4+((b.p[4]+4u)&~3u);
    if(j+4>b.n) return false;
    j+=((le(b.p+j)&65535)+5)&~3u;
    if(j+4>b.n) return false;
    unsigned count=le(b.p+j); j+=4;
    for(unsigned i=0;i<count;i++){
        if(b.n-j<9) return false;
        uint32_t type=le(b.p+j), len=le(b.p+j+4);
        j+=8;
        if(len>b.n-j || len<12 || (len&3) || b.p[j]>=len-8) return false;
        if(id==0x1400d0 && type>>16==5){
            const char *names[]={"HALO_STATE","HALO_HEARTBEAT","ENDPLAYBACK","F0_STORED","REDC_STORED"};
            const uint32_t regs[]={State,Heart,Stop,F0,ReDC};
            for(unsigned k=0;k<5;k++) if(match(b.p+j,names[k])){
                if((a.found&(1u<<k)) || regs[k]!=State+4*(type&65535) || le(b.p+j+len-4)!=4) return false;
                a.found|=1u<<k;
            }
        }
        ++a.controls; j+=len;
    }
    return j==b.n;
}
// A null sink performs a dry run. Programming is a second pass over const data.
struct Sink { void *ctx; bool (*put)(void *,uint32_t,uint32_t); };
inline bool parse(Kind k,Blob b,Audit &a,const Sink *sink=nullptr){
    a={};
    static const unsigned sizes[]={38040,1412,440,168};
    static const uint32_t checks[]={0x1e746e68,0x46583a6e,0x60ebc91c,0x0046fae1};
    if(unsigned(k)>3 || !b.p || b.n!=sizes[k] || (sink && (k==Cal || !sink->put))) return false;
    const bool fw=k==Image;
    if(le(b.p)!=(fw?0x57464d57u:0x52444d57u) || le(b.p+4)!=(fw?40u:16u)) return false;
    if(sink && crc(b)!=checks[k]) return false;
    for(size_t pos=le(b.p+4);pos<b.n;){
        size_t hdr=fw?8:20;
        if(b.n-pos<hdr) return false;
        const uint8_t *h=b.p+pos,*p=h+hdr;
        uint32_t len=le(h+hdr-4), field=le(h), addr=0;
        pos+=hdr;
        if(!len || len>b.n-pos || ((len+3)&~3u)>b.n-pos) return false;
        pos+=(len+3)&~3u;
        ++a.blocks;
        if(fw){
            uint32_t off=field&0xffffff, type=field>>24;
            if(type==0xff) continue;
            if(type==0xf2){ if(!symbols({p,len},a)) return false; continue; }
            if(type==0x11) addr=0x2000000+off*3;
            else if(type==0x12) addr=0x2c00000+off*3;
            else if(type==0x10) addr=0x3800000+off*5;
            else return false;
            if(off>=0x1000 || len>0x5000) return false;
            if(field==0x11000000){
                const uint32_t table[]={0x1400d0,0xa070d,0x56e,0x52,0,0,2,0xbd,0x60602,
                    0x2d3,0x271,0,0x6d6,0x110,0x40105,0x544,0x2a,0x6d6,0x12,0xbedead};
                if(len!=96) return false;
                for(unsigned i=0;i<20;i++) if(packed24(p,i+3)!=table[i]) return false;
            }
        }else{
            unsigned type=field>>16, off=field&65535, id=le(h+4), rev=le(h+8);
            if(type==0xfe00) continue;
            if(k==Cal){
                if(type!=5 || off || le(h+12)!=44100 ||
                   !((id==0xe8 && rev==0x2040000 && len==68) ||
                     (id==0x112 && rev==0x1020100 && len==12))) return false;
                continue;
            }
            bool wt=k==Waves;
            if(id!=(wt?0xbd:0x110) || rev!=(wt?0x6060200:0x4010500)) return false;
            uint32_t x=wt?0x2d3:0x544, y=wt?0:0x6d6;
            if(type==5) addr=0x2800000+x*4+off;
            else if(type==6) addr=0x3400000+y*4+off;
            else if(type==17) addr=(0x2000000+x*3+off)&~3u;
            else if(type==18) addr=(0x2c00000+y*3+off)&~3u;
            else return false;
            if(wt && type==5){
                if(len!=1248 || off!=20 || be(p)!=12 || be(p+240)!=0xffffff) return false;
                unsigned next=61;
                for(unsigned i=0;i<20;++i){
                    if(be(p+12*i+4)!=next || be(p+12*i+8)>312-next) return false;
                    next+=be(p+12*i+8);
                }
                if(next!=312) return false;
            }
        }
        if((addr|len)&3) return false;
        ++a.data;
        if(sink) for(unsigned i=0;i<len;i+=4)
            if(!sink->put(sink->ctx,addr+i,be(p+i))) return false;
    }
    return (!fw || (a.controls==122 && a.found==31)) && (sink || crc(b)==checks[k]);
}
}}
