#ifndef PDX_GSC2_CORE_H
#define PDX_GSC2_CORE_H
#include <stdint.h>
#include <stddef.h>
#include <string.h>

/* All fields LE. Wire pixels opaque BGRA. CRC covers bytes [0,32) and [36,end).
 * Tile records: u16 row-major index, u16 payload length, tightly packed pixels.
 * Length == tile bytes: raw. Length == 4: solid. Otherwise packet RLE:
 * low seven bits + 1 pixels, high bit means one repeated pixel, else literals. */
typedef struct {
    uint32_t magic,seq;
    uint16_t w,h,step,flags;
    uint32_t sample_us,dirty_tiles,raw_bytes,comp_bytes,crc32;
} GscHeader;
typedef char GscHeaderSize[sizeof(GscHeader)==36?1:-1];
#define GSC_MAGIC 0x32435347u
#define GSC_PIXELS (1096u*2560u)
#define GSC_CAP (36u+GSC_PIXELS*4u+35u*80u*4u)
typedef struct { uint32_t tile[1024],crc[4][256]; uint8_t tmp[5120]; } GscWork;

static inline void gsc_init(GscWork *s) {
    for(unsigned i=0;i<256;i++){
        uint32_t a=i;
        for(unsigned j=0;j<8;j++) a=(a>>1)^((0u-(a&1u))&0xedb88320u);
        s->crc[0][i]=a;
    }
    for(unsigned j=1;j<4;j++)for(unsigned i=0;i<256;i++){
        uint32_t a=s->crc[j-1][i];
        s->crc[j][i]=s->crc[0][a&255]^(a>>8);
    }
}
static inline uint32_t gsc_crc(GscWork *s,const uint8_t *p,size_t n,uint32_t a) {
#if defined(__ARM_FEATURE_CRC32)
    while(n>=8){uint64_t v; memcpy(&v,p,8); a=__builtin_arm_crc32d(a,v);p+=8;n-=8;}
#else
    while(n>=4){uint32_t v; memcpy(&v,p,4); v^=a; p+=4;n-=4;
        a=s->crc[3][v&255]^s->crc[2][(v>>8)&255]^s->crc[1][(v>>16)&255]^s->crc[0][v>>24];}
#endif
    while(n--) a=s->crc[0][(a^*p++)&255]^(a>>8);
    return a;
}
static inline uint32_t gsc_sum(GscWork *s,const uint8_t *p,unsigned n) {
    return ~gsc_crc(s,p+36,n,gsc_crc(s,p,32,~0u));
}
static inline unsigned gsc_pack(GscWork *s,unsigned n,uint8_t *out) {
    const uint32_t *v=s->tile;
    unsigned i=1;
    while(i+8<=n && v[i]==v[0] && !memcmp(v+i,v+i-1,7*4))i+=7;
    while(i<n && v[i]==v[0])i++;
    if(i==n){memcpy(out,v,4);return 4;}
    unsigned k=0;
    for(i=0;i<n;){
        unsigned j=i+1;
        if(j<n && v[i]==v[j]){
            while(j+8<=n && j-i<=120 && v[j]==v[i] && !memcmp(v+j,v+j-1,8*4))j+=8;
            while(j<n && j-i<128 && v[j]==v[i])j++;
            s->tmp[k++]=(uint8_t)(128+j-i-1);
            memcpy(s->tmp+k,v+i,4); k+=4;
        }else{
            while(j<n && j-i<128 && (j+1==n || v[j]!=v[j+1]))j++;
            s->tmp[k++]=(uint8_t)(j-i-1);
            memcpy(s->tmp+k,v+i,4*(j-i)); k+=4*(j-i);
        }
        i=j;
    }
    if(k>=4*n){ memcpy(out,v,n*4);return n*4; }
    memcpy(out,s->tmp,k);return k;
}
static inline unsigned gsc_min(unsigned a,unsigned b){return a<b?a:b;}
/* Shared row sampler, including legacy SHOT steps. Source has at least 1096
 * pixels. Keep the original alpha for SHOT. GSC2 canonicalizes it on encode. */
static inline void gsc_sample_row(const uint32_t *src,uint32_t *dst,unsigned step){
    if(step==1){memcpy(dst,src,4384);return;}
    if(step==2){
        for(unsigned x=0;x<548;x++)dst[x]=src[2*x];
        return;
    }
    if(step>=3 && step<=8)for(unsigned x=0;x<1096/step;x++)dst[x]=src[x*step];
}
static inline unsigned gsc_bound(unsigned w,unsigned h){
    return 36+4*w*h+4*((w+31)/32)*((h+31)/32);
}
/* Input and history are aligned, nonaliasing. stride in pixels. src may
 * already be sampled (pitch=1). prev capacity w*h. out aligned for header. */
static inline unsigned gsc_encode(GscWork *s,const uint32_t *src,unsigned stride,
        unsigned pitch,unsigned step,uint32_t *prev,uint8_t *out,unsigned cap,
        uint32_t seq,int key,uint32_t sample_us) {
    if(!step || step>4 || (pitch!=1 && pitch!=step))return 0;
    unsigned w=1096/step,h=2560/step;
    if(stride<w*pitch || stride>4096 || cap<gsc_bound(w,h))return 0;
    GscHeader a={GSC_MAGIC,seq,(uint16_t)w,(uint16_t)h,(uint16_t)step,
                 (uint16_t)!!key,sample_us,0,4*w*h,0,0};
    unsigned k=36,t=0,offset=0;
    for(unsigned y=0;y<h;y+=32)for(unsigned x=0;x<w;x+=32,t++){
        unsigned dx=gsc_min(32,w-x),dy=gsc_min(32,h-y),diff=0;
        for(unsigned j=0;j<dy;j++){
            const uint32_t *p=src+(y+j)*pitch*stride+x*pitch;
            uint32_t *q=prev+offset+j*dx,*r=s->tile+j*dx;
            if(dx==32 && pitch<=2){
                if(pitch==2){
                    for(unsigned i=0;i<32;i++)r[i]=p[2*i]|0xff000000u;
                }else{
                    for(unsigned i=0;i<32;i++)r[i]=p[i]|0xff000000u;
                }
                if(!key)for(unsigned i=0;i<32;i++)diff|=r[i]^q[i];
                memcpy(q,r,128);
                continue;
            }
            for(unsigned i=0;i<dx;i++){
                uint32_t c=p[i*pitch]|0xff000000u;
                if(!key)diff|=c^q[i];
                q[i]=r[i]=c;
            }
        }
        offset+=dx*dy;
        if(!key && !diff)continue;
        unsigned n=gsc_pack(s,dx*dy,out+k+4);
        uint32_t rec=t|(n<<16);
        memcpy(out+k,&rec,4); k+=4+n;a.dirty_tiles++;
    }
    a.comp_bytes=k-36;
    memcpy(out,&a,36);
    a.crc32=gsc_sum(s,out,k-36);memcpy(out+32,&a.crc32,4);
    return k;
}
/* Validate the whole packet before committing history. */
static inline int gsc_unpack(GscWork *s,const uint8_t *p,unsigned len,unsigned n){
    if(len==4*n){memcpy(s->tile,p,len);return 1;}
    if(len==4){for(unsigned i=0;i<n;i++)memcpy(s->tile+i,p,4);return 1;}
    unsigned k=0,i=0;
    while(k<len){
        unsigned b=p[k++],m=(b&127)+1,z=b&128?4:m*4;
        if(i+m>n || k+z>len)return 0;
        if(b&128){for(unsigned j=0;j<m;j++)memcpy(s->tile+i+j,p+k,4);}
        else memcpy(s->tile+i,p+k,z);
        i+=m;k+=z;
    }
    return i==n;
}
static inline int gsc_decode(GscWork *s,const uint8_t *p,unsigned len,uint32_t *dst,
                              unsigned pixels,unsigned step,uint32_t next) {
    GscHeader a;
    if(len<36 || len>GSC_CAP)return 0;
    memcpy(&a,p,36);
    if(a.magic!=GSC_MAGIC || !a.step || a.step>4 || a.flags>1 ||
       a.w!=1096/a.step || a.h!=2560/a.step || pixels<(unsigned)a.w*a.h ||
       a.raw_bytes!=4u*a.w*a.h || a.comp_bytes!=len-36 ||
       (!a.flags && (a.seq!=next || a.step!=step)) || a.crc32!=gsc_sum(s,p,len-36))return 0;
    unsigned cols=(a.w+31)/32,count=cols*((a.h+31)/32);
    if(a.dirty_tiles>count || (a.flags && a.dirty_tiles!=count))return 0;
    for(int commit=0;commit<=1;commit++){
        unsigned k=36,last=0;
        for(unsigned i=0;i<a.dirty_tiles;i++){
            uint32_t rec;
            if(k+4>len)return 0;
            memcpy(&rec,p+k,4);k+=4;
            unsigned t=rec&65535,z=rec>>16;
            if(t<last || t>=count || k+z>len)return 0;
            last=t+1;
            unsigned x=t%cols*32,y=t/cols*32,dx=gsc_min(32,a.w-x),dy=gsc_min(32,a.h-y);
            if(z>dx*dy*4 || !gsc_unpack(s,p+k,z,dx*dy))return 0;
            if(commit)for(unsigned j=0;j<dy;j++)
                memcpy(dst+(y+j)*a.w+x,s->tile+j*dx,dx*4);
            k+=z;
        }
        if(k!=len)return 0;
    }
    return 1;
}
#endif
