#pragma once
#include "PdxCamRaw10.h"
// Every tile samples 16 Bayer cells. Clip is any channel at the ADC ceiling,
// luma is a green-weighted RAW proxy. Ratios in parts per ten thousand.
struct V35Meter {
    uint8_t hist[256][16],clip[256];
    uint16_t sum[256];
    unsigned clip_ratio,hot,bright,dark,mean;
    unsigned near;      // v36: cells that would clip a quarter stop up, per ten thousand
};
inline unsigned v35Meter(const PdxRawImage &im,V35Meter &m) {
    m={};
    if(!im.raw||im.width<128||im.height<128||im.width>4224||im.height>3024||
       (im.width&3)||im.stride<im.width/4*5||im.black>512)return 0;
    unsigned clipped=0,total=0,close=0;
    const unsigned nearly=im.black+(1016-im.black)*215/256;
    for(unsigned y=0;y<64;y++)for(unsigned x=0;x<64;x++){
        unsigned i=((2*x+1)*im.width/128)&~1u,j=((2*y+1)*im.height/128)&~1u;
        unsigned a=pdx_raw_pixel(&im,i,j),b=pdx_raw_pixel(&im,i+1,j);
        unsigned c=pdx_raw_pixel(&im,i,j+1),d=pdx_raw_pixel(&im,i+1,j+1);
        unsigned k=(y/4)*16+x/4,l=(a+b+c+d+2)/4;
        ++m.hist[k][l/64]; unsigned dn=l>im.black?l-im.black:0;
        total+=dn;m.sum[k]+=dn;
        close+=a>=nearly||b>=nearly||c>=nearly||d>=nearly;
        if(a>=1016||b>=1016||c>=1016||d>=1016){++m.clip[k];++clipped;}
    }
    for(unsigned k=0;k<256;k++){
        const uint8_t *h=m.hist[k];
        m.hot+=m.clip[k]>=4;
        m.bright+=h[12]+h[13]+h[14]+h[15]>=3;
        m.dark+=h[0]+h[1]+h[2]+h[3]>=8;
    }
    m.near=(close*10000+2048)/4096;
    m.mean=total/4096;m.clip_ratio=(clipped*10000+2048)/4096;
    if(m.mean<75||m.dark<16||m.hot<2||m.clip_ratio<120)return 0;
    return m.clip_ratio>=600?2:1;
}
// Live v2 has no exposure setter or line/gain readback. This is a request,
// never a claim of applied EV. Qualify only an observed drop with persistent
// highlights and six stable frames. Do not attenuate already clipped pixels.
struct V35Watch {
    unsigned reference,ev,age,last,stable;
    uint8_t clean[256];
    float step(const V35Meter &m,unsigned want){
        if(!ev&&want){
            ev=want;
            for(unsigned k=0;k<256;k++){
                clean[k]=!m.clip[k]&&m.sum[k]>=16*48;
                if(clean[k])reference+=m.sum[k];
            }
        }
        if(!ev)return 0;
        unsigned now=0;
        for(unsigned k=0;k<256;k++)if(clean[k])now+=m.sum[k];
        if(++age>45||!m.bright||m.mean<32||!now||!reference){*this={};return 0;}
        if(now*10>reference*6||now*5<reference||m.clip_ratio>100||
           now*10>last*11||last*10>now*11)stable=0;
        else ++stable;
        last=now;
        if(stable<5)return 0;
        stable=5;
        age=0;
        return float(reference)/float(now);
    }
};
