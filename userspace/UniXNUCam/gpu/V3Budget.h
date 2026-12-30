#pragma once
#include <cstdint>
#include <algorithm>
#include "V3Band.h"
// Count 16 KiB allocation units by overlapping phase. Keep the original raw slots
// through the blit completion only. A cold single can inherit a filled HDR ring.
struct V3Budget {
    uint64_t persistent,alignment,merge,photo,peak;
    uint64_t copyFixed,copy,levelBytes,flowBytes,stack,rawPage,surface,preview;
};
inline uint64_t v3Page(uint64_t n){return (n+16383)&~uint64_t(16383);}
inline uint64_t v3NV(int w,int h){
    uint64_t row=(uint64_t(w)+63)&~uint64_t(63);
    return v3Page(row*h)+v3Page(row*h/2);
}
inline uint64_t v3Out(int w,int h){return v3NV(w,h)+v3Page(6*(w+h));}
// What one band holds: picture, weights, four levels, two context strips.
inline uint64_t v3BandBytes(int w,int h){
    const uint64_t rows=v3BandRows(h);
    uint64_t sum=v3Page(rows*w*6)+v3Page(rows*w*8)+2*v3Page(uint64_t(kV3Pad)*w*6)+v3Page(4913*6);
    for(int i=1;i<=4;i++)sum+=v3Page(((uint64_t(w)+(1u<<i)-1)>>i)*((rows+(1u<<i)-1)>>i)*24);
    return sum;
}
inline V3Budget v3Budget(int w,int h,int stride,int frames,bool sr,int dw=0,int dh=0,int heldSlots=4){
    if(!dw)dw=w;
    if(!dh)dh=h;
    const uint64_t n=uint64_t(w)*h,raw=uint64_t(stride)*h;
    const uint64_t room=(n+1048575)&~uint64_t(1048575);
    // Account for a retained bin, full work buffers and a simultaneous preview surface.
    const uint64_t preview=room*19/2+((n/4+1048575)&~uint64_t(1048575))*4+
                           v3Out(w,h)+5*v3Page(1)+v3NV(w,h);
    const uint64_t base=preview+v3NV(dw,dh);
    const uint64_t copyFixed=base+v3Page(raw)*(frames==1?heldSlots:frames+2);
    const uint64_t fixed=frames==1?copyFixed:base+3*v3Page(raw);
    uint64_t levels=0,flow=0,largest=0;
    for(int i=1;i<=4;i++){
        uint64_t x=(w+(1<<i)-1)>>i,y=(h+(1<<i)-1)>>i;
        levels+=v3Page(x*y*frames*4);
        uint64_t plane=v3Page(((x+7)/8)*((y+7)/8)*frames*8);
        flow+=plane;if(i==1)largest=plane;
    }
    const uint64_t stack=frames==1?0:v3Page(raw*frames),fused=sr||frames==1?0:v3Page(4*n);
    const uint64_t overhead=8*v3Page(1);
    const uint64_t copy=frames==1?0:stack+overhead;
    const uint64_t alignment=frames==1?0:stack+levels+flow+overhead;
    const uint64_t gate=v3Page(largest/2);
    const uint64_t merge=frames==1?0:overhead+std::max(stack+largest+(sr?v3Page(6*n)+gate:fused),
                                                        sr?2*v3Page(6*n):uint64_t(0));
    const uint64_t photo=v3Page(6*n)+std::max({fused+v3Page(2*n),v3BandBytes(w,h),v3Page(6*n)+v3Page(6834*4),
                v3Page(n)+v3Page(n/2)+v3Out(dw,dh)})+overhead;
    return {fixed,alignment,merge,photo,std::max(copyFixed+copy,fixed+std::max({alignment,merge,photo})),
            copyFixed,copy,levels,flow,stack,v3Page(raw),v3NV(dw,dh),preview};
}
