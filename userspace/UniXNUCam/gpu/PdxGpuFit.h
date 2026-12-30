#pragma once
// The table for kernel fit: the same places and crop as pdx_nv12_fit_scratch, so the result is the same to the bit. Include after PdxCamRaw10.h.
static inline uint32_t pdx_fit_entry(uint32_t n,uint32_t size,uint32_t dn,uint32_t from,uint32_t whole,int mirror){
 uint32_t next,part;const uint32_t i=pdx_place(n,from,size,dn,&next,&part);
 const uint32_t a=i;
 return mirror?(whole-1u-a)|(next>i?0u:1u)<<13|part<<16:a|(next>i?2u:1u)<<13|part<<16;
}
static inline uint32_t pdx_fit_count(uint32_t dw,uint32_t dh){return dw+dh+dw/2u+dh/2u;}
static inline void pdx_fit_table(uint32_t *t,uint32_t sw,uint32_t sh,uint32_t dw,uint32_t dh,uint32_t flip,float vw,float vh){
 uint32_t at[2],size[2];pdx_fit_view(sw,sh,dw,dh,vw,vh,at,size);
 const uint32_t x=at[0],y=at[1],w=size[0],h=size[1];
 for(uint32_t i=0;i<dw;++i)*t++=pdx_fit_entry(i,w,dw,x,sw,(int)(flip&1u));
 for(uint32_t i=0;i<dh;++i)*t++=pdx_fit_entry(i,h,dh,y,sh,(int)(flip>>1&1u));
 for(uint32_t i=0;i<dw/2u;++i)*t++=pdx_fit_entry(i,w/2u,dw/2u,x/2u,sw/2u,(int)(flip&1u));
 for(uint32_t i=0;i<dh/2u;++i)*t++=pdx_fit_entry(i,h/2u,dh/2u,y/2u,sh/2u,(int)(flip>>1&1u));
}
