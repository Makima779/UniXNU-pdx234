#pragma once
#include "Shared.h"
#include "Profiles.h"
inline Params config(const Lens& lens,int w,int h,int stride){
 Params p={};p.w=w;p.h=h;p.stride=stride;p.phase=0; /* c36: all four are RGGB as the driver reads them out, measured on real frames (tools/cfa.py); lens.phase was a guess */ p.ys=p.uvs=w;
 p.full=p.p3=1;p.autoBlack=0; /* c36: black is 64.0 on covered frames of all four; the estimate took dim scene for black, up to 1.9 too high */ p.black=64;p.sharp=.14f;p.nr=.94f;p.exposure=1;
 p.readVar=4;p.shot=.1f;p.count=8;p.kr=.2126f;p.kb=.0722f;p.rows=1<<20;p.ox=p.oy=0;p.fw=w;p.fh=h;
 for(int i=0;i<9;i+=3){
  float sum=lens.cc[i]+lens.cc[i+1]+lens.cc[i+2];
  for(int j=i;j<i+3;j++)p.cc[j]=lens.cc[j]/sum;
 }
 return p;
}
inline bool validParams(const Params& p){
 return p.w>=32&&p.w<=4224&&p.h>=32&&p.h<=3024&&!(p.w%4)&&!(p.h%2)
 &&p.stride>=p.w*5/4&&p.stride<=16384&&p.ys>=p.w&&p.uvs>=p.w&&p.ys<=16384&&p.uvs<=16384
 &&p.phase>=0&&p.phase<4&&p.black>=0&&p.black<=512&&p.count>=6&&p.count<=8
 &&p.nr>=0&&p.nr<=1&&p.sharp>=0&&p.sharp<=1&&p.exposure>0&&p.exposure<=128
 &&p.readVar>=0&&p.shot>=0
 &&p.ox>=0&&p.oy>=0&&!(p.ox%2)&&!(p.oy%2)&&p.ox+p.w<=p.fw&&p.oy+p.h<=p.fh;
}
static_assert(sizeof(Params)==148 && sizeof(RGB)==12 && sizeof(Flow)==8);

static_assert(sizeof(Storage)==2 && sizeof(StoredRGB)==6);
