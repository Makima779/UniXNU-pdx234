#pragma once
#ifdef __METAL_VERSION__
#include <metal_stdlib>
using namespace metal;
typedef half Storage;
#define B(i) [[buffer(i)]]
#define GRID [[thread_position_in_grid]]
#else
#include <cmath>
#include <algorithm>
using std::sqrt; using std::pow; using std::floor;
using std::min; using std::max; using std::clamp; using std::abs;
using Storage=_Float16;
using uchar=unsigned char;
using uint=unsigned;
struct uint2{uint x,y;};
#define device
#define constant const
#define kernel
#define B(i)
#define GRID
#endif
struct Params {
 int w,h,stride,phase,ys,uvs,full,p3;
 int count,level,hdr,autoBlack;
 float black,readVar,shot,exposure,sharp,nr,cc[9];
 int src;       // c36: 1 the picture is a float plane (binned), not packed RAW10
 float kr,kb;   // c36: luma weights of the output matrix
 int top,rows;  // c36: the rows of blocks this merge dispatch covers
 int mark;      // c36: what stamp() writes
 int ox,oy,fw,fh; // c38: w x h is the part at ox/oy of a picture of fw x fh; both even
};
struct RGB {float r,g,b;};
// Use half only for the inter-pass buffers. Keep filter accumulators in float.
struct StoredRGB {Storage r,g,b;};
inline StoredRGB storeRGB(RGB q){
 StoredRGB v={Storage(q.r),Storage(q.g),Storage(q.b)};return v;
}
inline RGB loadRGB(StoredRGB q){
 RGB v={float(q.r),float(q.g),float(q.b)};return v;
}
struct Meter {float y,cb,cr,focus;};
struct White {float black,r,g,b,sigmaDark,sigmaMid;};
struct Flow {float x,y;};
inline int edge(int x,int n){return min(n-1,max(0,x));}
inline int mirror(int x,int n){return x<0?-x:x>=n?2*n-2-x:x;}
inline float rawDN(device const uchar *a,constant Params &p,int x,int y){
 int k=y*p.stride+5*(x>>2);
 return float(int(a[k+(x&3)])*4+((a[k+4]>>(2*(x&3)))&3));
}
inline float noiseVar(float dn,constant Params &p){return max(.01f,p.readVar+p.shot*max(0.f,dn-p.black));}
inline float lerpf(float a,float b,float t){return a+t*(b-a);}
inline float squaref(float x){return x*x;}
inline float sat(float v){return clamp(v,0.f,1.f);}
#ifndef __METAL_VERSION__
#undef device
#undef constant
#undef kernel
#endif
