#include "../isp-v2/Shared.h"
#ifndef __METAL_VERSION__
#define device
#define constant const
#define kernel
#endif
#include "Cosine.h"
kernel void sharpness(device const uchar* a B(0),constant Params& p B(1),device float* scores B(2),uint2 t GRID){
 if(int(t.y)>=p.rows)return;
 t.y+=p.top;
 int f=t.x,j=t.y;if(f>=p.count||j>=64)return;
 float s=0;
 for(int y=j*4;y+2<p.h;y+=256)for(int x=0;x+2<p.w;x+=4){
  int row=f*p.h+y;float c=rawDN(a,p,x,row);
  s+=abs(c-rawDN(a,p,x+2,row))+abs(c-rawDN(a,p,x,row+2));
 }
 scores[f*64+j]=s;
}
kernel void pickRef(device const float* scores B(0),constant Params& p B(1),device int* ref B(2),uint2 t GRID){
 if(t.x||t.y)return;
 float best=-1;int k=0;
 for(int f=0;f<p.count;f++){
  float s=0;for(int i=0;i<64;i++)s+=scores[f*64+i];
  if(s>best){best=s;k=f;}
 }
 ref[0]=k;
}
inline int extent(int w,int l){return ((w/2)+(1<<l)-1)>>l;}
inline int tiles(int w){return (w+7)/8;}
kernel void grayBase(device const uchar* a B(0),constant Params& p B(1),device float* out B(2),uint2 t GRID){
 if(int(t.y)>=p.rows)return;
 t.y+=p.top;
 int x=2*t.x,y=2*t.y;if(x>=p.w||y>=p.h*p.count)return;
 out[t.y*(p.w/2)+t.x]=.25f*(rawDN(a,p,x,y)+rawDN(a,p,x+1,y)+rawDN(a,p,x,y+1)+rawDN(a,p,x+1,y+1));
}
kernel void gaussian(device const float* prev B(0),constant Params& p B(1),device float* out B(2),uint2 t GRID){
 if(int(t.y)>=p.rows)return;
 t.y+=p.top;
 int w=extent(p.w,p.level),h=extent(p.h,p.level),x=t.x,y=t.y;
 if(x>=w||y>=h*p.count)return;
 int a=extent(p.w,p.level-1),b=extent(p.h,p.level-1);
 int weights[5]={1,4,6,4,1};float s=0;
 for(int j=-2;j<=2;j++)for(int i=-2;i<=2;i++)
  s+=weights[i+2]*weights[j+2]*prev[((y/h)*b+edge(2*(y%h)+j,b))*a+edge(2*x+i,a)];
 out[y*w+x]=s/256.f;
}
inline float cost8(device const float* a,int w,int h,int r,int f,int x,int y,int dx,int dy,bool l2){
 float s=0;
 for(int j=0;j<8;j++)for(int i=0;i<8;i++){
  int u=edge(x+i,w),v=edge(y+j,h);
  float d=a[(r*h+v)*w+u]-a[(f*h+edge(v+dy,h))*w+edge(u+dx,w)];
  s+=l2?d*d:abs(d);
 }
 return s;
}
inline float parab(float a,float b,float c){
 float d=a+c-2*b;return d>1e-4f?clamp(.5f*(a-c)/d,-.5f,.5f):0.f;
}
kernel void align8(device const float* a B(0),constant Params& p B(1),device const int* ref B(2),
 device const Flow* prev B(3),device Flow* out B(4),uint2 t GRID){
 if(int(t.y)>=p.rows)return;
 t.y+=p.top;
 int w=extent(p.w,p.level),h=extent(p.h,p.level),nx=tiles(w),ny=tiles(h);
 int x=t.x,y=t.y,f=y/ny,r=ref[0];if(x>=nx||f>=p.count)return;
 int k=y*nx+x;y%=ny;
 Flow v={0,0};if(f==r){out[k]=v;return;}
 if(p.level<3)v=prev[(f*tiles((h+1)/2)+y/2)*tiles((w+1)/2)+x/2];
 int ux=2*int(v.x),uy=2*int(v.y),bx=ux,by=uy;
 int radius=p.level==3?4:2;bool l2=p.level==0;
 float best=cost8(a,w,h,r,f,x*8,y*8,bx,by,l2);
 for(int j=-radius;j<=radius;j++)for(int i=-radius;i<=radius;i++){
  float s=cost8(a,w,h,r,f,x*8,y*8,ux+i,uy+j,l2);
  if(s<best){best=s;bx=ux+i;by=uy+j;}
 }
 // A periodic coarse match can lock onto the next repetition. Recheck small
 // displacements when the propagated vector leaves the origin neighbourhood.
 if(l2&&(abs(ux)>2||abs(uy)>2)){
  int sx=0,sy=0;
  float localBest=cost8(a,w,h,r,f,x*8,y*8,0,0,true);
  for(int j=-2;j<=2;j++)for(int i=-2;i<=2;i++){
   float s=cost8(a,w,h,r,f,x*8,y*8,i,j,true);
   if(s<localBest){localBest=s;sx=i;sy=j;}
  }
  if(localBest<=1.15f*best){best=localBest;bx=sx;by=sy;}
 }
 v.x=float(bx);v.y=float(by);
 if(l2){
  v.x+=parab(cost8(a,w,h,r,f,x*8,y*8,bx-1,by,true),best,cost8(a,w,h,r,f,x*8,y*8,bx+1,by,true));
  v.y+=parab(cost8(a,w,h,r,f,x*8,y*8,bx,by-1,true),best,cost8(a,w,h,r,f,x*8,y*8,bx,by+1,true));
 }
 out[k]=v;
}
inline float cfa(device const uchar* a,constant Params& p,int f,int c,int x,int y){
 return rawDN(a,p,2*edge(x,p.w/2)+(c&1),f*p.h+2*edge(y,p.h/2)+(c>>1));
}
inline float warpDN(device const uchar* a,constant Params& p,int f,int c,float x,float y){
 int i=int(floor(x)),j=int(floor(y));
 return lerpf(lerpf(cfa(a,p,f,c,i,j),cfa(a,p,f,c,i+1,j),x-i),
              lerpf(cfa(a,p,f,c,i,j+1),cfa(a,p,f,c,i+1,j+1),x-i),y-j);
}
// Four parity passes, no write races within a pass.
inline float taper(int i){return i==0||i==7?.038060234f:i==1||i==6?.308658284f:i==2||i==5?.691341716f:.961939766f;}
// Last in a command buffer, after a dispatch that wrote `after`: a GPU reset in between leaves the old number.
kernel void stamp(device const uint* after B(0),constant Params& p B(1),device int* out B(2),uint2 t GRID){
 if(t.x||t.y)return;
 out[0]=after[0]==0x7fc0dead?p.mark+1000000:p.mark;       // the read is what makes it wait
}
#ifndef __METAL_VERSION__
#undef constant
#undef device
#undef kernel
#endif
