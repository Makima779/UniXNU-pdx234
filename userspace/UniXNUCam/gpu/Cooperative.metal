// Concatenate after Merge.metal. Every group is exactly 64 lanes. All exits are group-uniform.
#ifdef __METAL_VERSION__
#define SHARED threadgroup
#define BARRIER() threadgroup_barrier(mem_flags::mem_threadgroup)
#define GROUP [[threadgroup_position_in_grid]]
#define LANE [[thread_index_in_threadgroup]]
#else
#define SHARED
#define BARRIER() rendezvous.arrive_and_wait()
#define GROUP
#define LANE
#define device
#define constant const
#define kernel
#endif
inline float laneTransform(float value,SHARED float* buf,int i,bool inverse){
 int x=i%8,y=i/8;
 for(int pass=0;pass<2;pass++){
  buf[i]=value;
  BARRIER();
  float s=0;
  for(int k=0;k<8;k++)s+=buf[x*8+k]*basis8[inverse?k*8+y:y*8+k];
  value=s;
  BARRIER();
 }
 return value;
}
inline float laneTotal(float v,SHARED float* buf,int i){
 buf[i]=v;
 BARRIER();
 // Same reduction order as the golden implementation, independent of SIMD width.
 if(i==0){
  float s=0;
  for(int j=0;j<64;j++)s+=buf[j];
  buf[0]=s;
 }
 BARRIER();
 float result=buf[0];
 BARRIER();
 return result;
}
kernel void mergeCooperative(device const uchar* a B(0),constant Params& p B(1),
 device const int* ref B(2),device const Flow* flow B(3),device float* out B(4),
 uint2 t GROUP,uint lane LANE){
#ifdef __METAL_VERSION__
 threadgroup float buf[64];
#endif
 if(int(t.y)>=p.rows)return;
 t.y+=p.top;
 int w=p.w/2,h=p.h/2,nx=tiles(w),ny=tiles(h),c=t.x%4;
 int x=8*int(t.x/4)-4*(p.level&1),y=8*int(t.y)-4*(p.level>>1);
 if(x>=w||y>=h)return;
 int r=ref[0],block=edge((y+4)/8,ny)*nx+edge((x+4)/8,nx);
 int i=lane,u=x+i%8,v=y+i/8;
 float anchor=cfa(a,p,r,c,u,v),sum=0,den=1,protect=0;
 float var=noiseVar(laneTotal(anchor,buf,i)/64,p);
 for(int f=0;f<p.count;f++){
  if(f==r)continue;
  Flow d=flow[f*nx*ny+block];
  float diff=warpDN(a,p,f,c,u+d.x,v+d.y)-anchor;
  float dist=laneTotal(diff*diff,buf,i);
  float confidence=sat((5.f-dist/(64*var))*.4f);
  if(confidence<=0)continue;
  float m=sat(squaref(diff)/(12.f*var)-1.f);
  protect=max(protect,m);
  float delta=laneTransform(diff*(1-m),buf,i,false);
  float power=24*(1.f+float(i%8+i/8)*.07f)*var;
  float weight=confidence*power/(power+squaref(delta));
  sum+=weight*delta;den+=weight;
 }
 float residual=laneTransform(sum/den,buf,i,true);
 if(u<0||v<0||u>=w||v>=h)return;
 int k=(2*v+(c>>1))*p.w+2*u+(c&1);
 float dn=clamp(anchor+(1-protect)*residual,0.f,1023.f);
 out[k]=(p.level==0?0.f:out[k])+dn*taper(i%8)*taper(i/8);
}
#undef BARRIER
#undef SHARED
#undef GROUP
#undef LANE
#ifndef __METAL_VERSION__
#undef device
#undef constant
#undef kernel
#endif
