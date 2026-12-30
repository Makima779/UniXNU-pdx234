// c36: what the live path adds to Quad.metal. All output goes out as whole 32-bit words: a byte store costs two atomics on the A740 back end.
#ifndef __METAL_VERSION__
#define device
#define constant const
#define kernel
#endif
// Output n comes from source sample at(x) mixed with its neighbour; the CPU makes the table (PdxGpuFit.h), mirroring and cropping are in it.
struct Fit {int dw,dh,ss,ds;};
inline uint word4(uint a,uint b,uint c,uint d){return a|b<<8|c<<16|d<<24;}
// 2x2 of the same colour to one, keeping the colour order. Weights 3:1 put the samples back on an even grid.
kernel void binRaw(device const uchar* src B(0),constant Params& p B(1),device float* out B(2),uint2 t GRID){
 int x=t.x,y=t.y;if(x>=p.w||y>=p.h)return;
 int u=2*p.ox+4*(x>>1)+(x&1),v=2*p.oy+4*(y>>1)+(y&1);
 float a=(x&1)?.25f:.75f,b=(y&1)?.25f:.75f;
 out[y*p.w+x]=b*(a*rawDN(src,p,u,v)+(1.f-a)*rawDN(src,p,u+2,v))+(1.f-b)*(a*rawDN(src,p,u,v+2)+(1.f-a)*rawDN(src,p,u+2,v+2));
}
// nv12 of Quad.metal for 4x2 pixels at a time, with the matrix as a parameter.
kernel void nv12w(device const StoredRGB* a B(0),constant Params& p B(1),device uint* yy B(2),device uint* uv B(3),uint2 t GRID){
 int x=4*t.x,y=2*t.y;if(x>=p.w||y>=p.h)return;
 uint line[2]={0,0},chroma=0;
 float kg=1.f-p.kr-p.kb,s=p.full?63.75f:56.f;
 for(int n=0;n<2;n++){
  float cb=0,cr=0;
  for(int i=0;i<4;i++){
   int u=2*n+(i&1),v=i>>1;
   RGB q=finishPixel(a,p,x+u,y+v);float l=p.kr*q.r+kg*q.g+p.kb*q.b;
   line[v]|=uint(byteCode(p.full?255*l:16+219*l))<<(8*u);
   cb+=(q.b-l)/(2.f-2.f*p.kb);cr+=(q.r-l)/(2.f-2.f*p.kr);
  }
  chroma|=(uint(byteCode(128+s*cb))|uint(byteCode(128+s*cr))<<8)<<(16*n);
 }
 yy[(y*p.ys+x)/4]=line[0];yy[((y+1)*p.ys+x)/4]=line[1];uv[(y/2*p.uvs+x)/4]=chroma;
}
inline int nextOf(uint e){return int(e&8191u)+int(e>>13&3u)-1;}
inline uint mixed(device const uchar* s,int stride,uint ex,uint ey,int step,int c){
 int l=int(ex&8191u)*step+c,r=nextOf(ex)*step+c,a=int(ey&8191u)*stride,b=nextOf(ey)*stride;
 uint q=ex>>16,p=ey>>16;
 uint top=uint(s[a+l])*(256u-q)+uint(s[a+r])*q,low=uint(s[b+l])*(256u-q)+uint(s[b+r])*q;
 return (top*(256u-p)+low*p+32768u)>>16;
}
// c43: 4K video in two passes. RAW10 to the corrected mosaic: a defect clamp and a 9-tap range filter instead of the 85 reads of correctRaw.
kernel void vraw(device const uchar* src B(0),constant Params& p B(1),device const White* wb B(2),device const float* grid B(3),
 device Storage* plane B(4),uint2 t GRID){
 int x=t.x,y=t.y;if(x>=p.w||y>=p.h)return;
 int u=x+p.ox,w=y+p.oy;
 int l=u<2?u+2:u-2,r=u+2>=p.fw?u-2:u+2,o=w<2?w+2:w-2,n=w+2>=p.fh?w-2:w+2;
 float v=rawDN(src,p,u,w),a=rawDN(src,p,l,w),b=rawDN(src,p,r,w),c=rawDN(src,p,u,o),d=rawDN(src,p,u,n);
 float low=min(min(a,b),min(c,d)),high=max(max(a,b),max(c,d));
 float mid=.5f*(a+b+c+d-low-high);
 float sig=lerpf(wb->sigmaDark,wb->sigmaMid,sat((mid-wb->black-20.f)/90.f)),limit=max(8.f,5.f*sig);
 if(v>high+limit||v<low-limit)v=mid;
 int pos=((x&1)+2*(y&1))^p.phase;
 float e,f,g,h;
 if(pos==1||pos==2){            // green: its diagonal neighbours are the other green plane, so the two stay level
  int i=u<1?1:u-1,j=u+1>=p.fw?u-1:u+1,k=w<1?1:w-1,m=w+1>=p.fh?w-1:w+1;
  e=rawDN(src,p,i,k);f=rawDN(src,p,j,k);g=rawDN(src,p,i,m);h=rawDN(src,p,j,m);
 }else{e=rawDN(src,p,l,o);f=rawDN(src,p,r,o);g=rawDN(src,p,l,n);h=rawDN(src,p,r,n);}
 // Measured from halfway to the neighbours' median: a sample that is itself the outlier gives way.
 float ref=.5f*(v+mid),q=1.f/max(.01f,7.f*sig*sig),k=.25f+.75f*sat(1.f-4.f*q*squaref(v-ref)),sum=k*v,ws=k;
 k=sat(1.f-q*squaref(a-ref));sum+=k*a;ws+=k;k=sat(1.f-q*squaref(b-ref));sum+=k*b;ws+=k;
 k=sat(1.f-q*squaref(c-ref));sum+=k*c;ws+=k;k=sat(1.f-q*squaref(d-ref));sum+=k*d;ws+=k;
 k=sat(1.f-q*squaref(e-ref));sum+=k*e;ws+=k;k=sat(1.f-q*squaref(f-ref));sum+=k*f;ws+=k;
 k=sat(1.f-q*squaref(g-ref));sum+=k*g;ws+=k;k=sat(1.f-q*squaref(h-ref));sum+=k*h;ws+=k;
 float mu=sum/ws;v=lerpf(v,mu,p.nr);
 float snr=max(0.f,mu-wb->black)/max(sig,.25f),trust=snr/(snr+1.15f);
 plane[y*p.w+x]=max(0.f,v-wb->black)*lerpf(1.f,shade(grid,p,x,y,pos),.60f+.40f*trust)/(1023.f-wb->black);
}
// c43: 4x2 pixels at a time from one 8x6 window: demosaic, colour, shoulder, NV12. Colour noise is met by the mean of the window.
kernel void vnv12(device const Storage* a B(0),constant Params& p B(1),device const White* wb B(2),device uint* yy B(3),device uint* uv B(4),uint2 t GRID){
 int x=4*t.x,y=2*t.y;if(x>=p.w||y>=p.h)return;
 float s[48];
 for(int j=0;j<6;j++){int k=mirror(y+j-2,p.h)*p.w;for(int i=0;i<8;i++)s[8*j+i]=a[k+mirror(x+i-2,p.w)];}
 float pl[4]={0,0,0,0};                              // the four colour planes of the window
 for(int j=0;j<6;j+=2)for(int i=0;i<8;i+=2){pl[0]+=s[8*j+i];pl[1]+=s[8*j+i+1];pl[2]+=s[8*j+i+8];pl[3]+=s[8*j+i+9];}
 float red=pl[p.phase],blue=pl[3^p.phase];
 RGB wide={red/12.f,(pl[0]+pl[1]+pl[2]+pl[3]-red-blue)/24.f,blue/12.f};
 wide.r*=wb->r*p.exposure;wide.g*=wb->g*p.exposure;wide.b*=wb->b*p.exposure;
 wide=colorRGB(wide,p);
 float wl=lum709(wide),wu=wide.r-wl,wv=wide.b-wl;
 float noise=sqrt(max(0.f,p.readVar)),level=max(.025f,3.f*noise/959.f*p.exposure);
 float weak=1.f-lerpf(.68f,1.f,sat((noise-4.f)/10.f))*p.nr;
 uint line[2]={0,0},chroma=0;
 float kg=1.f-p.kr-p.kb,range=p.full?63.75f:56.f;
 for(int n=0;n<2;n++){
  float ll[4],u=0,v=0,base=0;
  for(int i=0;i<4;i++){
   int c=8*((i>>1)+2)+2*n+(i&1)+2;
   float z=s[c],h=s[c-1]+s[c+1],d=s[c-8]+s[c+8],diag=s[c-9]+s[c-7]+s[c+7]+s[c+9],hh=s[c-2]+s[c+2],dd=s[c-16]+s[c+16];
   float green=.25f*(h+d)+.125f*(4*z-hh-dd),other=.25f*diag+.125f*(6*z-1.5f*(hh+dd));
   float ha=.5f*h+.125f*(5*z-diag-hh+.5f*dd),da=.5f*d+.125f*(5*z-diag-dd+.5f*hh);
   int k=i^p.phase;
   RGB q={k==0?z:k==3?other:k==1?ha:da,(k==0||k==3)?green:z,k==3?z:k==0?other:k==1?da:ha};
   float over=sat((q.g-.86f)/.12f);
   q.r*=wb->r*p.exposure;q.g*=wb->g*p.exposure;q.b*=wb->b*p.exposure;
   q.r=lerpf(q.r,min(q.r,q.g),over);q.b=lerpf(q.b,min(q.b,q.g),over);
   q=colorRGB(q,p);
   float l=lum709(q);ll[i]=l;base+=.25f*l;u+=.25f*(q.r-l);v+=.25f*(q.b-l);
  }
  // The window's colour where it is as bright as this 2x2: all of it in the shadows, less in the light.
  float same=1.f/(1.f+144.f*squaref(base-wl)),mixIn=same*lerpf(.45f,.90f,sat((.22f-base)/.18f))*p.nr;
  u=lerpf(u,wu,mixIn);v=lerpf(v,wv,mixIn);
  float light=max(0.f,base),keep=lerpf(weak,1.f,light/(level+light))*(1.f-.65f*sat((base-.68f)/.40f));
  u*=keep;v*=keep;
  float cb=0,cr=0;
  for(int i=0;i<4;i++){
   float l=ll[i],r=l+u,g=l-(.2126f*u+.0722f*v)/.7152f,b=l+v,peak=max(r,max(g,b)),gain=peak>.72f?(1.f-.0784f/(peak-.44f))/peak:1.f;
   RGB q={oetf(r*gain),oetf(g*gain),oetf(b*gain)};
   float m=p.kr*q.r+kg*q.g+p.kb*q.b;
   line[i>>1]|=uint(byteCode(p.full?255*m:16+219*m))<<(8*(2*n+(i&1)));
   cb+=(q.b-m)/(2.f-2.f*p.kb);cr+=(q.r-m)/(2.f-2.f*p.kr);
  }
  chroma|=(uint(byteCode(128+range*cb))|uint(byteCode(128+range*cr))<<8)<<(16*n);
 }
 yy[(y*p.ys+x)/4]=line[0];yy[((y+1)*p.ys+x)/4]=line[1];uv[(y/2*p.uvs+x)/4]=chroma;
}
kernel void fit(device const uchar* yy B(0),constant Fit& f B(1),device const uchar* uv B(2),device const uint* at B(3),
 device uint* outY B(4),device uint* outUV B(5),uint2 t GRID){
 int x=4*t.x,y=2*t.y;if(x>=f.dw||y>=f.dh)return;
 for(int j=0;j<2;j++){
  uint v[4];
  for(int i=0;i<4;i++)v[i]=mixed(yy,f.ss,at[min(x+i,f.dw-1)],at[f.dw+y+j],1,0);
  outY[((y+j)*f.ds+x)/4]=word4(v[0],v[1],v[2],v[3]);
 }
 uint c[4];
 for(int i=0;i<4;i++)c[i]=mixed(uv,f.ss,at[f.dw+f.dh+min(x/2+i/2,f.dw/2-1)],at[f.dw+f.dh+f.dw/2+y/2],2,i&1);
 outUV[(y/2*f.ds+x)/4]=word4(c[0],c[1],c[2],c[3]);
}
#ifndef __METAL_VERSION__
#undef device
#undef constant
#undef kernel
#endif
