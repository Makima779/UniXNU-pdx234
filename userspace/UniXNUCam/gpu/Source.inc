static const char metalShared[]=R"MSL(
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

)MSL";
static const char metalIsp[]=R"MSL(
#ifndef __METAL_VERSION__
#define device
#define constant const
#define kernel
#endif
inline float sampleDN(device const uchar* src,device const float* fused,constant Params& p,int x,int y){
 x=mirror(x,p.w);y=mirror(y,p.h);
 return p.hdr|p.src?fused[y*p.w+x]:rawDN(src,p,x+p.ox,y+p.oy);
}
// Deterministic subsampled grey world. Metadata takes precedence over the bounded dark-tail estimate.
kernel void measure(device const uchar* src B(0),constant Params& p B(1),
 device White* out B(2),device const float* fused B(3),uint2 t GRID){
 if(t.x||t.y)return;
 float r=0,g=0,b=0,n=0,lo=0,dark=0;
 float sd=0,nd=0,sm=0,nm=0;
 for(int y=0;y<p.h;y+=32)for(int x=0;x<p.w;x+=32){
  int a=x+(p.phase&1),c=y+(p.phase>>1);
  float u=sampleDN(src,fused,p,a,c),v=.5f*(sampleDN(src,fused,p,a^1,c)+sampleDN(src,fused,p,a,c^1)),z=sampleDN(src,fused,p,a^1,c^1);
  // Haar high-pass on a single CFA plane. Flat-field sigma ~= sqrt(pi/2)*E|HH|.
  int sx=a^1;
  float v0=sampleDN(src,fused,p,sx,c),v1=sampleDN(src,fused,p,sx+2,c);
  float v2=sampleDN(src,fused,p,sx,c+2),v3=sampleDN(src,fused,p,sx+2,c+2);
  float hh=min(60.f,abs(v0-v1-v2+v3)*.5f);
  float signal=.25f*(v0+v1+v2+v3)-p.black;
  if(signal<56.f){sd+=hh;nd++;}
  else if(signal<192.f){sm+=hh;nm++;}
  if(abs(v-p.black)<4.f){lo+=v;dark++;}
  // Reject grey-world samples on the patch average, not on three noisy single pixels.
  for(int j=0;j<3;j++)for(int i=0;i<3;i++){
   if(i+j==0)continue;
   int xx=a+2*i,yy=c+2*j;
   u+=sampleDN(src,fused,p,xx,yy);
   v+=.5f*(sampleDN(src,fused,p,xx^1,yy)+sampleDN(src,fused,p,xx,yy^1));
   z+=sampleDN(src,fused,p,xx^1,yy^1);
  }
  u/=9.f;v/=9.f;z/=9.f;
  if(min(min(u,v),z)<p.black+6||v<p.black+25||max(max(u,v),z)>920)continue;
  u-=p.black;v-=p.black;z-=p.black;
  if(max(u,z)>3*v||min(u,z)<.22f*v)continue;
  r+=u;g+=v;b+=z;n++;
 }
 float k=p.autoBlack&&dark>=12?p.black+clamp(lo/dark-p.black,-2.f,2.f):p.black;
 // Bound both common tint and R/B (a proxy for CCT).
 float wr=n>=8?g/max(1.f,r):1.f,wb=n>=8?g/max(1.f,b):1.f;
 float temp=clamp(sqrt(wr/wb),.68f,1.55f),tint=clamp(sqrt(wr*wb),.95f,2.3f);
 float darkSigma=nd>=32?clamp(1.25331f*sd/nd,.35f,36.f):sqrt(noiseVar(p.black+20,p));
 float midSigma=nm>=32?clamp(1.25331f*sm/nm,.35f,48.f):sqrt(darkSigma*darkSigma+90*p.shot);
 // Partly preserve illuminant colour. No tint when the frame has no usable neutrals.
 float red=n>=8?clamp(1.012f*tint*temp,.86f,3.1f):1.f;
 float blue=n>=8?clamp(.99f*tint/temp,.86f,3.1f):1.f;
 White w={k,red,1.f,blue,darkSigma,midSigma};
 out[0]=w;
}
// c36: what a green sample needs so that both green planes share one local mean; each cleaned on its own they drift apart and leave stripes of period 2.
inline float evenGreen(device const uchar* src,device const float* fused,constant Params& p,int x,int y,float mu,float sig){
 float s=0;
 for(int j=-5;j<=5;j+=2)for(int i=-5;i<=5;i+=2)s+=sampleDN(src,fused,p,x+i,y+j);
 return .5f*clamp(s/36.f-mu,-sig,sig);
}
inline float shade(device const float* grid,constant Params& p,int x,int y,int c){
 float u=(x+p.ox)*16.f/(p.fw-1),v=(y+p.oy)*12.f/(p.fh-1);
 int i=min(15,int(u)),j=min(11,int(v)),k=c*221+j*17+i;
 return clamp(lerpf(lerpf(grid[k],grid[k+1],u-i),lerpf(grid[k+17],grid[k+18],u-i),v-j),.5f,5.f);
}
kernel void correctRaw(device const uchar* src B(0),constant Params& p B(1),
 device const White* wb B(2),device const float* grid B(3),device const float* fused B(4),
 device Storage* plane B(5),uint2 t GRID){
 int x=t.x,y=t.y;if(x>=p.w||y>=p.h)return;
 float v=sampleDN(src,fused,p,x,y);
 float a=sampleDN(src,fused,p,x-2,y),b=sampleDN(src,fused,p,x+2,y);
 float c=sampleDN(src,fused,p,x,y-2),d=sampleDN(src,fused,p,x,y+2);
 float low=min(min(a,b),min(c,d)),high=max(max(a,b),max(c,d));
 float mid=.5f*(a+b+c+d-low-high);
 float sig=lerpf(wb->sigmaDark,wb->sigmaMid,sat((mid-wb->black-20.f)/90.f));
 float limit=max(8.f,5.f*sig);
 if(p.hdr){
  // c36: a merge keeps what differs from the other five pictures, noise spikes too. Little noise is left, so they show; the diagonals protect thin lines.
  float e=sampleDN(src,fused,p,x-2,y-2),f=sampleDN(src,fused,p,x+2,y-2),g=sampleDN(src,fused,p,x-2,y+2),h=sampleDN(src,fused,p,x+2,y+2);
  low=min(low,min(min(e,f),min(g,h)));high=max(high,max(max(e,f),max(g,h)));
  limit=max(2.5f,4.f*sig);
 }
 if(v>high+limit||v<low-limit)v=mid;
 int pos=((x&1)+2*(y&1))^p.phase;
 // Same-phase local Wiener estimator before black clipping and LSC.
 // Use signed DN so negative excursions do not become a positive colour pedestal.
 float mu=v,energy=v*v;
 if(p.nr>0.f&&sig>0.f){
  float rows=0,cols=0,rowCenter=0,colSum[7]={0,0,0,0,0,0,0};
  mu=0;energy=0;
  for(int j=-3;j<=3;j++){
   float line=0;
   for(int i=-3;i<=3;i++){
    float q=(i==0&&j==0)?v:sampleDN(src,fused,p,x+2*i,y+2*j);
    line+=q;colSum[i+3]+=q;energy+=q*q;
   }
   mu+=line;rows+=line*line;
   if(j==0)rowCenter=line/7.f;
  }
  for(int i=0;i<7;i++)cols+=colSum[i]*colSum[i];
  mu/=49.f;
  float variance=max(0.f,energy/49.f-mu*mu);
  sig=lerpf(wb->sigmaDark,wb->sigmaMid,sat((mu-wb->black-20.f)/90.f));
  float nv=max(.01f,sig*sig);
  float detail=sat((variance-1.40f*nv)/(variance+.35f*nv));
  float local=.2f*(a+b+c+d+v);
  float edgeValue=lerpf(local,v,detail*detail);
  // A coherent line keeps its centre-sample contrast along the quiet axis.
  float rowVar=max(0.f,rows/343.f-mu*mu),colVar=max(0.f,cols/343.f-mu*mu);
  float axis=sat((abs(rowVar-colVar)-.42f*nv)/(.72f*nv+min(rowVar,colVar)*2.f));
  float along=rowVar>colVar?rowCenter:colSum[3]/7.f;
  float filtered=lerpf(lerpf(mu,edgeValue,detail),along,axis*.82f);
  if(pos==1||pos==2)filtered+=(1.f-detail)*evenGreen(src,fused,p,x,y,mu,sig);
  v=lerpf(v,filtered,p.nr);
 }
 float lens=shade(grid,p,x,y,pos);
 float snr=max(0.f,mu-wb->black)/max(sig,.25f);
 float trust=snr/(snr+1.15f);
 float gain=lerpf(1.f,lens,.60f+.40f*trust);
 plane[y*p.w+x]=max(0.f,v-wb->black)*gain/(1023.f-wb->black);
}
inline float px(device const Storage* a,constant Params& p,int x,int y){
 return a[mirror(y,p.h)*p.w+mirror(x,p.w)];
}
inline RGB interpolate5(device const Storage* a,constant Params& p,int x,int y,bool mhc){
 float v=px(a,p,x,y),h=px(a,p,x-1,y)+px(a,p,x+1,y),d=px(a,p,x,y-1)+px(a,p,x,y+1);
 float diag=px(a,p,x-1,y-1)+px(a,p,x+1,y-1)+px(a,p,x-1,y+1)+px(a,p,x+1,y+1);
 float green=(h+d)*.25f,other=diag*.25f;
 h*=.5f;d*=.5f;
 if(mhc){
  float u=px(a,p,x-2,y)+px(a,p,x+2,y),w=px(a,p,x,y-2)+px(a,p,x,y+2);
  green+=(4*v-u-w)*.125f;
  other+=(6*v-1.5f*(u+w))*.125f;
  h+=(5*v-diag-u+.5f*w)*.125f;
  d+=(5*v-diag-w+.5f*u)*.125f;
 }
 int c=((x&1)+2*(y&1))^p.phase;
 RGB z={c==0?v:c==3?other:c==1?h:d,(c==0||c==3)?green:v,c==3?v:c==0?other:c==1?d:h};
 return z;
}
inline RGB colorRGB(RGB z,constant Params& p){
 float r=z.r*p.cc[0]+z.g*p.cc[1]+z.b*p.cc[2];
 float g=z.r*p.cc[3]+z.g*p.cc[4]+z.b*p.cc[5];
 float b=z.r*p.cc[6]+z.g*p.cc[7]+z.b*p.cc[8];
 RGB q={r,g,b};
 if(p.p3){
  q.r=.822462f*r+.177538f*g;
  q.g=.033194f*r+.966806f*g;
  q.b=.017083f*r+.072397f*g+.910520f*b;
 }
 return q;
}
// v36: green clips first and red and blue behind it, so a blown white ends a little green or cyan. Where green is at the end and the other two are
// near it anyway, all three were white. hdr 3 only: photos of the current version.
inline float v3level(float r,float g,float b,float full){return full*sat((min(r,b)/max(g,.001f)-.72f)*6.f);}
kernel void develop(device const Storage* a B(0),constant Params& p B(1),
 device const White* wb B(2),device StoredRGB* rgb B(3),uint2 t GRID){
 int x=t.x,y=t.y;if(x>=p.w||y>=p.h)return;
 RGB z=interpolate5(a,p,x,y,true);
 // c38: green clips first, red and blue then go on to grow by the white balance: a blown patch turned pink. Near the clip they stop at green.
 float full=sat((z.g-.86f)/.12f);
 z.r*=wb->r*p.exposure;z.g*=wb->g*p.exposure;z.b*=wb->b*p.exposure;
 z.r=lerpf(z.r,min(z.r,z.g),full);z.b=lerpf(z.b,min(z.b,z.g),full);
 if(p.hdr==3){float q=v3level(z.r,z.g,z.b,full);z.r=lerpf(z.r,z.g,q);z.b=lerpf(z.b,z.g,q);}
 rgb[y*p.w+x]=storeRGB(colorRGB(z,p));
}
inline float lum709(RGB q){return .2126f*q.r+.7152f*q.g+.0722f*q.b;}
inline float oetf(float x){
 x=sat(x);return x<=.0031308f?12.92f*x:1.055f*pow(x,1.f/2.4f)-.055f;
}
inline RGB finishPixel(device const StoredRGB* a,constant Params& p,int x,int y){
 RGB z=loadRGB(a[y*p.w+x]);float l=lum709(z),base=0,cr=0,cb=0,ws=0;
 // 3x3 range-guided chroma, small residual-limited USM.
 for(int j=-1;j<=1;j++)for(int i=-1;i<=1;i++){
  RGB q=loadRGB(a[edge(y+j,p.h)*p.w+edge(x+i,p.w)]);
  float g=lum709(q),w=1.f/(1.f+144.f*squaref(l-g));
  base+=w*g;cr+=w*(q.r-g);cb+=w*(q.b-g);ws+=w;
 }
 base/=ws;
 float confidence=sat((base-.025f)*5.f);
 float dl=p.sharp*confidence*clamp(l-base,-.012f,.012f);
 // Blend high frequency luma only in shadows and only on low contrast structure.
 float smoothY=(1.f-confidence)*p.nr/(1.f+1200.f*squaref(l-base));
 dl+=.62f*smoothY*(base-l);
 float u=lerpf(z.r-l,cr/ws,p.nr),v=lerpf(z.b-l,cb/ws,p.nr);
 // Blend a wider chroma estimate across similar-luminance shadows.
 if(base<.22f&&p.nr>0.f){
  float sumU=0,sumV=0,sumW=0,sumY=0;
  for(int j=-1;j<=1;j++)for(int i=-1;i<=1;i++){
   if(!i&&!j)continue;
   RGB q=loadRGB(a[edge(y+6*j,p.h)*p.w+edge(x+6*i,p.w)]);
   float g=lum709(q),w=1.f/(1.f+2500.f*squaref(g-base));
   sumU+=(q.r-g)*w;sumV+=(q.b-g)*w;sumW+=w;sumY+=g*w;
  }
  float amount=.72f*p.nr*sat((.22f-base)/.15f)*sat(sumW/4.f);
  // Slow variations in the deep shadows remain after same-phase averaging.
  float quiet=sat((sumW-3.5f)/4.f)*sat((.085f-base)/.055f);
  dl+=.58f*p.nr*quiet*clamp(sumY/sumW-base,-.009f,.009f);
  u=lerpf(u,sumU/sumW,amount);v=lerpf(v,sumV/sumW,amount);
 }
 // Suppress chroma below the useful signal floor, including amplified shot noise.
 // c38: that floor follows the noise of the sensor (readVar: of this picture); at the highest gain of the front one colour is nothing but noise.
 float noise=sqrt(max(0.f,p.readVar)),level=max(.025f,3.f*noise/959.f*p.exposure);
 float reliability=sat(max(0.f,base)/(level+max(0.f,base)));
 float strength=1.f-lerpf(.68f,1.f,sat((noise-4.f)/10.f))*p.nr*(1.f-reliability);
 // Reduce false tint only as the highlight shoulder becomes active.
 strength*=1.f-.65f*sat((base-.68f)/.40f);
 u*=strength;v*=strength;
 float gain=1.f;
 if(p.hdr){
  float wide=0,n=0;
  for(int j=-2;j<=2;j++)for(int i=-2;i<=2;i++){
   float g=lum709(loadRGB(a[edge(y+6*j,p.h)*p.w+edge(x+6*i,p.w)]));
   float w=1.f/((1.f+.3f*(i*i+j*j))*(1.f+16.f*squaref(l-g)));
   wide+=w*g;n+=w;
  }
  gain=1.f+.52f*sat(base/.024f)/(1.f+6.f*max(0.f,wide/n));
 }
 float r=l+dl+u,g=l+dl-(.2126f*u+.0722f*v)/.7152f,b=l+dl+v;
 float peak=max(r,max(g,b))*gain;
 if(peak>.72f)gain*=(1.f-.0784f/(peak-.44f))/peak;
 RGB q={oetf(r*gain),oetf(g*gain),oetf(b*gain)};return q;
}
inline uchar byteCode(float x){return uchar(clamp(x+.5f,0.f,255.f));}
kernel void nv12(device const StoredRGB* a B(0),constant Params& p B(1),device uchar* yy B(2),
 device uchar* uv B(3),uint2 t GRID){
 int x=2*t.x,y=2*t.y;if(x>=p.w||y>=p.h)return;
 float cb=0,cr=0;
 for(int i=0;i<4;i++){
  int u=x+(i&1),v=y+(i>>1);
  RGB q=finishPixel(a,p,u,v);float l=lum709(q);
  yy[v*p.ys+u]=byteCode(p.full?255*l:16+219*l);
  cb+=(q.b-l)/1.8556f;cr+=(q.r-l)/1.5748f;
 }
 int k=(y/2)*p.uvs+x;float s=p.full?63.75f:56.f;
 uv[k]=byteCode(128+s*cb);uv[k+1]=byteCode(128+s*cr);
}
kernel void meters(device const uchar* yy B(0),constant Params& p B(1),
 device const uchar* uv B(2),device Meter* out B(3),uint2 t GRID){
 int i=t.x,j=t.y;if(i>=16||j>=16)return;
 float s=0,u=0,v=0,f=0,n=0;
 for(int y=(j*p.h/16)&~1;y<(((j+1)*p.h/16)&~1);y+=2)
 for(int x=(i*p.w/16)&~1;x<(((i+1)*p.w/16)&~1);x+=2){
  int k=y*p.ys+x,a=y/2*p.uvs+x;
  s+=.25f*(yy[k]+yy[k+1]+yy[k+p.ys]+yy[k+p.ys+1]);
  u+=float(uv[a])-128;v+=float(uv[a+1])-128;
  f+=squaref(float(yy[k])-yy[k+1])+squaref(float(yy[k])-yy[k+p.ys]);n++;
 }
 n=max(n,1.f);Meter m={s/n,u/n,v/n,f/n};out[j*16+i]=m;
}
#ifndef __METAL_VERSION__
#undef device
#undef constant
#undef kernel
#endif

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

)MSL";
static const char metalMerge[]=R"MSL(
#ifndef __METAL_VERSION__
#define device
#define constant const
#define kernel
#endif
constant float basis8[64]={
0.3535533906f,0.3535533906f,0.3535533906f,0.3535533906f,0.3535533906f,0.3535533906f,0.3535533906f,0.3535533906f,
0.4903926402f,0.4157348062f,0.2777851165f,0.0975451610f,-0.0975451610f,-0.2777851165f,-0.4157348062f,-0.4903926402f,
0.4619397663f,0.1913417162f,-0.1913417162f,-0.4619397663f,-0.4619397663f,-0.1913417162f,0.1913417162f,0.4619397663f,
0.4157348062f,-0.0975451610f,-0.4903926402f,-0.2777851165f,0.2777851165f,0.4903926402f,0.0975451610f,-0.4157348062f,
0.3535533906f,-0.3535533906f,-0.3535533906f,0.3535533906f,0.3535533906f,-0.3535533906f,-0.3535533906f,0.3535533906f,
0.2777851165f,-0.4903926402f,0.0975451610f,0.4157348062f,-0.4157348062f,-0.0975451610f,0.4903926402f,-0.2777851165f,
0.1913417162f,-0.4619397663f,0.4619397663f,-0.1913417162f,-0.1913417162f,0.4619397663f,-0.4619397663f,0.1913417162f,
0.0975451610f,-0.2777851165f,0.4157348062f,-0.4903926402f,0.4903926402f,-0.4157348062f,0.2777851165f,-0.0975451610f,
};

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

)MSL";
static const char metalCooperative[]=R"MSL(// Concatenate after Merge.metal. Every group is exactly 64 lanes. All exits are group-uniform.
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

)MSL";
static const char metalV3[]=R"MSL(// Photo-only. Shared.h + Quad.metal precede this file. Same scalar paths in host tests.
#ifndef __METAL_VERSION__
#define device
#define constant const
#define kernel
struct half4 {Storage x,y,z,w;};
#endif
struct V3Node {half4 e,w,c;}; // three Gaussian exposures | fused Y; weights | linear Y; UV | clean UV
inline half4 v3vec(float x,float y,float z,float w){
    return half4{Storage(x),Storage(y),Storage(z),Storage(w)};
}
inline float v3film(float x){
    x=max(0.f,x);
    // Continuous shoulder, followed by a monotone, lifted-toe S.
    float t=x<.54f?x:1.f-.2116f/(x-.08f);
    return t+.16f*t*(1.f-t)*(2.f*t-.55f);
}
inline half4 v3expo(float y,float low){
    low=lerpf(.45f,low,sat(y*1.5f-.1f));        // shadows see the same three frames whatever was held back
    return v3vec(v3film(y*low),v3film(y),v3film(y*2.25f),0);
}
inline half4 v3exp(float y){return v3expo(y,.45f);}
// v36, hdr 2: light the kernel held back comes back as exposure. The short virtual frame then has to reach further down, or the recovered
// highlights all end on the flat part of the shoulder.
inline float v3low(constant Params& p){return p.hdr==2?.45f/(1.f+.3f*max(0.f,p.exposure-1.f)):.45f;}
// Noise of the sensor data as developed, in raw steps: 0 clean (today's daylight and lit rooms), 1 a dark room at high gain. After a merge it is the merged noise.
// nr, in the bands only: what is left of readVar's sigma; the zoom path adds up its pictures but knows the noise of one alone.
inline float v3iso(constant Params& p){return p.hdr==2?sat((sqrt(max(0.f,p.readVar))*p.nr*p.exposure-1.5f)/2.5f):0.f;}
inline float v3weight(float y,float c,float s){
    return (.012f+c)*(.045f+s)*(.06f+1.f/(1.f+12.f*squaref(y-.48f)));
}
inline half4 v3weightsLow(RGB q,float y,float contrast,float low){
    half4 e=v3expo(y,low);
    float edgeContrast=contrast;
    contrast*=sat(1.f-contrast*6.f);

    float s=min(.4f,max(q.r,max(q.g,q.b))-min(q.r,min(q.g,q.b)));
    float a=v3weight(e.x,contrast*.45f,s*.45f);
    float b=v3weight(e.y,contrast,s)*2.8f;
    float c=v3weight(e.z,contrast*2.25f,s*1.6f)*(.85f-.78f*sat(y*2.f));
    float sum=a+b+c;
    return v3vec(a/sum,b/sum,c/sum,edgeContrast);
}
inline half4 v3weights(RGB q,float y,float contrast){return v3weightsLow(q,y,contrast,.45f);}
// v36: the part of the detail that runs across the local edge; along it there is only noise. A flat place mixes both.
inline float v3across(float m,float l,float r,float u,float d){
    float gx=squaref(r-l)+squaref(m-.5f*(l+r)),gy=squaref(d-u)+squaref(m-.5f*(u+d)),t=(gx+1.e-7f)/(gx+gy+2.e-7f);
    return t*(m-.5f*(l+r))+(1.f-t)*(m-.5f*(u+d));
}
inline float v3Y(device const StoredRGB *a,int w,int h,int x,int y){
    return max(0.f,lum709(loadRGB(a[edge(y,h)*w+edge(x,w)])));
}
kernel void v3Seed(device const StoredRGB* a B(0),constant Params& p B(1),device half4* dst B(2),uint2 t GRID){
    if(p.rows==0)return;
    int x=t.x,y=t.y+p.top;
#ifdef __METAL_VERSION__
    threadgroup float tile[100];
    int u=x%8,v=int(t.y)%8;
    for(int k=v*8+u;k<100;k+=64)tile[k]=v3Y(a,p.w,p.h,x-u+k%10-1,y-v+k/10-1);
    threadgroup_barrier(mem_flags::mem_threadgroup);
    int i=11+10*v+u;
    float m=tile[i],l=tile[i-1],r=tile[i+1],o=tile[i-10],d=tile[i+10],c=abs(m-.25f*(l+r+o+d));
#else
    float m=v3Y(a,p.w,p.h,x,y);
    float l=v3Y(a,p.w,p.h,x-1,y),r=v3Y(a,p.w,p.h,x+1,y),o=v3Y(a,p.w,p.h,x,y-1),d=v3Y(a,p.w,p.h,x,y+1),c=abs(m-.25f*(l+r+o+d));
#endif
    if(x>=p.w||y>=p.h||int(t.y)>=p.rows)return;
    half4 z=v3weightsLow(loadRGB(a[y*p.w+x]),m,c,v3low(p));
    // The three weights add up to one: the third makes room for the signed detail.
    if(p.hdr==2)z.z=Storage(v3across(m,l,r,o,d));
    dst[y*p.w+x]=z;
}
inline V3Node v3leaf(RGB q,half4 w){
    float l=max(0.f,lum709(q));
    return {v3exp(l),v3vec(w.x,w.y,w.z,l),v3vec(q.r-l,q.b-l,0,0)};
}
inline V3Node v3leafOf(RGB q,half4 w,constant Params& p){
    float l=max(0.f,lum709(q));
    return {v3expo(l,v3low(p)),v3vec(w.x,w.y,p.hdr==2?max(0.f,1.f-float(w.x)-float(w.y)):float(w.z),l),v3vec(q.r-l,q.b-l,0,0)};
}
inline half4 v3add(half4 a,half4 b,float k){
#ifdef __METAL_VERSION__
    return a+b*Storage(k);
#else
    return v3vec(a.x+b.x*k,a.y+b.y*k,a.z+b.z*k,a.w+b.w*k);
#endif
}
kernel void v3Down(device const StoredRGB* a B(0),constant Params& p B(1),device const half4* wt B(2),
 device const V3Node* prev B(3),device V3Node* out B(4),uint2 t GRID){
    int x=t.x,y=t.y+p.top,dw=(p.w+1)/2;
    if(x>=dw||y>=(p.h+1)/2||int(t.y)>=p.rows)return;
    V3Node n={};
    for(int j=-1;j<=1;j++)for(int i=-1;i<=1;i++){
        int k=edge(2*y+j,p.h)*p.w+edge(2*x+i,p.w);
        V3Node z; if(p.level==0)z=v3leafOf(loadRGB(a[k]),wt[k],p);else z=prev[k];
        float s=(i?.25f:.5f)*(j?.25f:.5f);
        n.e=v3add(n.e,z.e,s);n.w=v3add(n.w,z.w,s);n.c=v3add(n.c,z.c,s);
    }
    out[y*dw+x]=n;
}
inline half4 v3mix(half4 a,half4 b,float t){
    return v3vec(lerpf(a.x,b.x,t),lerpf(a.y,b.y,t),lerpf(a.z,b.z,t),lerpf(a.w,b.w,t));
}
inline V3Node v3mixN(V3Node a,V3Node b,float t){
    return {v3mix(a.e,b.e,t),v3mix(a.w,b.w,t),v3mix(a.c,b.c,t)};
}
inline V3Node v3parent(device const V3Node *a,int w,int h,int x,int y){
    int n=(w+1)/2,i=x/2,j=y/2,r=min(i+1,n-1),d=min(j+1,(h-1)/2);
    float u=(x&1)*.5f,v=(y&1)*.5f;
    return v3mixN(v3mixN(a[j*n+i],a[j*n+r],u),v3mixN(a[d*n+i],a[d*n+r],u),v);
}
inline float v3lap(V3Node z,V3Node b){
    return b.e.w+(z.e.x-b.e.x)*z.w.x+(z.e.y-b.e.y)*z.w.y+(z.e.z-b.e.z)*z.w.z;
}
inline float v3sigma(float y,constant Params& p){
    return (sqrt(p.readVar+p.shot*max(y,0.f)*959.f/p.exposure)+.4f)*p.exposure/959.f;
}
inline V3Node v3recon(V3Node z,V3Node b,constant Params& p){
    float l=z.w.w,delta=l-b.w.w,s=v3sigma(l,p);
    float smooth=sat((.26f-l)/.23f)/(1.f+squaref(delta/(.015f+4.f*s)));
    float k=smooth*(p.level==0?.78f:.96f);
    float dc=abs(float(z.c.x)-b.c.x)+abs(float(z.c.y)-b.c.y);
    k*=1.f-.88f*sat((dc-.035f-6*s)*9.f);
    float shrink=p.level==0?.12f:.34f;
    float denoise=shrink*smooth*delta/(1.f+squaref(delta/(2.f*s)));
    float y=v3lap(z,b)-denoise;
    if(p.hdr==2 && p.level>0){
        // Shrink only noise-consistent shadow detail. Protect steps across
        // pyramid scales and leave unity exposure unchanged.
        // v36: every level averages four of the one below, so its noise is about half (and correctRaw took the finest already). With one threshold for all of them the coarse levels took
        // real shading for noise and a bright thing in the dark got a glow some 40 px wide.
        float n=max(.0001f,s/float(2<<p.level)),flat=sat((.16f-l)*10.f)/(1.f+squaref(delta/n));
        float iso=v3iso(p),blend=flat*max(sat((p.exposure-1.f)*1.2f),iso);
        y=lerpf(y,float(b.e.w),.94f*blend);
        // The plain brightness calms down the same way from the top on: the last step leans on it.
        z.w.w=Storage(lerpf(l,b.w.w,.94f*flat*max(sat((p.exposure-1.f)*1.2f),.4f*iso)));
        // Colour is judged on its own: blotches of the size of this level go wherever colour does not change more than its noise, up to the
        // mid tones and whatever the brightness does there. Brightness keeps the rule above.
        float still=iso*sat((.60f-l)*3.f)*sat(1.6f-dc/(3.f*n+.0006f+.1f*l));
        k=max(lerpf(k,1.f,blend),.97f*still);
    }
    z.e.w=Storage(y);
    z.c.z=Storage(lerpf(z.c.x,b.c.z,k));
    z.c.w=Storage(lerpf(z.c.y,b.c.w,k));
    return z;
}
kernel void v3Up(device V3Node *z B(0),constant Params& p B(1),device const V3Node *parent B(2),uint2 t GRID){
    int x=t.x,y=t.y+p.top,k=y*p.w+x;
    if(x>=p.w||y>=p.h||int(t.y)>=p.rows)return;
    V3Node a=z[k];
    if(p.level==4){
        V3Node zero={};
        a.e.w=Storage(v3lap(a,zero));a.c.z=a.c.x;a.c.w=a.c.y;
    }else{
        V3Node b=v3parent(parent,p.w,p.h,x,y);
        // Extra 16 px of support fits inside the 96-row band halo. Read
        // only the complete parent, never neighbours of this in-place pass.
        if(p.level==3 && p.hdr==2 && p.exposure>2.f && b.w.w<.15f){
            int w=(p.w+1)/2,h=(p.h+1)/2;
            float avg=0.f,den=0.f;
            for(int j=-1;j<=1;++j)for(int i=-1;i<=1;++i){
                V3Node v=parent[edge(y/2+j,h)*w+edge(x/2+i,w)];
                float wt=1.f/(1.f+squaref((float(v.w.w)-b.w.w)*600.f));
                avg+=wt*v.e.w;den+=wt;
            }
            b.e.w=Storage(lerpf(b.e.w,avg/max(.001f,den),sat((p.exposure-2.f)*.5f)));
        }
        a=v3recon(a,b,p);
    }
    z[k]=a;
}
inline RGB v3mixRGB(RGB a,RGB b,float t){
    return {lerpf(a.r,b.r,t),lerpf(a.g,b.g,t),lerpf(a.b,b.b,t)};
}
inline RGB v3lookup(device const StoredRGB* lut,RGB q){
    float x=sat(q.r)*16,y=sat(q.g)*16,z=sat(q.b)*16;
    int i=min(15,int(x)),j=min(15,int(y)),l=min(15,int(z)),k=i+17*j+289*l;
    RGB line[4];
    for(int m=0;m<4;m++){
        int t=k+17*(m&1)+289*(m>>1);
        line[m]=v3mixRGB(loadRGB(lut[t]),loadRGB(lut[t+1]),x-i);
    }
    return v3mixRGB(v3mixRGB(line[0],line[1],y-j),v3mixRGB(line[2],line[3],y-j),z-l);
}
inline float v3cac(float u,float v,float c,float y){
    return 1.f-.88f*sat((min(u,v)-.018f)*18.f)*sat(c*16.f)*sat((y-.11f)*5.f);
}
inline RGB v3finishOf(V3Node z,V3Node b,float c,float across,constant Params& p){
    V3Node a=v3recon(z,b,p);
    float l=z.w.w,s=v3sigma(l,p),d=l-b.w.w;
    float u=a.c.z,v=a.c.w;
    float skin=sat((u-.01f)*20.f)*sat((-v-.005f)*22.f)*sat((.36f-u+v)*12.f);
    float clear=.12f*(1.f-.85f*skin)*sat((abs(d)-2*s)*64.f)*sat((l-.035f)*10.f);
    // Project the reconstruction onto the local monotone range at hard steps and on flat fields.
    V3Node zero={};float base=v3lap(z,zero);
    float guard=sat(c*80.f)*sat(1.f-c*6.f)*sat(1.f-abs(d)*6.f);
    float yy=base+guard*clamp(float(a.e.w)-base+clear*d,-.025f,.025f);
    // Quiet, low-contrast luma: relax towards the local Gaussian only within the measured noise floor.
    float quiet=sat((.15f-l)/.12f)/(1.f+squaref(d/(2.5f*s))+squaref(c/(2.5f*s)));
    yy-=.48f*quiet*d*sat(1.f-abs(d)/(8.f*s))*sat(1.f-c/(8.f*s));
    float gain=v3cac(u,v,c,l)*sat(l/(l+2*s+.004f))*(1.f-sat((l-.68f)/.34f));
    gain*=min(2.f,yy/max(l,.001f));
    if(p.hdr==2){
        // v36. raw: how near this is to the end of the sensor's scale, whatever exposure put on top.
        float raw=l/max(1.f,p.exposure),iso=v3iso(p);
        // Fine detail across edges only, above the noise and not at hard steps, where it would draw a halo.
        float fine=max(0.f,abs(across)-1.2f*s);fine*=sat(fine*60.f)*sat(1.f-abs(across)*18.f);
        yy+=(across<0.f?-1.f:1.f)*min(.018f,.34f*fine)*(1.f-.75f*skin)*(1.f-iso)*sat((l-.02f)*12.f)*sat((.95f-raw)*5.f);
        // Only quiet shadows at elevated exposure or noise: retain high-frequency edges.
        float den=max(sat((p.exposure-1.f)*.75f),iso)*quiet*sat(1.f-c/(4.f*s));
        // Towards what the same curve makes of the calmer brightness one level up. That level's own result carries the glow of whatever is bright nearby.
        V3Node calm=b;calm.e=v3expo(b.w.w,v3low(p));
        yy=lerpf(yy,v3lap(calm,zero),.82f*den);
        // The end of the scale becomes white instead of the grey the fusion leaves it at: .26 short of .92 with nothing held back, less with.
        float white=sat((raw-.5f)/.47f);white*=white*(3.f-2.f*white);
        yy+=.26f*white/(max(1.f,p.exposure)*sqrt(max(1.f,p.exposure)));
        // Where a channel has clipped its ratio to the others is lost: what is nearly neutral there becomes neutral, along the way and not at once.
        // A strong colour is one the sensor still saw: it only gives way to the shoulder. No extra colour for skin: beige walls got it too.
        float vivid=max(abs(u),max(abs(v),abs(.2126f*u+.0722f*v)/.7152f))/max(l,.05f);
        float gone=sat((raw-.62f)/.30f);gone*=gone*(3.f-2.f*gone);
        float shoulder=max(0.f,raw-.58f);
        gain=v3cac(u,v,c,l)*sat(l/(l+2*s+.004f))*(1.f-gone*sat(1.5f-5.f*vivid))*
             min(2.f,yy/max(l,.001f))/(1.f+2.8f*shoulder*shoulder);
        float green=-(.2126f*u+.0722f*v)/.7152f;
        float head=max(.001f,max(green,max(u,v)));
        float foot=max(.001f,-min(green,min(u,v)));
        gain=max(0.f,min(gain,min((1.f-yy)/head,yy/foot)));
    }
    u*=gain;v*=gain;
    return {oetf(yy+u),oetf(yy-(.2126f*u+.0722f*v)/.7152f),oetf(yy+v)};
}
inline RGB v3finish(V3Node z,V3Node b,float c,constant Params& p){return v3finishOf(z,b,c,0.f,p);}
kernel void v3Finish(device StoredRGB* a B(0),constant Params& p B(1),device const half4* wt B(2),
 device const V3Node *parent B(3),device const StoredRGB* lut B(4),uint2 t GRID){
    int x=t.x,y=t.y+p.top,k=y*p.w+x;
    if(x>=p.w||y>=p.h||int(t.y)>=p.rows)return;
    RGB q=v3finishOf(v3leafOf(loadRGB(a[k]),wt[k],p),v3parent(parent,p.w,p.h,x,y),wt[k].w,wt[k].z,p);
    a[k]=storeRGB(v3lookup(lut,q));
}
inline float v3coord(device const float *mesh,float x,float y){
    int i=int(x),j=int(y),k=j*67+i;
    return lerpf(lerpf(mesh[k],mesh[k+1],x-i),lerpf(mesh[k+67],mesh[k+68],x-i),y-j);
}
kernel void v3Warp(device const StoredRGB *a B(0),constant Params& p B(1),device const float* mesh B(2),
 device StoredRGB *out B(3),uint2 t GRID){
    int x=t.x,y=t.y+p.top;
    if(x>=p.w||y>=p.h||int(t.y)>=p.rows)return;
    float u=1.f+64.f*(x+.5f)/p.w,v=1.f+48.f*(y+.5f)/p.h;
    float fx=clamp((.5f+v3coord(mesh,u,v)/4032.f)*p.w-.5f,0.f,float(p.w-1));
    float fy=clamp((.5f+v3coord(mesh+3417,u,v)/3024.f)*p.h-.5f,0.f,float(p.h-1));
    int i=min(p.w-2,int(fx)),j=min(p.h-2,int(fy)),k=j*p.w+i;
    out[y*p.w+x]=storeRGB(v3mixRGB(v3mixRGB(loadRGB(a[k]),loadRGB(a[k+1]),fx-i),
      v3mixRGB(loadRGB(a[k+p.w]),loadRGB(a[k+p.w+1]),fx-i),fy-j));
}
#ifdef __METAL_VERSION__
struct V3Window {int left,top;};
#endif
inline float v3Support(int x,int y,int w,int h,V3Window roi){
    int d=min(min(x,w-1-x)-roi.left,min(y,h-1-y)-roi.top);
    return sat((d+24.f)/24.f);
}
// Reverse match in frame coordinates. Flow is measured on the half-size CFA cell grid.
inline float v3cost(device const float *a,int w,int h,int f,int r,int x,int y,int i,int j){
    float s=0;
    for(int v=0;v<8;v+=2)for(int u=0;u<8;u+=2){
        float d=a[(h*f+edge(y+v,h))*w+edge(x+u,w)]-a[(h*r+edge(y+v+j,h))*w+edge(x+u+i,w)];
        s+=abs(d);
    }
    return s/16.f;
}
inline float v3gate(float fb,float err,float noise){
    return sat((1.15f-fb)*2.f)*sat((9.f+4.f*noise-err)/(5.f+2.f*noise));
}
kernel void v3Back(device const float* gray B(0),constant Params& p B(1),device const int* ref B(2),
 device const Flow* flow B(3),device float* gate B(4),device const V3Window* roi B(5),uint2 t GRID){
    int w=p.w/2,h=p.h/2,bw=(w+7)/8,bh=(h+7)/8;
    int u=t.x,v=t.y+p.top,k=v*bw+u,f=v/bh;
    if(u>=bw||int(t.y)>=p.rows||f>=p.count)return;
    int r=ref[0];if(r==f){gate[k]=1;return;}
    // A block wholly beyond the feather needs no backward search.
    int bx=u*16,by=(v%bh)*16;
    if(bx+15<roi->left-24||by+15<roi->top-24||bx>=p.w-roi->left+24||by>=p.h-roi->top+24){
        gate[k]=0;return;
    }
    Flow m=flow[k];int ix=int(floor(m.x+.5f)),iy=int(floor(m.y+.5f));
    int x=u*8+ix,y=(v%bh)*8+iy;
    float err=v3cost(gray,w,h,f,r,x,y,-ix,-iy),best=err;
    int dx=-ix,dy=-iy;
    for(int j=-1;j<=1;j++)for(int i=-1;i<=1;i++){
        float e=v3cost(gray,w,h,f,r,x,y,i-ix,j-iy);
        if(e<best){best=e;dx=i-ix;dy=j-iy;}
    }
    gate[k]=v3gate(sqrt(squaref(m.x+dx)+squaref(m.y+dy)),err,sqrt(p.readVar));
}
inline float v3raw(device const uchar* a,constant Params& p,int x,int y,int f){
    x=mirror(x,p.w);y=mirror(y,p.h);
    return rawDN(a,p,x,y+f*p.h);
}
inline float v3hot(device const uchar* a,constant Params& p,int x,int y,int f,float v){
    if(v<p.black+max(12.f,4.f*sqrt(p.readVar)))return v;
    float peak=0,sum=0;
    float floorLimit=max(16.f,5.f*sqrt(p.readVar));
    for(int j=-2;j<=2;j+=2)for(int i=-2;i<=2;i+=2)if(i||j){
        float s=v3raw(a,p,x+i,y+j,f);if(s>=v-floorLimit)return v;
        peak=max(peak,s);sum+=s;
    }
    return v>peak+max(16.f,5.f*sqrt(noiseVar(peak,p)))?sum*.125f:v;
}
inline float v3shade(device const float* grid,constant Params& p,int x,int y,int c){
    return shade(grid,p,x,y,c);
}
// Inverse gather of irregular samples, not a warp of already demosaiced frames.
// The native full-frame lattice preserves the crop contract with CMCapture.
kernel void v3SR(device const uchar* a B(0),constant Params& p B(1),device const int* ref B(2),
 device const Flow* flow B(3),device const float* gate B(4),device const float* grid B(5),
 device const White* wb B(6),device StoredRGB* out B(7),device const V3Window* roi B(8),uint2 t GRID){
    int x=t.x,y=t.y+p.top;
    if(x>=p.w||y>=p.h||int(t.y)>=p.rows)return;
    int bw=(p.w+15)/16,bh=(p.h+15)/16,r=ref[0],block=y/16*bw+x/16;
    float red=0,green=0,blue=0,rw=0,gw=0,bwgt=0;
    float support=v3Support(x,y,p.w,p.h,*roi);
    int first=support>0.f?0:r,last=support>0.f?p.count:r+1;
    for(int f=first;f<last;f++){
        int k=f*bw*bh+block;
        float conf=f==r?1.f:gate[k]*support;if(conf<=0)continue;
        Flow m=flow[k];float u=x+2*m.x,v=y+2*m.y;
        if(u<0||v<0||u>p.w-1||v>p.h-1)continue;
        for(int j=-1;j<=2;j++)for(int i=-1;i<=2;i++){
            int xx=int(u)+i,yy=int(v)+j;
            float d=squaref(u-xx)+squaref(v-yy);
            if(d>3.85f)continue;
            float w=conf/squaref(1.f+1.75f*d);
            float value=v3raw(a,p,xx,yy,f);
            if(f==r||value>p.black+32.f)value=v3hot(a,p,xx,yy,f,value);
            int c=(xx&1)+2*(yy&1);
            if(c==0){red+=value*w;rw+=w;}
            else if(c==3){blue+=value*w;bwgt+=w;}
            else {green+=value*w;gw+=w;}
        }
    }
    float rr=max(0.f,red/max(rw,.001f)-64.f)*v3shade(grid,p,x,y,0)/959.f;
    float gg=max(0.f,green/max(gw,.001f)-64.f)*v3shade(grid,p,x,y,1)/959.f;
    float bb=max(0.f,blue/max(bwgt,.001f)-64.f)*v3shade(grid,p,x,y,3)/959.f;
    float clip=sat((gg-.86f)/.12f);
    rr=lerpf(rr*wb->r,min(gg,rr*wb->r),clip);bb=lerpf(bb*wb->b,min(gg,bb*wb->b),clip);
    if(p.hdr==3){float q=v3level(rr,gg,bb,clip);rr=lerpf(rr,gg,q);bb=lerpf(bb,gg,q);}
    RGB z={rr*p.exposure,gg*p.exposure,bb*p.exposure};
    out[y*p.w+x]=storeRGB(colorRGB(z,p));
}
// The two green phases have twice the spatial sampling density. Reconstruct low-frequency
// colour differences across the kernel support; constrain detail to the local green range.
kernel void v3Guide(device const StoredRGB *a B(0),constant Params& p B(1),device StoredRGB *out B(2),uint2 t GRID){
    int x=t.x,y=t.y+p.top;
    if(x>=p.w||y>=p.h||int(t.y)>=p.rows)return;
    RGB mid=loadRGB(a[y*p.w+x]);
    float low=mid.g,high=low,u=0,v=0,mu=0,sw=0,spread=0;
    for(int j=-2;j<=2;j++)for(int i=-2;i<=2;i++){
        RGB b=loadRGB(a[edge(y+j,p.h)*p.w+edge(x+i,p.w)]);
        float k=float((3-abs(i))*(3-abs(j)));
        spread+=k*(abs(b.r-b.g)+abs(b.b-b.g));
        u+=k*(b.r-b.g);v+=k*(b.b-b.g);sw+=k;
        if(abs(i)+abs(j)==1){
            low=min(low,b.g);high=max(high,b.g);
            mu+=.25f*b.g;
        }
    }
    u/=sw;v/=sw;
    float s=v3sigma(mid.g,p);
    float detail=sat((high-low-3.f*s)*10.f);
    float g=clamp(mid.g+.72f*detail*(mid.g-mu),low,high);
    float keep=sat((max(abs(u),abs(v))-.028f)*7.f);
    float chroma=(.10f+.62f*keep)*(1.f-.6f*detail);
    u=lerpf(u,mid.r-mid.g,chroma);v=lerpf(v,mid.b-mid.g,chroma);
    // Opposite signed colour fringes across a fine achromatic edge cancel locally.
    float consistent=sat((abs(u)+abs(v))/(spread/sw+.001f));
    float chromaTrust=1.f-detail*sat((.94f-consistent)*1.5f);
    out[y*p.w+x]=storeRGB({g+u*chromaTrust,g,g+v*chromaTrust});
}
#ifndef __METAL_VERSION__
#undef device
#undef constant
#undef kernel
#endif

kernel void v3Raw(device const uchar* src B(0),constant Params& p B(1),
 device const White* wb B(2),device const float* grid B(3),device const float* fused B(4),
 device Storage* plane B(5),uint2 t GRID){
 if(int(t.y)>=p.rows)return; t.y+=p.top;
 int x=t.x,y=t.y;if(x>=p.w||y>=p.h)return;
 float v=sampleDN(src,fused,p,x,y);
 float a=sampleDN(src,fused,p,x-2,y),b=sampleDN(src,fused,p,x+2,y);
 float c=sampleDN(src,fused,p,x,y-2),d=sampleDN(src,fused,p,x,y+2);
 float low=min(min(a,b),min(c,d)),high=max(max(a,b),max(c,d));
 float mid=.5f*(a+b+c+d-low-high);
 float sig=lerpf(wb->sigmaDark,wb->sigmaMid,sat((mid-wb->black-20.f)/90.f));
 float limit=max(8.f,5.f*sig);
 if(p.hdr){
  // c36: a merge keeps what differs from the other five pictures, noise spikes too. Little noise is left, so they show; the diagonals protect thin lines.
  float e=sampleDN(src,fused,p,x-2,y-2),f=sampleDN(src,fused,p,x+2,y-2),g=sampleDN(src,fused,p,x-2,y+2),h=sampleDN(src,fused,p,x+2,y+2);
  low=min(low,min(min(e,f),min(g,h)));high=max(high,max(max(e,f),max(g,h)));
  limit=max(2.5f,4.f*sig);
 }
 if(v>high+limit||v<low-limit)v=mid;
 int pos=((x&1)+2*(y&1))^p.phase;
 // Same-phase local Wiener estimator before black clipping and LSC.
 // Use signed DN so negative excursions do not become a positive colour pedestal.
 float mu=v,energy=v*v;
 if(p.nr>0.f&&sig>0.f){
  float rows=0,cols=0,rowCenter=0,colSum[7]={0,0,0,0,0,0,0};
  mu=0;energy=0;
  for(int j=-3;j<=3;j++){
   float line=0;
   for(int i=-3;i<=3;i++){
    float q=(i==0&&j==0)?v:sampleDN(src,fused,p,x+2*i,y+2*j);
    line+=q;colSum[i+3]+=q;energy+=q*q;
   }
   mu+=line;rows+=line*line;
   if(j==0)rowCenter=line/7.f;
  }
  for(int i=0;i<7;i++)cols+=colSum[i]*colSum[i];
  mu/=49.f;
  float variance=max(0.f,energy/49.f-mu*mu);
  sig=lerpf(wb->sigmaDark,wb->sigmaMid,sat((mu-wb->black-20.f)/90.f));
  float nv=max(.01f,sig*sig);
  float detail=sat((variance-1.40f*nv)/(variance+.35f*nv));
  float local=.2f*(a+b+c+d+v);
  float edgeValue=lerpf(local,v,detail*detail);
  // A coherent line keeps its centre-sample contrast along the quiet axis.
  float rowVar=max(0.f,rows/343.f-mu*mu),colVar=max(0.f,cols/343.f-mu*mu);
  float axis=sat((abs(rowVar-colVar)-.42f*nv)/(.72f*nv+min(rowVar,colVar)*2.f));
  float along=rowVar>colVar?rowCenter:colSum[3]/7.f;
  float filtered=lerpf(lerpf(mu,edgeValue,detail),along,axis*.82f);
  if(pos==1||pos==2)filtered+=(1.f-detail)*evenGreen(src,fused,p,x,y,mu,sig);
  v=lerpf(v,filtered,p.nr);
 }
 float lens=shade(grid,p,x,y,pos);
 float snr=max(0.f,mu-wb->black)/max(sig,.25f);
 float trust=snr/(snr+1.15f);
 float gain=lerpf(1.f,lens,.60f+.40f*trust);
 plane[y*p.w+x]=max(0.f,v-wb->black)*gain/(1023.f-wb->black);
}
kernel void v3RGB(device const Storage* a B(0),constant Params& p B(1),
 device const White* wb B(2),device StoredRGB* rgb B(3),uint2 t GRID){
 if(int(t.y)>=p.rows)return; t.y+=p.top;
 int x=t.x,y=t.y;if(x>=p.w||y>=p.h)return;
 RGB z=interpolate5(a,p,x,y,true);
 // c38: green clips first, red and blue then go on to grow by the white balance: a blown patch turned pink. Near the clip they stop at green.
 float full=sat((z.g-.86f)/.12f);
 z.r*=wb->r*p.exposure;z.g*=wb->g*p.exposure;z.b*=wb->b*p.exposure;
 z.r=lerpf(z.r,min(z.r,z.g),full);z.b=lerpf(z.b,min(z.b,z.g),full);
 if(p.hdr==3){float q=v3level(z.r,z.g,z.b,full);z.r=lerpf(z.r,z.g,q);z.b=lerpf(z.b,z.g,q);}
 rgb[y*p.w+x]=storeRGB(colorRGB(z,p));
}
kernel void v3Pack(device const StoredRGB* a B(0),constant Params& p B(1),device uint* yy B(2),device uint* uv B(3),uint2 t GRID){
 if(int(t.y)>=p.rows)return; t.y+=p.top;
 int x=4*t.x,y=2*t.y;if(x>=p.w||y>=p.h)return;
 uint line[2]={0,0},chroma=0;
 float kg=1.f-p.kr-p.kb,s=p.full?63.75f:56.f;
 for(int n=0;n<2;n++){
  float cb=0,cr=0;
  for(int i=0;i<4;i++){
   int u=2*n+(i&1),v=i>>1;
   RGB q=loadRGB(a[(y+v)*p.w+x+u]);float l=p.kr*q.r+kg*q.g+p.kb*q.b;
   line[v]|=uint(byteCode(p.full?255*l:16+219*l))<<(8*u);
   cb+=(q.b-l)/(2.f-2.f*p.kb);cr+=(q.r-l)/(2.f-2.f*p.kr);
  }
  chroma|=(uint(byteCode(128+s*cb))|uint(byteCode(128+s*cr))<<8)<<(16*n);
 }
 yy[(y*p.ys+x)/4]=line[0];yy[((y+1)*p.ys+x)/4]=line[1];uv[(y/2*p.uvs+x)/4]=chroma;
}
kernel void v3Basic(device const StoredRGB* a B(0),constant Params& p B(1),device uint* yy B(2),device uint* uv B(3),uint2 t GRID){
 if(int(t.y)>=p.rows)return; t.y+=p.top;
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
kernel void v3Fit(device const uchar* yy B(0),constant Params& p B(1),device const uchar* uv B(2),device const uint* at B(3),
 device uint* outY B(4),device uint* outUV B(5),uint2 t GRID){
 if(int(t.y)>=p.rows)return; t.y+=p.top; Fit f={p.fw,p.fh,p.w,p.ys};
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

)MSL";
