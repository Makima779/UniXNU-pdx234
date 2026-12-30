#include "Shared.h"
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
