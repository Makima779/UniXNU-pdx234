// Photo-only. Shared.h + Quad.metal precede this file. Same scalar paths in host tests.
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
