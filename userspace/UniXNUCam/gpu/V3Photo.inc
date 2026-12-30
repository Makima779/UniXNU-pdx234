// One stamped command buffer per stripe. The wall deadline also covers queue contention.
// Code 6 declines an over-budget shot without marking a healthy device as broken.
static int v3Run(id<MTLCommandQueue> queue,Pipes *ps,NSString *name,Params p,NSArray<Buf> *buffers,
                 int width,int height,Buf mark,int &serial,double &gpu,double &longest,uint64_t deadline,V3Strip *pace=nullptr){
    const BOOL team=[name isEqualToString:@"mergeCooperative"];
    V3Strip fresh=v3Limit([name isEqualToString:@"v3SR"],
        [name isEqualToString:@"align8"]||[name isEqualToString:@"v3Back"],team,[name isEqualToString:@"sharpness"]);
    if(pace&&!pace->cap)*pace=fresh;
    V3Strip &limit=pace?*pace:fresh;           // the next band starts at the pace this one found
    for(p.top=0;p.top<height;p.top+=p.rows) @autoreleasepool {
        if(now_us()>=deadline)return 6;
        p.rows=limit.take(height-p.top);
        id<MTLCommandBuffer> cb=[queue commandBuffer];
        const double before=gpu;
        const uint64_t start=now_us();
        if(!put(cb,ps,name,&p,sizeof p,buffers,width,p.rows))return 3;
        Buf written=([name isEqualToString:@"v3Up"]||[name isEqualToString:@"v3Finish"])?buffers.firstObject:
                    [name isEqualToString:@"v3Back"]?buffers[3]:[name isEqualToString:@"v3SR"]?buffers[6]:buffers.lastObject;
        int rc=step(cb,ps,p,written,mark,&serial,kBurstWait,&gpu);
        if(rc)return rc;
        const double ms=gpu>before?gpu-before:double(now_us()-start)/1000.;
        longest=std::max(longest,ms);
        if(!limit.advance(p.rows,ms))return 5;
    }
    return 0;
}

- (BOOL)_photo:(Params)p frame:(const PdxGpuPicture &)n white:(White)w raw:(Buf __strong *)source
         fused:(BOOL)fused sr:(Buf)sr photo:(Pipes *)ps into:(const PdxGpuOut *)o {
    if(!ps||!validParams(p)||!v3ValidOutput(o))return NO;
    const bool basic=!ps[@"v3Finish"];
    if(basic&&(sr||fused))return NO;
    const uint64_t start=now_us();
    const NSUInteger pixels=NSUInteger(p.w)*p.h;
    const auto photoPlan=v3Budget(p.w,p.h,p.stride,1,false,o->width,o->height,int(kSlots));
    if(photoPlan.peak>=kV3PeakMB*1048576||(!sr&&!v3Need("raw stage",v3Page(6*pixels)+v3Page(2*pixels))))return NO;
    float mesh[884];
    v3Calibrate(p,n.lens,w,mesh);
    auto alloc=[&](NSUInteger size){return [_gpu newBufferWithLength:size options:MTLResourceStorageModePrivate];};
    auto upload=[&](const void *data,NSUInteger size){return [_gpu newBufferWithBytes:data length:size options:MTLResourceStorageModeShared];};
    Buf mark=[_gpu newBufferWithLength:4 options:MTLResourceStorageModeShared];
    Buf rgb=sr?:alloc(pixels*6);
    if(!mark||!rgb)return NO;
    int serial=0; uint32_t high=footprint_mb();
    *static_cast<int *>(mark.contents)=0;
    double gpu=0,longest=0;
    NSMutableDictionary<NSString *,NSNumber *> *times=[NSMutableDictionary new];
    auto execute=[&](NSString *name,Params q,NSArray<Buf> *buffers,int width,int height,V3Strip *pace=nullptr){
        const double before=gpu;
        int rc=v3Run(_slow,ps,name,q,buffers,width,height,mark,serial,gpu,longest,start+1000*kMergeLimit,pace);
        high=std::max(high,footprint_mb());
        times[name]=@(times[name].doubleValue+gpu-before);
        if(rc==6)os_log_error(gpu_log(),"isp3: photo deadline at %{public}@",name);
        if(rc&&rc!=6)[self _fail:"v3 dispatch" code:rc];
        return rc==0;
    };
    if(!sr) @autoreleasepool {
        Buf m=alloc(2*pixels),grid=upload(mesh,sizeof mesh),white=upload(&w,sizeof w);
        const Buf raw=*source;
        if(!m||!grid||!white||!raw)return NO;
        if(!execute(@"v3Raw",p,@[raw,white,grid,fused?raw:grid,m],p.w,p.h))return NO;
        Params q=p;if(n.modern)q.hdr=3;
        if(!execute(@"v3RGB",q,@[m,white,rgb],p.w,p.h))return NO;
    }
    *source=nil;        // c39: 48 MB of fused planes are not needed past this point
    const unsigned style=v3Style.load(std::memory_order_relaxed);
    if(!basic) @autoreleasepool {
    if(!v3Need("bands",v3BandBytes(p.w,p.h)))return NO;
    const NSUInteger row=NSUInteger(p.w)*6,most=NSUInteger(v3BandRows(p.h));
    Buf part=alloc(most*row),weights=alloc(most*p.w*8),strip[2]={alloc(kV3Pad*row),alloc(kV3Pad*row)},nodes[5]={};
    if(!part||!weights||!strip[0]||!strip[1])return NO;
    for(int i=1;i<5;i++)if(!(nodes[i]=alloc(NSUInteger((p.w+(1<<i)-1)>>i)*((most+(1u<<i)-1)>>i)*24)))return NO;
    Buf lut=[_gpu newBufferWithLength:4913*6 options:MTLResourceStorageModeShared];
    if(!lut)return NO;
    v3Lut(static_cast<StoredRGB *>(lut.contents),int(style));
    // A band is developed in its own copy: the rows its neighbour still needs stay raw in a strip.
    auto rows=[&](Buf from,int a,Buf to,int b,int count,id<MTLBlitCommandEncoder> e){
        if(count>0)[e copyFromBuffer:from sourceOffset:NSUInteger(a)*row toBuffer:to destinationOffset:NSUInteger(b)*row size:NSUInteger(count)*row];
    };
    auto blit=[&](Buf after,void (^fill)(id<MTLBlitCommandEncoder>)){
        id<MTLCommandBuffer> cb=[_slow commandBuffer];
        id<MTLBlitCommandEncoder> e=[cb blitCommandEncoder];
        if(!e||now_us()>=start+1000*kMergeLimit)return false;
        fill(e);[e endEncoding];
        const int rc=step(cb,ps,p,after,mark,&serial,kBurstWait,&gpu);
        if(rc)[self _fail:"v3 band copy" code:rc];
        return rc==0;
    };
    V3Strip pace[10]={};                        // Seed, Down 0-3, Up 1-4, Finish
    for(int y=0,k=0;y<p.h;y+=kV3Core,++k) @autoreleasepool {
        const V3Band b=v3Band(p.h,y);
        Buf above=strip[k&1],next=strip[~k&1],whole=rgb,band=part;
        if(!blit(band,^(id<MTLBlitCommandEncoder> e){
            rows(above,0,band,0,b.skip,e);
            rows(whole,b.y,band,b.skip,b.rows-b.skip,e);
            if(b.y+b.core<b.top+b.rows)rows(whole,b.y+b.core-kV3Pad,next,0,kV3Pad,e);
        }))return NO;
        Params level[5]={p};level[0].h=b.rows;level[0].level=0;
        if(n.modern){level[0].hdr=2;level[0].nr=sr?.5f:1.f;} // bands only, never used in RAW or video; 3: v3RGB and v3SR
        if(!execute(@"v3Seed",level[0],@[part,weights],p.w,b.rows,pace))return NO;
        for(int i=0;i<4;i++){
            Params q=level[i];q.level=i;
            level[i+1]=q;level[i+1].w=(q.w+1)/2;level[i+1].h=(q.h+1)/2;
            if(!execute(@"v3Down",q,@[part,weights,nodes[i]?:part,nodes[i+1]],level[i+1].w,level[i+1].h,pace+1+i))return NO;
        }
        for(int i=4;i>=1;--i){
            Params q=level[i];q.level=i;
            if(!execute(@"v3Up",q,@[nodes[i],i==4?nodes[i]:nodes[i+1]],q.w,q.h,pace+4+i))return NO;
        }
        if(!execute(@"v3Finish",level[0],@[part,weights,nodes[1],lut],p.w,b.rows,pace+9))return NO;
        if(!blit(whole,^(id<MTLBlitCommandEncoder> e){rows(band,b.skip,whole,b.y,b.core,e);}))return NO;
    }
    }
    if(!basic) @autoreleasepool {
    if(n.lens==1u && v3Ldc.load(std::memory_order_relaxed)){
        if(!v3Need("warp",v3Page(6*pixels)))return NO;
        Buf warp=upload(v3Wide,sizeof v3Wide),straight=alloc(6*pixels);
        if(!warp||!straight||!execute(@"v3Warp",p,@[rgb,warp,straight],p.w,p.h))return NO;
        rgb=straight;
    }
    }
    if(!v3Need("output",v3Page(pixels)+v3Page(pixels/2)+v3Out(o->width,o->height)))return NO;
    PdxGpuWork *work=[PdxGpuWork new];
    work->w=p.w;work->h=p.h;
    work->y=alloc(pixels);work->uv=alloc(pixels/2);
    if(!work->y||!work->uv||![work out:o of:_gpu flip:n.flip seen:p.w by:p.h])return NO;
    if(!execute(basic?@"v3Basic":@"v3Pack",p,@[rgb,work->y,work->uv],p.w/4,p.h/2))return NO;
    Params fit=p;fit.fw=o->width;fit.fh=o->height;fit.ys=int(work->out.pitch);
    if(!execute(@"v3Fit",fit,@[work->y,work->uv,work->out.table,work->out.outY,work->out.outUV],
                (fit.fw+3)/4,fit.fh/2))return NO;
    copy_out(o,work->out.outY,work->out.outUV,work->out.pitch);
    os_log_error(gpu_log(),"isp3: photo lens=%u hdr=%d sr=%d basic=%d style=%u strips=%d gpu=%d longest=%d wall=%llu ms sampledPeak=%u MiB",
                 n.lens,p.hdr,sr!=nil,basic,style,serial,int(gpu),int(longest),(now_us()-start)/1000u,high);
    const float mired=v3Mired(w);
    const int cn[]={185,213,270,330,357,385},ln[]={182,217,286,377};
    int c=0,l=0;while(c<4&&mired>cn[c+1])++c;while(l<2&&mired>ln[l+1])++l;
    os_log_error(gpu_log(),"isp3: light lens=%u wb=%d/%d mired=%d cct=%d K cc14=%d..%d lsc42=%d..%d sigma=%d/%d (x100) ms %{public}@",n.lens,
                 int(w.r*100),int(w.b*100),int(mired),int(1e6f/mired),cn[c],cn[c+1],ln[l],ln[l+1],int(w.sigmaDark*100),int(w.sigmaMid*100),v3Times(times));
    return YES;
}
