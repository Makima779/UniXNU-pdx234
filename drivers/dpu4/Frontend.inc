    // Only complete, bounded RGB snapshots are admitted. Never stuff a
    // partially updated or compressed request through legacy layer zero.
    PdxFrame pdxFrame{};
    const OriginalLegacySwapRequest *pdxHead=nullptr;
    // What the planes can fetch. Without these the compositor keeps every video
    // layer to itself ("dest rect too large"). A layer is split over two pipes of
    // 548 pixels, so 4096 source pixels stay inside one pipe's 2560 scaler line.
    // The scaler does 4:1 down; 2:1 is published until its bandwidth is measured.
    bool pdxLimits(){
        auto *src=OSDictionary::withCapacity(4),*scale=OSDictionary::withCapacity(4);
        auto put=[](OSDictionary *d,const char *key,uint64_t v){
            auto *n=OSNumber::withNumber(v,32);const bool ok=d && n && d->setObject(key,n);
            OSSafeReleaseNULL(n);return ok;
        };
        const bool ok=put(src,"MaxSrcBufferWidth",4096) && put(src,"MaxSrcBufferHeight",4096) &&
            put(src,"MaxSrcRectWidth",4096) && put(src,"MaxSrcRectTotal",0) &&
            put(scale,"RGBLayer_MinScaleFraction",2) && put(scale,"RGBLayer_MaxScale",4) &&
            put(scale,"YUVLayer_MinScaleFraction",2) && put(scale,"YUVLayer_MaxScale",4) &&
            setProperty("IOMFBMaxSrcPixels",src) && setProperty("IOMFBScalingLimits",scale);
        OSSafeReleaseNULL(src);OSSafeReleaseNULL(scale);
        return ok;
    }
    bool pdxPublish(unsigned stage){
        // The compositor reads the layer count and scaler limits once, when it starts, so they are the same in every
        // stage. With the engine off it still keeps every layer to itself until DPU_CA_LAYERS 1; a request
        // with more than one layer is refused below stage 2 (pdxDecode) and drawn by the GPU instead.
        auto *dict=OSDictionary::withCapacity(1);
        auto *num=OSNumber::withNumber(4ULL,32);
        const bool ok=dict && num && dict->setObject("MaxNumLayers",num) && setProperty("IOMFBNumLayers",dict);
        OSSafeReleaseNULL(num);OSSafeReleaseNULL(dict);
        if(!ok || !pdxLimits())return false;
        setProperty("IOMFBDisableFlip",kOSBooleanTrue);
        // Stage 3 (4 1) compresses the compositor's own drawables only. Stage 4
        // (4 2) also tells the system, whose layers may then arrive compressed.
        if(stage<4){
            removeProperty("IOMFBMaxCompressedSizeInBytes");
            removeProperty("IOMFBCompressionSupport");
        }else{
            setProperty("IOMFBMaxCompressedSizeInBytes",12ULL<<20,64);
            setProperty("IOMFBCompressionSupport",1ULL,32);
        }
        return true;
    }
    static bool pdxEmpty(const OriginalLegacySwapRequest *r){
        auto b=reinterpret_cast<const uint8_t*>(r);
        for(unsigned i=0;i<4;i++){
            OSObject *v=nullptr;memcpy(&v,b+kRequestSurfaces+i*sizeof(v),sizeof(v));
            if(v)return false;
        }
        return true;
    }
    // Two-plane 4:2:0, 8 bits, SDR. false: the reason is left in pdx4_video.
    static bool pdxVideo(OSObject *s,IOMemoryDescriptor *m,native_dpu::LayerDesc &l){
        auto &g=l.geom;
        // Chroma is 2x2. Shrink an odd crop by a pixel instead of losing the frame.
        g.sw+=g.sx&1;g.sh+=g.sy&1;g.sx&=~1u;g.sy&=~1u;g.sw&=~1u;g.sh&=~1u;
        if(l.format!=native_dpu::kFmtNv12Video && l.format!=native_dpu::kFmtNv12Full)return pdxNo(3,l);
        if(native_legacy_surface_planes(s)!=2)return pdxNo(4,l);
        // Additional aspect guard after packed rotation checks.
        const uint64_t a=uint64_t(g.sw)*g.dh,b=uint64_t(g.sh)*g.dw;
        if(!g.sw || !g.sh || a>b*3/2 || b>a*3/2)return pdxNo(5,l);
        native_dpu::VideoPlane p[2]{};
        for(unsigned i=0;i<2;i++)p[i]={native_legacy_surface_plane_offset(s,i),native_legacy_surface_plane_stride(s,i),
            native_legacy_surface_plane_width(s,i),native_legacy_surface_plane_height(s,i),
            native_legacy_surface_plane_element(s,i),native_legacy_surface_plane_size(s,i)};
        uint32_t seed=0;
        OSObject *tag=native_legacy_surface_copy_value(s,"YCbCrMatrix",&seed);
        if(!tag)tag=native_legacy_surface_copy_value(s,"CVImageBufferYCbCrMatrix",&seed);
        unsigned matrix=p[0].height<=576?601:709;
        if(tag){
            auto *t=OSDynamicCast(OSString,tag);
            matrix=!t?0:t->isEqualTo("ITU_R_601_4")?601:t->isEqualTo("ITU_R_709_2")?709:t->isEqualTo("ITU_R_2020")?2020:0;
            tag->release();
        }
        __atomic_fetch_add(&pdx4_color[!tag?1:matrix?0:2],1u,__ATOMIC_RELAXED);
        if(l.format==native_dpu::kFmtNv12Full)__atomic_fetch_add(&pdx4_color[3],1u,__ATOMIC_RELAXED);
        pdx4_video[2]=matrix+(tag?0:10000);
        if(!matrix)return pdxNo(8,l);
        if(OSObject *v=native_legacy_surface_copy_value(s,"TransferFunction",&seed)){
            auto *t=OSDynamicCast(OSString,v);
            const bool hdr=t && (t->isEqualTo("SMPTE_ST_2084_PQ") || t->isEqualTo("ITU_R_2100_HLG") || t->isEqualTo("Linear"));
            v->release();
            if(hdr)return pdxNo(6,l);
        }
        const uint64_t bytes=native_legacy_surface_allocation(s);
        if(bytes>m->getLength() || !native_dpu::validateVideo(l.format,g,p,bytes,matrix,l.video) ||
           l.video.bytes>(12u<<20))return pdxNo(7,l);
        l.mrEligible=false;l.stride=l.video.yPitch;
        ++pdx4_video[0];pdx4_video[1]=l.format;
        return true;
    }
    static bool pdxNo(unsigned why,const native_dpu::LayerDesc &l){
        ++pdx4_video[3];pdx4_video[4]=why;pdx4_video[5]=l.format;
        pdx4_video[6]=l.geom.sw<<16|(l.geom.sh&0xffff);pdx4_video[7]=l.geom.dw<<16|(l.geom.dh&0xffff);
        return false;
    }
    static bool pdxLayerSafe(const uint8_t *b,unsigned i){
        auto word=[b](unsigned x){uint32_t u;memcpy(&u,b+x,4);return u;};
        return !word(0x268+i*4) && word(0x214+i*4)<=1 &&
               !(word(0x258+i*4)&0x7fffffff) && !(b[0x235+i*9]&1);
    }
    // Refusals that leave nothing in pdx4_video: count, reason, two values.
    static bool pdxSkip(unsigned why,unsigned a=0,unsigned b=0){
        ++pdx4_skip[0];pdx4_skip[1]=why;pdx4_skip[2]=a;pdx4_skip[3]=b;return false;
    }
    // fresh: called from validateSwap. By the time an accepted request is kicked the family has set its
    // disable bits as well (up=1 done=1 on every frame), so masks and layer flags are judged only once.
    bool pdxDecode(const OriginalLegacySwapRequest *request,PdxFrame &f,bool fresh){
        auto b=reinterpret_cast<const uint8_t*>(request);
        auto word=[b](unsigned x){uint32_t u=0;memcpy(&u,b+x,4);return u;};
        const unsigned up=word(kRequestMasks),done=word(kRequestMasks+4);
        if(((up|done)&~0x8000000fu) || (done&~up) || word(kRequestDims)!=1096 ||
           word(kRequestDims+4)!=2560 || word(kRequestOptions) || word(kRequestOptions+4) || word(kRequestOptions+8))return pdxSkip(1,up,done);
        f.bg=word(kRequestMasks+8);
        for(unsigned i=0;i<4;i++){
            OSObject *s=nullptr;memcpy(&s,b+kRequestSurfaces+i*sizeof(s),sizeof(s));
            if(fresh && bool(s)!=bool((up & ~done)&(1u<<i)))return pdxSkip(2+i*16,up,done);
            if(!s)continue;
            if(fresh && !pdxLayerSafe(b,i))return pdxSkip(3+i*16,word(0x268+i*4)<<16|(word(0x214+i*4)&0xff)<<8|b[0x235+i*9],word(0x258+i*4));
            if(!(up&(1u<<i)) || !s->metaCast("IOSurface"))return pdxSkip(4+i*16,up,done);
            auto *m=native_legacy_surface_descriptor(s);
            if(!m || !m->metaCast("IOMemoryDescriptor"))return pdxSkip(5+i*16);
            auto &l=f.layers[f.count];
            l.active=l.mrEligible=true;l.format=native_legacy_surface_format(s);
            auto &g=l.geom;
            // XNU fortifies memcpy by member size: never copy four words through &g.sx.
            const unsigned ra=kRequestRect0+16*i,rb=kRequestRect1+16*i;
            g.sx=word(ra);g.sy=word(ra+4);g.sw=word(ra+8);g.sh=word(ra+12);
            g.dx=word(rb);g.dy=word(rb+4);g.dw=word(rb+8);g.dh=word(rb+12);
            const auto x=uint64_t(g.sx)+g.sw,y=uint64_t(g.sy)+g.sh;
            if(x>4096 || y>4096 || uint64_t(g.dw)*2<g.sw || uint64_t(g.dh)*2<g.sh)return pdxSkip(6+i*16,g.sw<<16|(g.sh&0xffff),g.dw<<16|(g.dh&0xffff));
            if(native_dpu::isVideoFormat(l.format)){
                if(!g.sw || !g.sh || !g.dw || !g.dh || x>native_legacy_surface_width(s) || y>native_legacy_surface_height(s) ||
                   uint64_t(g.dx)+g.dw>1096 || uint64_t(g.dy)+g.dh>2560)return pdxNo(2,l);
                if(!pdxVideo(s,m,l))return false;
                f.memory[f.count++]=m;continue;
            }
            const auto stride=native_legacy_surface_stride(s);
            const auto planes=native_legacy_surface_planes(s);
            if(!((l.format==0x42475241 && !planes) || (l.format==0x26424741 && planes<=1)) ||
               !stride || stride>65535 || (stride&3))return pdxNo(1,l);
            l.stride=unsigned(stride);
            if(!g.sw || !g.sh || !g.dw || !g.dh || x>native_legacy_surface_width(s) ||
               y>native_legacy_surface_height(s) || x*4>stride || y*stride>m->getLength() ||
               y*stride>native_legacy_surface_allocation(s) || y*stride>(12u<<20) ||
               uint64_t(g.dx)+g.dw>1096 || uint64_t(g.dy)+g.dh>2560)return pdxNo(2,l);
            f.memory[f.count++]=m;
        }
        if(!f.count || (pdx4_expected()<2 && f.count!=1))return pdxSkip(7,f.count,pdx4_expected());
        return pdx4_check_plan(&f) || pdxSkip(8,f.count,f.layers[0].format);
    }
    bool pdxLegacyAllowed(const OriginalLegacySwapRequest *request){
        OSObject *v[4]={};
        memcpy(v,reinterpret_cast<const uint8_t*>(request)+kRequestSurfaces,sizeof(v));
        if(v[1] || v[2] || v[3])return false;
        if(!v[0])return true;
        // C49 copies one RGB surface. It must never be handed a video plane.
        if(!pdxLayerSafe(reinterpret_cast<const uint8_t*>(request),0) || native_dpu::isVideoFormat(native_legacy_surface_format(v[0])))return false;
        auto b=reinterpret_cast<const uint8_t*>(request);
        const unsigned rects[]={kRequestRect0,kRequestRect1};
        for(unsigned r:rects){
            uint32_t g[4];memcpy(g,b+r,16);
            if(g[0] || g[1] || g[2]!=1096 || g[3]!=2560)return false;
        }
        return pdx4_legacy_safe(native_legacy_surface_descriptor(v[0]));
    }
    // Same checks as r127Restore(true) before its copy.
    void *pdxGop(){
        PE_Video video={};
        if(!bootMapping || PE_current_console(&video) || video.v_baseAddr!=bootMapping->getPhysicalAddress() ||
           video.v_width!=1096 || video.v_height!=2560 || video.v_rowBytes!=4384 ||
           bootMapping->getLength()<uint64_t(video.v_rowBytes)*video.v_height)return nullptr;
        return reinterpret_cast<void*>(bootMapping->getVirtualAddress());
    }
    const OriginalLegacySwapRequest *pdxWait=nullptr;
    uint64_t pdxWaitSince=0,pdxSettleSince=0;
    // R127's live frame goes to the boot frame buffer before that is shown.
    // A copy that keeps failing must not hold the queue: 50 ms, then without.
    bool pdxSettle(){
        const uint64_t now=nowUs();
        if(!pdxSettleSince)pdxSettleSince=now;
        const bool ok=r127Restore(now-pdxSettleSince<50000);
        if(ok)pdxSettleSince=0;
        return ok;
    }
    // true: the request is owned (waiting, sent or finished). false: C49 path.
    bool pdxDispatch(const OriginalLegacySwapRequest *request){
        if(ownerRetryTimer && !pdxHead && !pdx4_stage() && !pdxEmpty(request)){
            const bool must=!pdxLegacyAllowed(request);
            const unsigned due=pdx4_rearm(must,false);
            if(due){
                if(pdxWait!=request){pdxWait=request;pdxWaitSince=nowUs();}
                // Only a frame that C49 cannot show waits for DPU4, 2 s at most.
                if(due==1){
                    if(!pdxSettle()){ownerRetryTimer->setTimeoutMS(1);return true;}
                    pdx4_rearm(must,true);
                }
                if(must && !pdx4_stage() && nowUs()-pdxWaitSince<2000000){ownerRetryTimer->setTimeoutMS(4);return true;}
            }
        }
        if(ownerRetryTimer && (pdxHead || pdx4_stage()))return pdxKick(request);
        if(pdxLegacyAllowed(request))return false;
        if(!r127_display_fallback()){if(ownerRetryTimer)ownerRetryTimer->setTimeoutMS(1);return true;}
        native_legacy_transfer_observed(kIOReturnAborted,request,0);
        transferred=true;finishTransfer(request,true);return true;
    }
    bool pdxKick(const OriginalLegacySwapRequest *request){
        if(!pdxHead){
            if(!(pdxEmpty(request)?r127Restore(false):pdxSettle())){ownerRetryTimer->setTimeoutMS(1);return true;}
            if(pdxEmpty(request)){
                // Original validator checked black, dimensions and disabled masks.
                // Finish GOP + both TE and evict mappings before requesting sleep.
                if(!pdx4_blank()){ownerRetryTimer->setTimeoutUS(500);return true;}
                return false;
            }
            pdxFrame={};++pdx4_skip[4];
            if(!pdxDecode(request,pdxFrame,false)){
                if(!r127_display_fallback()){ownerRetryTimer->setTimeoutMS(1);return true;}
                if(pdxLegacyAllowed(request))return false;
                native_legacy_transfer_observed(kIOReturnAborted,request,0);
                transferred=true;finishTransfer(request,true);return true;
            }
            pdxFrame.gop=pdxGop();
            // The CPU may have written the picture (software decode), and the display
            // does not look into its caches.
            for(unsigned i=0;i<pdxFrame.count;i++)if(pdxFrame.layers[i].video.enabled())
                pdxFrame.memory[i]->performOperation(kIOMemoryIncoherentIOStore,0,pdxFrame.layers[i].video.bytes);
            if(!native_legacy_prepare_scanout()){ownerRetryTimer->setTimeoutMS(1);return true;}
            native_legacy_seen_copy=1;
            if(native_legacy_display_sleeping){
                native_legacy_display_sleeping=0;
                __atomic_thread_fence(__ATOMIC_SEQ_CST);
                if(&native_sony_oled_on_display_wake)native_sony_oled_on_display_wake();
            }
            pdxHead=request;
        }
        if(request!=pdxHead){
            if(!r127_display_fallback()){ownerRetryTimer->setTimeoutUS(500);return true;}
            pdxHead=nullptr;ownerRetryTimer->setTimeoutUS(1);return true;
        }
        int rc=pdx4_flip(&pdxFrame);
        if(!rc){ownerRetryTimer->setTimeoutUS(500);return true;}
        pdxHead=nullptr;
        // Only a full-frame, untagged singleton may be retried on R127.
        if(rc<0){pdxSkip(9,unsigned(rc),pdx4_stage());if(pdxLegacyAllowed(request))return false;}
        // Anything else is kept for the automatic retry instead of being lost.
        if(rc<0 && pdx4_expected()){ownerRetryTimer->setTimeoutMS(1);return true;}
        native_legacy_transfer_observed(rc>0?kIOReturnSuccess:kIOReturnAborted,request,0);
        transferred=true;finishTransfer(request,true);return true;
    }
