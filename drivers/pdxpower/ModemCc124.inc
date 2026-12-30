// c124/c127/c129: CC-dialled IPv4 + IPv6 dual-stack bearers across mux=1..4 (pdp_ip0..3). Included after ModemNet.inc.
// Raw IP, no Ethernet, ARP, DHCP, DNS probe or en1. Order down: running=0 -> queue freed -> channel 11 idle -> 0x21.
// c127: single-family stop keeps pdp_ip{u} UP|RUNNING while the peer family stays live; AppleIPAppender sel 16 blocks TX;
// IPv6 global-unicast DAD NS is intercepted and pushed lock-free to dadQ127 (never enters IPA TX).
// c129: per-mux isolation for pdp_ip0..3 (mux=1..4): tearing down pdp_ip0 never drops pdp_ip1 SIP/IPsec ESP;
// pdp_ip0 txOpen=0 never throttles pdp_ip1..3; counts IPv4/IPv6 ESP (Next Header=50 / UDP 4500) per mux.
enum {CcTry124=50,CcQuiet124=10000};  // ms; a late TX is rung again every 500 ms in netEvents
static bool ip6IsLinkLocal127(const uint8_t a[16]){return a[0]==0xfeu&&(a[1]&0xc0u)==0x80u;}
static bool ip6IsMulticast127(const uint8_t a[16]){return a[0]==0xffu;}
static bool ip6IsUnspecOrLoop127(const uint8_t a[16]){
    uint8_t hi=0;for(unsigned i=0;i<15;++i)hi|=a[i];
    return hi==0&&a[15]<=1u;
}
static bool ip6PrefixMatch127(const uint8_t a[16],const uint8_t b[16],uint8_t pfx){
    const unsigned bits=(pfx>=1u&&pfx<=128u)?(unsigned)pfx:64u;
    const unsigned full=bits>>3,rem=bits&7u;
    if(full&&memcmp(a,b,full)!=0)return false;
    if(rem){
        const uint8_t mask=(uint8_t)(0xffu<<(8u-rem));
        if((a[full]&mask)!=(b[full]&mask))return false;
    }
    return true;
}
// c128: Valid 48 B IPv6 Router Solicitation (ver=6, pay=8, nh=58, type=133, code=0, dst=ff02::2).
static bool isIpv6Rs48_128(const uint8_t *pkt,unsigned len){
    static const uint8_t kAllRouters[16]={0xff,0x02,0,0,0,0,0,0,0,0,0,0,0,0,0,0x02};
    return pkt&&len==48u&&(pkt[0]>>4)==6u&&n16(pkt+4)==8u&&pkt[6]==58u&&
        pkt[40]==133u&&pkt[41]==0u&&memcmp(pkt+24u,kAllRouters,16u)==0;
}
// c129: Bounds-safe IPsec ESP detector (IPv6 Next Header 50 incl. standard ext headers, IPv4 proto 50, or UDP NAT-T 4500).
// Unit 1 = IMS mux 2. Require complete IPv6 datagrams. RTP is a header heuristic.
static void media130(unsigned unit,const uint8_t *ip,unsigned n,bool tx){
    if(unit!=1u&&unit!=2u)return;
    const unsigned sub=__atomic_load_n(&muxData129[unit].sub,__ATOMIC_ACQUIRE);
    const bool isS2Unit=(sub==2u&&__atomic_load_n(&s2SvcEnAtom135,__ATOMIC_ACQUIRE)!=0u);
    if((sub!=1u&&!isS2Unit)||!__atomic_load_n(&voiceEnabled130,__ATOMIC_ACQUIRE)||!ip||
       n<48||(ip[0]>>4)!=6||n16(ip+4)!=n-40)return;
    unsigned nh=ip[6],off=40;
    for(unsigned i=0;i<4&&(nh==0||nh==43||nh==60);++i){
        if(n-off<8)return;
        unsigned ext=8u*(ip[off+1]+1u);
        if(ext>n-off)return;
        nh=ip[off];off+=ext;
    }
    if(nh!=17||n-off<8||n16(ip+off+4)!=n-off)return;
    unsigned a=n16(ip+off),b=n16(ip+off+2);
    if(!a||!b||a==4500||b==4500||a==5060||b==5060||a==5061||b==5061)return;
    if(!isS2Unit)__atomic_fetch_add(&udp130[tx],1u,__ATOMIC_RELAXED);
    const uint8_t *p=ip+off+8;
    unsigned l=n-off-8;
    if(l<=12||(p[0]>>6)!=2||(p[1]>=192&&p[1]<=223))return;
    unsigned h=12u+4u*(p[0]&15u);
    if(h>=l)return;
    if(p[0]&16u){
        if(l-h<4)return;
        h+=4u+4u*n16(p+h+2);
        if(h>=l)return;
    }
    if((p[0]&32u)&&(!p[l-1]||p[l-1]>=l-h))return;
    __atomic_store_n(lastRtp87+(tx?1:0),dMs(0),__ATOMIC_RELAXED);
    if(isS2Unit)__atomic_fetch_add(&s2Rtp135[tx],1u,__ATOMIC_RELAXED);
    else __atomic_fetch_add(&rtp130[tx],1u,__ATOMIC_RELAXED);
}
static bool isEspPkt129(const uint8_t *ip,unsigned len,bool isV6){
    if(!ip)return false;
    if(isV6){
        if(len<48u)return false;
        unsigned nh=ip[6],off=40u;
        for(unsigned step=0;step<5u&&off<len;++step){
            if(nh==50u)return off+8u<=len;
            if(nh==17u){
                if(off+12u>len)return false;
                const unsigned sp=n16(ip+off),dp=n16(ip+off+2u);
                return sp==4500u||dp==4500u;
            }
            if(nh==0u||nh==43u||nh==60u){
                if(off+8u>len)return false;
                const unsigned elen=((unsigned)ip[off+1u]+1u)*8u;
                nh=ip[off];off+=elen;
            }else if(nh==44u){
                if(off+8u>len)return false;
                nh=ip[off];off+=8u;
            }else{
                break;
            }
        }
        return false;
    }
    if(len<28u)return false;
    const unsigned ihl=(ip[0]&15u)*4u;
    if(ihl<20u||ihl>len)return false;
    if(ip[9]==50u)return ihl+8u<=len;
    if(ip[9]==17u&&ihl+12u<=len){
        const unsigned sp=n16(ip+ihl),dp=n16(ip+ihl+2u);
        return sp==4500u||dp==4500u;
    }
    return false;
}
// Exact RFC 4862 / Apple Proxy-DAD NS parser (zero lock, never touches lk73).
static bool parseIpv6DadNs127(const uint8_t *pkt,unsigned len,uint8_t outTarget[16]){
    static const uint8_t kSolMcast[13]={0xff,0x02,0,0,0,0,0,0,0,0,0,0x01,0xff};
    if(!pkt||!outTarget||len<64u)return false;
    if((pkt[0]>>4)!=6u||pkt[6]!=58u)return false;
    const unsigned pay=n16(pkt+4);
    if(pay<24u||40u+pay>len)return false;
    uint8_t srcOr=0;for(unsigned i=0;i<16;++i)srcOr|=pkt[8u+i];
    if(srcOr!=0)return false;
    if(pkt[40]!=135u||pkt[41]!=0u)return false;
    const uint8_t *target=pkt+48u;
    if(memcmp(pkt+24u,kSolMcast,sizeof kSolMcast)!=0||
       pkt[37]!=target[13]||pkt[38]!=target[14]||pkt[39]!=target[15])return false;
    if(ip6IsMulticast127(target)||ip6IsLinkLocal127(target)||ip6IsUnspecOrLoop127(target))return false;
    memcpy(outTarget,target,16u);
    return true;
}
static void ccRunningMux129(unsigned u,bool on){
    ifnet_t f=pdpIfForUnit129(u);
    if(f)ifnet_set_flags(f,on?IFF_UP|IFF_RUNNING:0,on?IFF_UP|IFF_RUNNING:IFF_RUNNING);
}
[[maybe_unused]] static void ccRunning124(bool on){ccRunningMux129(0u,on);}
// One closing generation per use: a quiet from an earlier one never counts.
static void ccClose124(){
    auto &c=cc124;
    c.gen=c.gen<2?2:c.gen+1;
    nstore(cn.running,0);nstore(c.up,0);nstore(c.v4Up,0);nstore(c.v6Up,0);
    nstore(gMuxV4Mask129,0u);nstore(gMuxV6Mask129,0u);
    for(unsigned u=0;u<4u;++u){
        nstore(muxData129[u].ifUp,0u);
        nstore(muxData129[u].sub,0u);
        nstore(muxData129[u].v4Up,0u);
        nstore(muxData129[u].v6Up,0u);
    }
    nstore(cn.closing,c.gen);
    nkick();   // the worker may be in its 1 s idle wait and the quiet deadline is 700 ms
}
static bool ccOwn124(){
    auto &c=cc124;
    if(ccOwner124()&&netLive()&&!nload(cn.stop))return true;
    if(ccOwner124()||netLive()||cn.iface||!cn.buf||!cn.lock||nload(netAbort)||cn.prod[0]!=cn.done[0]){++c.startFail;return false;}
    ccClose124();
    c.clean=1;
    nstore(cn.stop,0);nstore(c.stopping,0);nstore(c.owner,1);nstore(cn.live,1);
    thread_t t=nullptr;
    if(kernel_thread_start(nworker,nullptr,&t)!=KERN_SUCCESS){
        nstore(cn.live,0);nstore(c.owner,0);nstore(cn.closing,0);++c.startFail;return false;
    }
    thread_deallocate(t);++c.starts;
    return true;
}
static void ccTryUpAll129(unsigned mc,const bool want4[4],const uint32_t ip4[4],const bool want6[4],const uint8_t ip6[4][16],const uint8_t pfx6[4]){
    auto &c=cc124;
    const unsigned now=dMs(0);
    if(c.tryAt&&now-c.tryAt<CcTry124)return;
    c.tryAt=now?now:1;
    // Stage primary mux=1 (pdp_ip0)
    if((want4[0]||want6[0])&&pdpIfForUnit129(0u)){
        gDataIp=want4[0]?ip4[0]:0u;
        if(want6[0]){memcpy(gDataIp6,ip6[0],16u);gDataIp6Prefix=pfx6[0]?pfx6[0]:64u;nstore(gDataIp6Valid,1u);}
        else{nstore(gDataIp6Valid,0u);bzero(gDataIp6,16u);gDataIp6Prefix=0;}
    }else{
        gDataIp=0;nstore(gDataIp6Valid,0u);bzero(gDataIp6,16u);gDataIp6Prefix=0;
    }
    // Stage secondary muxes 2..4 (pdp_ip1..3)
    unsigned m4Mask=0u,m6Mask=0u;
    for(unsigned u=1u;u<mc;++u){
        if(!pdpIfForUnit129(u))continue;
        if(want4[u]){muxData129[u].ip4=ip4[u];m4Mask|=(1u<<u);}else muxData129[u].ip4=0;
        if(want6[u]){
            memcpy(muxData129[u].ip6,ip6[u],16u);
            muxData129[u].ip6Prefix=pfx6[u]?pfx6[u]:64u;
            nstore(muxData129[u].ip6Valid,1u);
            m6Mask|=(1u<<u);
        }else{
            nstore(muxData129[u].ip6Valid,0u);if(sizeof muxData129[u].ip6<=__builtin_dynamic_object_size(muxData129[u].ip6,0))bzero(muxData129[u].ip6,16u);muxData129[u].ip6Prefix=0;
        }
    }
    nstore(gMuxV4Mask129,m4Mask);
    nstore(gMuxV6Mask129,m6Mask);
    const bool anyIf=(gDataIp!=0||nload(gDataIp6Valid)!=0||m4Mask!=0||m6Mask!=0);
    if(!anyIf){++c.upFail;return;}
    nstore(c.up,1);          // stands in for gQmiHandle in cGateMapped
    CMap m={};
    int g=m.open()?cGateMapped(m,true):9;
    ++c.upGate[g>=0&&g<9?g:9];
    // If both families are ready on pdp_ip0 (with no secondary v6) and V6 IPA tables lag briefly behind V4, bring V4 up immediately.
    bool v6Ready0=want6[0]&&pdpIfForUnit129(0u)!=nullptr;
    if(g&&gDataIp&&v6Ready0&&!m6Mask&&(g==6||g==7)){
        nstore(gDataIp6Valid,0u);
        g=cGateMapped(m,true);
        v6Ready0=false;
    }
    if(g){
        nstore(c.up,0);gDataIp=0;nstore(gDataIp6Valid,0u);bzero(gDataIp6,16u);gDataIp6Prefix=0;
        nstore(gMuxV4Mask129,0u);nstore(gMuxV6Mask129,0u);
        for(unsigned u=1u;u<mc;++u){muxData129[u].ip4=0;nstore(muxData129[u].ip6Valid,0u);if(sizeof muxData129[u].ip6<=__builtin_dynamic_object_size(muxData129[u].ip6,0))bzero(muxData129[u].ip6,16u);muxData129[u].ip6Prefix=0;}
        ++c.upFail;return;
    }
    while(auto p=npop())mbuf_freem(p);
    c.phase=CcUp124;c.clean=1;c.tryAt=0;++c.ups;
    const unsigned u0v4=gDataIp?1u:0u,u0v6=v6Ready0?1u:0u;
    nstore(c.v4Up,u0v4);
    nstore(c.v6Up,u0v6);
    nstore(muxData129[0].v4Up,u0v4);
    nstore(muxData129[0].v6Up,u0v6);
    if(u0v4||u0v6){
        muxData129[0].ip4=gDataIp;
        if(u0v6){memcpy(muxData129[0].ip6,gDataIp6,16u);muxData129[0].ip6Prefix=gDataIp6Prefix;nstore(muxData129[0].ip6Valid,1u);}
        nstore(muxData129[0].ifUp,1u);
    }
    for(unsigned u=1u;u<mc;++u){
        const unsigned uv4=(m4Mask&(1u<<u))?1u:0u;
        const unsigned uv6=(m6Mask&(1u<<u))?1u:0u;
        nstore(muxData129[u].v4Up,uv4);
        nstore(muxData129[u].v6Up,uv6);
        nstore(muxData129[u].ifUp,(uv4||uv6)?1u:0u);
    }
    nstore(cn.closing,0);nstore(cn.running,1);
    if(nload(muxData129[0].ifUp))ccRunningMux129(0u,true);
    for(unsigned u=1u;u<mc;++u){
        if(nload(muxData129[u].ifUp))ccRunningMux129(u,true);
    }
    nkick();
}
// GLINK worker, each pass, no lock held.
static void ccData124(){
    auto &c=cc124;
    const bool abort=nload(netAbort)||native_modem_ipa[IFatalMs];
    unsigned st4[4]={},st6[4]={},sub[4]={};
    uint32_t ip4[4]={};
    bool has6[4]={};
    uint8_t ip6[4][16]={};
    uint8_t pfx6[4]={64,64,64,64};
    IOLockLock(lk73);
    if(abort)br76.fault124();
    const unsigned mc=br76.activeMuxCnt129();
    if(mc>4u)return;
    const bool v6On=ccV6Enabled127();
    for(unsigned u=0;u<mc;++u){
        const auto &d4=br76.slotMux129(u,0u);
        const auto &d6=br76.slotMux129(u,1u);
        st4[u]=d4.state;
        st6[u]=d6.state;
        ip4[u]=(st4[u]==Bridge76::Live123)?d4.ip:0u;
        has6[u]=(st6[u]==Bridge76::Live123)&&d6.ip6Valid&&v6On;
        // media130 observes IPv6. Never infer the owner from an inactive slot.
        sub[u]=has6[u]?d6.sub132:(ip4[u]?d4.sub132:0u);
        if(has6[u]){memcpy(ip6[u],d6.ip6,16u);pfx6[u]=d6.ip6Prefix?d6.ip6Prefix:64u;}
    }
    const bool busy=br76.busy123();
    IOLockUnlock(lk73);
    bool anyDrain=false;
    for(unsigned u=0;u<mc;++u)if(st4[u]==Bridge76::Drain124||st6[u]==Bridge76::Drain124)anyDrain=true;
    if(!ccOwner124()&&!anyDrain){
        for(auto &m:muxData129)nstore(m.sub,0u);
        return;
    }
    const bool alive=ccOwner124()&&netLive();
    bool want4[4]={},want6[4]={},muxWant[4]={};
    bool anyWant=false,secWant=false;
    for(unsigned u=0;u<mc;++u){
        want4[u]=ip4[u]&&alive&&!abort;
        want6[u]=has6[u]&&alive&&!abort;
        muxWant[u]=want4[u]||want6[u];
        if(muxWant[u]){anyWant=true;if(u>=1u)secWant=true;}
    }
    for(unsigned u=0;u<4;++u)
        __atomic_store_n(&muxData129[u].sub,muxWant[u]?sub[u]:0u,__ATOMIC_RELEASE);
    c.want=anyWant?1u:0u;
    const unsigned now=dMs(0);
    if(c.phase==CcUp124){
        const bool v4ChangeSolo=!secWant&&want4[0]&&!want6[0]&&gDataIp&&ip4[0]!=gDataIp;
        const bool v6ChangeSolo=!secWant&&!want4[0]&&want6[0]&&nload(gDataIp6Valid)&&memcmp(ip6[0],gDataIp6,16u)!=0;
        if(!c.want||v4ChangeSolo||v6ChangeSolo){
            ccClose124();
            ccRunningMux129(0u,false);
            for(unsigned u=1u;u<4u;++u)ccRunningMux129(u,false);
            nkick();
            c.phase=CcClosing124;c.downAt=now;++c.downs;
        }else{
            // 1) Sync mux=1 (pdp_ip0) without disturbing active secondary PDNs (pdp_ip1..3)
            if(!muxWant[0]){
                if(nload(muxData129[0].ifUp)||nload(c.v4Up)||nload(c.v6Up)){
                    nstore(muxData129[0].ifUp,0u);nstore(muxData129[0].v4Up,0u);nstore(muxData129[0].v6Up,0u);
                    nstore(c.v4Up,0u);nstore(c.v6Up,0u);
                    gDataIp=0;muxData129[0].ip4=0;
                    nstore(gDataIp6Valid,0u);nstore(muxData129[0].ip6Valid,0u);
                    bzero(gDataIp6,16u);bzero(muxData129[0].ip6,16u);gDataIp6Prefix=0;muxData129[0].ip6Prefix=0;
                    ccRunningMux129(0u,false);
                }
            }else if(pdpIfForUnit129(0u)){
                if(!want4[0]&&nload(c.v4Up)){nstore(c.v4Up,0u);nstore(muxData129[0].v4Up,0u);gDataIp=0;muxData129[0].ip4=0;}
                if(!want6[0]&&nload(c.v6Up)){
                    nstore(c.v6Up,0u);nstore(muxData129[0].v6Up,0u);
                    nstore(gDataIp6Valid,0u);nstore(muxData129[0].ip6Valid,0u);
                    bzero(gDataIp6,16u);bzero(muxData129[0].ip6,16u);gDataIp6Prefix=0;muxData129[0].ip6Prefix=0;
                }
                if(want4[0]&&(!nload(c.v4Up)||ip4[0]!=gDataIp)){
                    if(!c.tryAt||now-c.tryAt>=CcTry124){
                        c.tryAt=now?now:1;
                        const uint32_t oldIp=gDataIp;
                        gDataIp=ip4[0];
                        CMap m={};
                        const int g=m.open()?cGateMapped(m,true):9;
                        ++c.upGate[g>=0&&g<9?g:9];
                        if(!g){nstore(c.v4Up,1u);nstore(muxData129[0].v4Up,1u);muxData129[0].ip4=ip4[0];c.tryAt=0;}
                        else{gDataIp=oldIp;if(!oldIp){nstore(c.v4Up,0u);nstore(muxData129[0].v4Up,0u);}++c.upFail;}
                    }
                }
                if(want6[0]&&(!nload(c.v6Up)||!nload(gDataIp6Valid)||memcmp(ip6[0],gDataIp6,16u)!=0)){
                    if(!c.tryAt||now-c.tryAt>=CcTry124){
                        c.tryAt=now?now:1;
                        memcpy(gDataIp6,ip6[0],16u);gDataIp6Prefix=pfx6[0]?pfx6[0]:64u;nstore(gDataIp6Valid,1u);
                        CMap m={};
                        const int g=m.open()?cGateMapped(m,true):9;
                        ++c.upGate[g>=0&&g<9?g:9];
                        if(!g){
                            nstore(c.v6Up,1u);nstore(muxData129[0].v6Up,1u);
                            memcpy(muxData129[0].ip6,gDataIp6,16u);muxData129[0].ip6Prefix=gDataIp6Prefix;nstore(muxData129[0].ip6Valid,1u);
                            c.tryAt=0;
                        }else{
                            nstore(c.v6Up,0u);nstore(muxData129[0].v6Up,0u);
                            nstore(gDataIp6Valid,0u);nstore(muxData129[0].ip6Valid,0u);
                            bzero(gDataIp6,16u);bzero(muxData129[0].ip6,16u);gDataIp6Prefix=0;muxData129[0].ip6Prefix=0;
                            ++c.upFail;
                        }
                    }
                }
                if((nload(c.v4Up)||nload(c.v6Up))&&!nload(muxData129[0].ifUp)){
                    nstore(muxData129[0].ifUp,1u);
                    ccRunningMux129(0u,true);
                    nkick();
                }
            }
            // 2) Sync secondary muxes 2..4 (pdp_ip1..3) independently
            for(unsigned u=1u;u<4u;++u){
                const bool uActive=(u<mc)&&muxWant[u]&&(pdpIfForUnit129(u)!=nullptr);
                if(!uActive){
                    if(nload(muxData129[u].ifUp)||nload(muxData129[u].v4Up)||nload(muxData129[u].v6Up)){
                        nstore(muxData129[u].ifUp,0u);
                        nstore(muxData129[u].v4Up,0u);
                        nstore(muxData129[u].v6Up,0u);
                        __atomic_fetch_and(&gMuxV4Mask129,~(1u<<u),__ATOMIC_RELEASE);
                        __atomic_fetch_and(&gMuxV6Mask129,~(1u<<u),__ATOMIC_RELEASE);
                        muxData129[u].ip4=0;
                        nstore(muxData129[u].ip6Valid,0u);
                        if(sizeof muxData129[u].ip6<=__builtin_dynamic_object_size(muxData129[u].ip6,0))bzero(muxData129[u].ip6,16u);muxData129[u].ip6Prefix=0;
                        ccRunningMux129(u,false);
                    }
                    continue;
                }
                if(!want4[u]&&nload(muxData129[u].v4Up)){
                    nstore(muxData129[u].v4Up,0u);muxData129[u].ip4=0;
                    __atomic_fetch_and(&gMuxV4Mask129,~(1u<<u),__ATOMIC_RELEASE);
                }
                if(!want6[u]&&nload(muxData129[u].v6Up)){
                    nstore(muxData129[u].v6Up,0u);nstore(muxData129[u].ip6Valid,0u);
                    if(sizeof muxData129[u].ip6<=__builtin_dynamic_object_size(muxData129[u].ip6,0))bzero(muxData129[u].ip6,16u);muxData129[u].ip6Prefix=0;
                    __atomic_fetch_and(&gMuxV6Mask129,~(1u<<u),__ATOMIC_RELEASE);
                }
                if(want4[u]&&(!nload(muxData129[u].v4Up)||ip4[u]!=muxData129[u].ip4)){
                    if(!c.tryAt||now-c.tryAt>=CcTry124){
                        c.tryAt=now?now:1;
                        const uint32_t oldIp=muxData129[u].ip4;
                        muxData129[u].ip4=ip4[u];
                        __atomic_fetch_or(&gMuxV4Mask129,1u<<u,__ATOMIC_RELEASE);
                        CMap m={};
                        const int g=m.open()?cGateMapped(m,true):9;
                        ++c.upGate[g>=0&&g<9?g:9];
                        if(!g){nstore(muxData129[u].v4Up,1u);c.tryAt=0;}
                        else{
                            muxData129[u].ip4=oldIp;
                            if(!oldIp){nstore(muxData129[u].v4Up,0u);__atomic_fetch_and(&gMuxV4Mask129,~(1u<<u),__ATOMIC_RELEASE);}
                            ++c.upFail;
                        }
                    }
                }
                if(want6[u]&&(!nload(muxData129[u].v6Up)||!nload(muxData129[u].ip6Valid)||memcmp(ip6[u],muxData129[u].ip6,16u)!=0)){
                    if(!c.tryAt||now-c.tryAt>=CcTry124){
                        c.tryAt=now?now:1;
                        memcpy(muxData129[u].ip6,ip6[u],16u);
                        muxData129[u].ip6Prefix=pfx6[u]?pfx6[u]:64u;
                        nstore(muxData129[u].ip6Valid,1u);
                        __atomic_fetch_or(&gMuxV6Mask129,1u<<u,__ATOMIC_RELEASE);
                        CMap m={};
                        const int g=m.open()?cGateMapped(m,true):9;
                        ++c.upGate[g>=0&&g<9?g:9];
                        if(!g){nstore(muxData129[u].v6Up,1u);c.tryAt=0;}
                        else{
                            nstore(muxData129[u].v6Up,0u);nstore(muxData129[u].ip6Valid,0u);
                            if(sizeof muxData129[u].ip6<=__builtin_dynamic_object_size(muxData129[u].ip6,0))bzero(muxData129[u].ip6,16u);muxData129[u].ip6Prefix=0;
                            __atomic_fetch_and(&gMuxV6Mask129,~(1u<<u),__ATOMIC_RELEASE);
                            ++c.upFail;
                        }
                    }
                }
                if((nload(muxData129[u].v4Up)||nload(muxData129[u].v6Up))&&!nload(muxData129[u].ifUp)){
                    nstore(muxData129[u].ifUp,1u);
                    ccRunningMux129(u,true);
                    nkick();
                }
            }
            // 3) Single-family or single-mux Drain124 while peer family/mux remains live: wait only for ch11 idle, never interrupt live PDNs.
            bool drainPend=false;
            for(unsigned u=0;u<mc;++u){
                if((st4[u]==Bridge76::Drain124&&!want4[u])||(st6[u]==Bridge76::Drain124&&!want6[u]))drainPend=true;
            }
            if(drainPend&&cn.prod[0]==cn.done[0]){
                IOLockLock(lk73);
                for(unsigned u=0;u<mc;++u){
                    if(st4[u]==Bridge76::Drain124&&!want4[u])br76.drained124MuxSlot(u,0u,!abort);
                    if(st6[u]==Bridge76::Drain124&&!want6[u])br76.drained124MuxSlot(u,1u,!abort);
                }
                IOLockUnlock(lk73);
                drainMask76=3;
            }
        }
    }
    if(c.phase==CcClosing124){
        const bool quiet=nload(cn.quiet)==c.gen;
        if(!quiet&&alive&&now-c.downAt>CcQuiet124){++c.quietTo;nfail(24);}
        if(quiet||!alive||now-c.downAt>CcQuiet124){
            c.clean=quiet&&!nload(netAbort);c.phase=CcIdle124;c.quietMs=now-c.downAt+1;
            if(c.quietMs>c.quietMax)c.quietMax=c.quietMs;
            gDataIp=0;nstore(gDataIp6Valid,0u);bzero(gDataIp6,16u);gDataIp6Prefix=0;
            nstore(gMuxV4Mask129,0u);nstore(gMuxV6Mask129,0u);
            for(unsigned u=0;u<4u;++u){
                muxData129[u].ip4=0;nstore(muxData129[u].ip6Valid,0u);
                if(sizeof muxData129[u].ip6<=__builtin_dynamic_object_size(muxData129[u].ip6,0))bzero(muxData129[u].ip6,16u);muxData129[u].ip6Prefix=0;
            }
        }
    }
    if(c.phase!=CcIdle124)return;
    if(c.want)ccTryUpAll129(mc,want4,ip4,want6,ip6,pfx6);
    if(anyDrain){
        IOLockLock(lk73);
        for(unsigned u=0;u<mc;++u){
            if(st4[u]==Bridge76::Drain124)br76.drained124MuxSlot(u,0u,ccOwner124()?c.clean:!abort);
            if(st6[u]==Bridge76::Drain124)br76.drained124MuxSlot(u,1u,ccOwner124()?c.clean:!abort);
        }
        IOLockUnlock(lk73);
        c.tryAt=0;drainMask76=3;return;
    }
    if(!ccOwner124()||busy)return;
    if(netLive()){
        if(!nload(cn.stop)){nstore(c.stopping,1);nstore(cn.stop,1);nkick();}
        return;
    }
    // Back to what M6 expects to find.
    nstore(cn.stop,0);nstore(cn.closing,0);nstore(cn.quiet,0);nstore(c.stopping,0);
    c.want=0;c.tryAt=0;c.clean=1;++c.exits;nstore(c.owner,0);
}
[[maybe_unused]] static void ccFlushOneMux136(CcRxBatch136 &b,unsigned u){
    if(u>=4u || !b.head[u]) return;
    mbuf_t h=b.head[u];
    const uint32_t pk=b.pkts[u], by=b.bytes[u];
    b.head[u]=nullptr; b.tail[u]=nullptr; b.pkts[u]=0u; b.bytes[u]=0u;
    ifnet_t f=pdpIfForUnit129(u);
    if(!f || !nload(cn.running)){
        while(h){auto nx=mbuf_nextpkt(h);mbuf_setnextpkt(h,nullptr);mbuf_freem(h);h=nx;}
        if(!u) cc124.rxDrop+=pk;
        muxData129[u].rxDrop+=pk;
        return;
    }
    struct ifnet_stat_increment_param inc={};
    inc.packets_in=pk; inc.bytes_in=by;
    if(ifnet_input(f,h,&inc)){
        if(!u) cc124.rxDrop+=pk;
        muxData129[u].rxDrop+=pk;
        return;
    }
    __atomic_fetch_add(&fast5g136.rxBatchCalls,1ull,__ATOMIC_RELAXED);
    __atomic_fetch_add(&fast5g136.rxBatchPkts,(uint64_t)pk,__ATOMIC_RELAXED);
}
[[maybe_unused]] static void ccFlushRxBatch136(CcRxBatch136 &b){
    for(unsigned u=0;u<4u;++u) if(b.head[u]) ccFlushOneMux136(b,u);
}
static bool ccInjectRxMux129(unsigned u,ifnet_t f,const uint8_t *ip,unsigned len,bool isV6,CcRxBatch136 *batch=nullptr){
    auto &c=cc124;
    auto &mx=muxData129[u&3u];
    mbuf_t m=nullptr;
#ifdef PDX_FAST5G136_STATE_DEFINED
    if(batch && len<=2048u){
        if(!cn.rxSpare136){
            unsigned int chunks=1u;
            if(!mbuf_allocpacket_list(16u,MBUF_DONTWAIT,2048u,&chunks,&cn.rxSpare136) && cn.rxSpare136){
                __atomic_fetch_add(&fast5g136.rxBulkAlloc,1ull,__ATOMIC_RELAXED);
            }
        }
        if(cn.rxSpare136){
            m=cn.rxSpare136;
            cn.rxSpare136=mbuf_nextpkt(m);
            mbuf_setnextpkt(m,nullptr);
        }
    }
#endif
    if(!m && mbuf_allocpacket(MBUF_DONTWAIT,len,nullptr,&m)){if(!u)++c.rxDrop;++mx.rxDrop;return false;}
    unsigned copied=0;
    const size_t firstRoom=mbuf_maxlen(m)-mbuf_leadingspace(m);
    if(firstRoom>=len){
        memcpy(mbuf_data(m),ip,len);mbuf_setlen(m,len);copied=len;
    }else{
        for(mbuf_t a=m;a&&copied<len;a=mbuf_next(a)){
            const size_t room=mbuf_maxlen(a)-mbuf_leadingspace(a);
            const unsigned take=room<len-copied?(unsigned)room:len-copied;
            memcpy(mbuf_data(a),ip+copied,take);mbuf_setlen(a,take);copied+=take;
        }
    }
    if(copied!=len||!nload(cn.running)){mbuf_freem(m);if(!u)++c.rxDrop;++mx.rxDrop;return false;}
    mbuf_pkthdr_setlen(m,len);mbuf_pkthdr_setrcvif(m,f);mbuf_pkthdr_setheader(m,mbuf_data(m));mbuf_setnextpkt(m,nullptr);
    if(batch){
        const unsigned uu=u&3u;
        if(!batch->head[uu]) batch->head[uu]=m;
        else mbuf_setnextpkt(batch->tail[uu],m);
        batch->tail[uu]=m;
        batch->pkts[uu]+=1u;
        batch->bytes[uu]+=len;
        if(batch->pkts[uu]>=32u) ccFlushOneMux136(*batch,uu);
    }else{
        struct ifnet_stat_increment_param inc={};
        inc.packets_in=1;inc.bytes_in=len;
        if(ifnet_input(f,m,&inc)){if(!u)++c.rxDrop;++mx.rxDrop;return false;}
    }
    const bool esp=isEspPkt129(ip,len,isV6);
    if(!u){
        ++c.rx;if(isV6)++c.rxV6;c.rxBytes+=len;
        if(__atomic_load_n(&s2SvcEnAtom135,__ATOMIC_ACQUIRE)&&__atomic_load_n(&gActiveDds135,__ATOMIC_ACQUIRE)==2u){
            const uint64_t nr=__atomic_add_fetch(&s2RxBytes135,(uint64_t)len,__ATOMIC_RELAXED);
            const uint32_t cap=__atomic_load_n(&s2CapBytes135,__ATOMIC_ACQUIRE);
            if(cap&&(nr+__atomic_load_n(&s2TxBytes135,__ATOMIC_RELAXED))>=cap){
                if(nload(c.txOpen)){
                    nstore(c.txOpen,0u);
                    __atomic_store_n(&s2CapTrippedTx135,1u,__ATOMIC_RELEASE);
                }
                __atomic_fetch_add(&s2CapHit135,1u,__ATOMIC_RELAXED);
            }
        }
    }
    ++mx.rx;if(isV6)++mx.rxV6;if(esp)++mx.espRx;mx.rxBytes+=len;
    if(isV6&&!esp)media130(u,ip,len,false);
    return true;
}
// nworker: one IPv4 packet from channel 1 for mux=1..4, length and header checksum already checked.
static bool ccRxMux129(uint8_t mux,const uint8_t *ip,unsigned len,CcRxBatch136 *batch){
    if(mux<1u||mux>4u||(mux>1u&&!imsEnabled129()))return false;
    const unsigned u=(unsigned)(mux-1u);
    auto &c=cc124;
    auto &mx=muxData129[u];
    ifnet_t f=pdpIfForUnit129(u);
    const bool up4=u==0u?(nload(c.v4Up)!=0):(nload(mx.v4Up)!=0);
    const uint32_t expectIp=u==0u?gDataIp:mx.ip4;
    if(!f||!nload(cn.running)||!up4||len>kNetRxMax){if(!u)++c.rxDrop;++mx.rxDrop;return false;}
    if(n32(ip+16)!=expectIp){if(!u)++c.rxDst;++mx.rxDst;return false;}
    return ccInjectRxMux129(u,f,ip,len,false,batch);
}
[[maybe_unused]] static bool ccRx124(const uint8_t *ip,unsigned len){return ccRxMux129(1u,ip,len);}
// nworker: one raw IPv6 packet from channel 1 for mux=1..4, length already checked (len>=40 && 40+pay==len).
static bool ccRx6Mux129(uint8_t mux,const uint8_t *ip,unsigned len,CcRxBatch136 *batch){
    if(mux<1u||mux>4u||(mux>1u&&!imsEnabled129()))return false;
    const unsigned u=(unsigned)(mux-1u);
    auto &c=cc124;
    auto &mx=muxData129[u];
    ifnet_t f=pdpIfForUnit129(u);
    const bool up6=u==0u?(nload(c.v6Up)!=0&&nload(gDataIp6Valid)!=0):(nload(mx.v6Up)!=0&&nload(mx.ip6Valid)!=0);
    if(!f||!nload(cn.running)||!up6||len<40||len>kNetRxMax){if(!u)++c.rxDrop;++mx.rxDrop;return false;}
    const uint8_t *my6=u==0u?gDataIp6:mx.ip6;
    const uint8_t rawPfx=u==0u?gDataIp6Prefix:mx.ip6Prefix;
    const uint8_t usePfx=(u>=1u&&rawPfx>64u)?64u:rawPfx;
    const uint8_t *dst=ip+24u;
    if(!ip6IsLinkLocal127(dst)&&!ip6IsMulticast127(dst)&&!ip6PrefixMatch127(dst,my6,usePfx)){
        if(!u)++c.rxDst;++mx.rxDst;return false;
    }
    return ccInjectRxMux129(u,f,ip,len,true,batch);
}
[[maybe_unused]] static bool ccRx6_127(const uint8_t *ip,unsigned len){return ccRx6Mux129(1u,ip,len);}
// nworker: raw-IP ntx (IPv4 + IPv6) on mux=1..4.
static bool ccTxMux129(CMap &m,mbuf_t packet,uint8_t mux,bool ringDb){
    if(mux<1u||mux>4u||(mux>1u&&!imsEnabled129()))return false;
    const unsigned u=(unsigned)(mux-1u);
    auto &c=cc124;
    auto &mx=muxData129[u];
    if(__atomic_load_n(&br76.pdpBlocked127,__ATOMIC_ACQUIRE)&(1u<<u)){if(!u)++c.txBlocked;++mx.txBlocked;return false;}
    const size_t len=mbuf_pkthdr_len(packet);
    uint8_t *ip=cn.frame;
    if(len<20||len>kNetTxMax||mbuf_copydata(packet,0,len,ip)){if(!u)++c.txBad;++mx.txBad;return false;}
    const unsigned ver=ip[0]>>4;
    bool isV6=false;
    if(ver==6u){
        if(!ccV6Enabled127()){if(!u)++c.txV6;++mx.txV6;return false;}
        if(len<40u||40u+n16(ip+4)!=len){if(!u)++c.txBad;++mx.txBad;return false;}
        uint8_t dadTarget[16];
        if(parseIpv6DadNs127(ip,(unsigned)len,dadTarget)){
            // Intercept global-unicast DAD NS -> lock-free queue -> GLINK worker emits WDS IND 0x5561 on matching mux.
            const uint8_t rawP=u==0u?gDataIp6Prefix:mx.ip6Prefix;
            const uint8_t pfx=(u>=1u&&rawP>64u)?64u:(rawP?rawP:64u);
            dadQ127.push(dadTarget,pfx,mux);
            if(!u)++c.dadNs;
            ++mx.dadNs;
            wake(kEvMGlink);
            return true;
        }
        const bool up6=u==0u?(nload(c.v6Up)!=0&&nload(gDataIp6Valid)!=0):(nload(mx.v6Up)!=0&&nload(mx.ip6Valid)!=0);
        if(!up6){if(!u)++c.txBad;++mx.txBad;return false;}
        const uint8_t *my6=u==0u?gDataIp6:mx.ip6;
        const uint8_t rawPfx=u==0u?gDataIp6Prefix:mx.ip6Prefix;
        const uint8_t usePfx=(u>=1u&&rawPfx>64u)?64u:rawPfx;
        const uint8_t *src=ip+8u,*dst=ip+24u;
        const bool srcOk=ip6IsLinkLocal127(src)||(!ip6IsMulticast127(src)&&!ip6IsUnspecOrLoop127(src)&&ip6PrefixMatch127(src,my6,usePfx));
        if(!srcOk){if(!u)++c.txSrc;++mx.txSrc;return false;}
        const bool dstOk=!ip6IsUnspecOrLoop127(dst)&&(!ip6IsMulticast127(dst)||(dst[0]==0xffu&&dst[1]==0x02u));
        if(!dstOk){if(!u)++c.txDst;++mx.txDst;return false;}
        isV6=true;
    }else{
        const bool up4=u==0u?(nload(c.v4Up)!=0):(nload(mx.v4Up)!=0);
        const uint32_t expectIp=u==0u?gDataIp:mx.ip4;
        if(!up4){if(!u)++c.txBad;++mx.txBad;return false;}
        if(!ipValid(ip,(unsigned)len)){if(!u)++c.txBad;++mx.txBad;return false;}
        if(n32(ip+12)!=expectIp){if(!u)++c.txSrc;++mx.txSrc;return false;}
        if(n32(ip+16)>=0xe0000000u){if(!u)++c.txDst;++mx.txDst;return false;}
    }
    // c129: MODEM cc tx 0 (txOpen==0) throttles ONLY pdp_ip0 (u==0), NEVER pdp_ip1..3 (IMS SIP/IPsec ESP)!
    if(u==0u){
        const bool rsPass128=isV6&&isIpv6Rs48_128(ip,(unsigned)len);
        if(!rsPass128&&__atomic_load_n(&s2SvcEnAtom135,__ATOMIC_ACQUIRE)&&__atomic_load_n(&gActiveDds135,__ATOMIC_ACQUIRE)==2u){
            const uint32_t cap=__atomic_load_n(&s2CapBytes135,__ATOMIC_ACQUIRE);
            const uint64_t used=__atomic_load_n(&s2TxBytes135,__ATOMIC_RELAXED)+__atomic_load_n(&s2RxBytes135,__ATOMIC_RELAXED);
            if(cap&&(used+(uint64_t)len)>cap){
                if(nload(c.txOpen)){
                    nstore(c.txOpen,0u);
                    __atomic_store_n(&s2CapTrippedTx135,1u,__ATOMIC_RELEASE);
                }
                __atomic_fetch_add(&s2CapHit135,1u,__ATOMIC_RELAXED);
                ++c.txHeld;return false;
            }
        }
        if(!nload(c.txOpen)&&!rsPass128){++c.txHeld;return false;}
        if(rsPass128&&!nload(c.txOpen))++c.rsPass128;
    }
    const unsigned l=(unsigned)len,pad=(4-(l&3))&3;
    if(!nload(cn.running))return false;
    if(ringDb && !nhealthy(m))return false;
    auto *v=cn.base+slotOff(0,cn.prod[0]);
    v[0]=pad;v[1]=mux;nw16(v+2,l+pad);
    memcpy(v+4,ip,l);bzero(v+4+l,pad);
    if(ringDb) netPostCh(m.g,0,4+l+pad);
    else netPostChNoDb136(m.g,0,4+l+pad,false);
    if(nload(netAbort))return false;
    if(ifnet_t f=pdpIfForUnit129(u))ifnet_stat_increment_out(f,1,l,0);
    const bool esp=isEspPkt129(ip,l,isV6);
    if(!u){
        ++c.tx;if(isV6)++c.txV6;c.txBytes+=l;
        if(__atomic_load_n(&s2SvcEnAtom135,__ATOMIC_ACQUIRE)&&__atomic_load_n(&gActiveDds135,__ATOMIC_ACQUIRE)==2u){
            const uint64_t nt=__atomic_add_fetch(&s2TxBytes135,(uint64_t)l,__ATOMIC_RELAXED);
            const uint32_t cap=__atomic_load_n(&s2CapBytes135,__ATOMIC_ACQUIRE);
            if(cap&&(nt+__atomic_load_n(&s2RxBytes135,__ATOMIC_RELAXED))>=cap){
                if(nload(c.txOpen)){
                    nstore(c.txOpen,0u);
                    __atomic_store_n(&s2CapTrippedTx135,1u,__ATOMIC_RELEASE);
                }
                __atomic_fetch_add(&s2CapHit135,1u,__ATOMIC_RELAXED);
            }
        }
    }
    ++mx.tx;if(isV6)++mx.txV6;if(esp)++mx.espTx;mx.txBytes+=l;
    if(isV6&&!esp)media130(u,ip,l,true);
    return true;
}
[[maybe_unused]] static bool ccTx124(CMap &m,mbuf_t packet){return ccTxMux129(m,packet,1u);}
// pdp_ip{u} output, any thread. Takes the packets.
static errno_t ccOutputMux129(uint8_t mux,mbuf_t m){
    const unsigned u=(mux>=1u&&mux<=4u)?(unsigned)(mux-1u):0u;
    if(mux>=1u&&mux<=4u&&(u==0u||imsEnabled129())&&ccUp124()){
        const errno_t e=noutputMux129(mux,m);
        if(e==ENOBUFS){
            if(!u)__atomic_fetch_add(&cc124.fullDrop,1u,__ATOMIC_RELAXED);
            __atomic_fetch_add(&muxData129[u].fullDrop,1u,__ATOMIC_RELAXED);
        }
        return e;
    }
    // c129: Catch early DAD NS transmitted by in6_control during the brief window before ccData124 sets cc124.up=1.
    bool anyDad=false;
    while(m){
        auto next=mbuf_nextpkt(m);mbuf_setnextpkt(m,nullptr);
        if(imsEnabled129()&&ccV6Enabled127()&&mux>=1u&&mux<=4u){
            const size_t plen=mbuf_pkthdr_len(m);
            uint8_t dadBuf[128];
            uint8_t dadTgt[16];
            if(plen>=64u&&plen<=sizeof dadBuf&&!mbuf_copydata(m,0,plen,dadBuf)&&parseIpv6DadNs127(dadBuf,(unsigned)plen,dadTgt)){
                dadQ127.push(dadTgt,64u,mux);
                if(!u)__atomic_fetch_add(&cc124.dadNs,1u,__ATOMIC_RELAXED);
                __atomic_fetch_add(&muxData129[u].dadNs,1u,__ATOMIC_RELAXED);
                anyDad=true;
                mbuf_freem(m);m=next;continue;
            }
        }
        mbuf_freem(m);m=next;
        if(!u)__atomic_fetch_add(&cc124.offline,1u,__ATOMIC_RELAXED);
        __atomic_fetch_add(&muxData129[u].offline,1u,__ATOMIC_RELAXED);
    }
    if(anyDad){wake(kEvMGlink);return 0;}
    return ENETDOWN;
}
[[maybe_unused]] static errno_t ccOutput124(mbuf_t m){return ccOutputMux129(1u,m);}
