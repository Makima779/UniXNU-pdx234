// Serialized on the modem worker. Only allow fixed read queries on slot 2.
constexpr unsigned QEs=30;
struct EsQuery {
    unsigned phase,ch,used,rounds,le;
    unsigned lastPhase,lastRes,lastErr,closeTries,started;
    uint8_t rx[2048],eid[16];
    bool slot,valid;
} es;
static unsigned esCh84(){return __atomic_load_n(&es.ch,__ATOMIC_ACQUIRE);}
static unsigned esPhase84(){return __atomic_load_n(&es.phase,__ATOMIC_ACQUIRE);}
static void esQueue(unsigned phase){
    if(esPhase84()!=phase) es.used=es.rounds=es.le=0;
    __atomic_store_n(&es.phase,phase,__ATOMIC_RELEASE);
    __atomic_fetch_or(&gQmiMask,1u<<QEs,__ATOMIC_RELEASE);
}
// The caller publishes phase + reservation under lk73. Only the GLINK
// worker retires a published request. No delayed caller-side clear.
static void esFinish84(bool closed){
    IOLockLock(lk73);
    if(closed){
        __atomic_store_n(&ev79.close,dMs(0),__ATOMIC_RELEASE);
        auto &t=br76.tape;
        if(t.len[0]&&t.len[1]&&t.len[2]&&__atomic_load_n(&es.slot,__ATOMIC_ACQUIRE)&&__atomic_load_n(&es.valid,__ATOMIC_ACQUIRE)){
            if(!t.ready)__atomic_store_n(&ev79.ready,dMs(0),__ATOMIC_RELEASE);
            t.ready=1;
        }
    }
    bzero(es.rx,sizeof es.rx);
    es.used=es.rounds=es.le=0;
    __atomic_store_n(&es.ch,0u,__ATOMIC_RELEASE);
    br76.isdrExtBusy133=0u;
    __atomic_store_n(&es.phase,0u,__ATOMIC_RELEASE);
    IOLockUnlock(lk73);
}
static void esResult84(unsigned phase,unsigned res,unsigned err){
    __atomic_store_n(&es.lastRes,res,__ATOMIC_RELEASE);
    __atomic_store_n(&es.lastErr,err,__ATOMIC_RELEASE);
    __atomic_store_n(&es.lastPhase,phase,__ATOMIC_RELEASE);
    // Preserve the last failure even if a later retry succeeds.
    if(res){
        Ga5Trace::put(ga5.isdrLastRes,res);
        Ga5Trace::put(ga5.isdrLastErr,err);
        Ga5Trace::put(ga5.isdrLastPhase,phase);
    }
}
static void esFailed84(unsigned err,bool canSend){
    const unsigned ph=esPhase84();
    if(!ph)return;
    esResult84(ph,0xffffu,err);
    if(canSend&&esCh84()&&(ph!=5u||++es.closeTries<2u)){esQueue(5);return;}
    esFinish84(false);
}
static unsigned esId(){return esPhase84()==1?0x42:esPhase84()==5?0x3f:0x3b;}
static void esBuild(Msg &r){
    const uint8_t slot=2,ch=esCh84();
    qmiTlv(r,1,&slot,1);
    if(esPhase84()==1){
        const uint8_t aid[]={16,0xa0,0,0,5,0x59,0x10,0x10,0xff,0xff,0xff,0xff,0x89,0,0,1,0};
        qmiTlv(r,0x10,aid,sizeof aid);
    } else if(esPhase84()==5) qmiTlv(r,0x11,&ch,1);
    else {
        const uint8_t cla=ch<=3?ch:0x40|(ch-4);
        const uint8_t eid[]={0xbf,0x3e,3,0x5c,1,0x5a},info[]={0xbf,0x20,0};
        const uint8_t list[]={0xbf,0x2d,6,0x5c,4,0x9f,0x70,0x91,0x92};
        uint8_t a[24]={5,0,cla,0xc0,0,0,(uint8_t)es.le};
        if(!es.rounds){
            // Keep the native selector exact in Tape77. Never forward its optional extensions.
            const uint8_t standard[]={0xbf,0x2d,10,0x5c,8,0x5a,0x9f,0x70,0x90,0x91,0x95,0xb7,0x99};
            const bool longList=esPhase84()==6;
            unsigned l=longList?sizeof standard:esPhase84()==2?sizeof eid:esPhase84()==3?sizeof info:sizeof list;
            a[0]+=l;a[2]|=0x80;a[3]=0xe2;a[4]=0x91;a[6]=l;
            memcpy(a+7,longList?standard:esPhase84()==2?eid:esPhase84()==3?info:list,l);
        }
        qmiTlv(r,2,a,a[0]+2);qmiTlv(r,0x10,&ch,1);
    }
}
static bool esBer(const uint8_t *&p,const uint8_t *end,unsigned &tag,Tlv &v){
    if(p>=end)return false;
    tag=*p++;
    if((tag&31)==31){
        if(p>=end || *p&128)return false;
        tag=tag*256+*p++;
    }
    if(p>=end)return false;
    unsigned n=*p++;
    if(n&128){
        unsigned count=n&127;
        if(!count || count>2 || end-p<count)return false;
        n=0;while(count--)n=n*256+*p++;
    }
    if(end-p<n)return false;
    v={p,n};p+=n;return true;
}
static bool esList(Tlv v,unsigned depth,unsigned &count){
    if(depth>3)return false;
    const uint8_t *p=v.v,*end=p+v.n;
    while(p<end){
        unsigned tag;Tlv x;
        if(!esBer(p,end,tag,x))return false;
        if(tag==0xa0 || tag==0xbf2d){if(!esList(x,depth+1,count))return false;}
        else if(tag==0xe3){
            const uint8_t *q=x.v,*e=q+x.n;
            ++count;
            while(q<e){
                Tlv f;unsigned k;if(!esBer(q,e,k,f))return false;
            }
        } else return false;
    }
    return true;
}
// A single BF2D/A0 containing complete E3 records. No invented defaults.
// Boot-only aggregate. Zero means no complete response, never expose a profile.
static unsigned bootProfiles84;
static bool esStandard84(Tlv v,unsigned &count){
    unsigned enabled=0;
    const uint8_t *p=v.v,*end=p+v.n;
    Tlv a;unsigned tag;
    if(!esBer(p,end,tag,a)||p!=end||tag!=0xa0)return false;
    p=a.v;end=p+a.n;
    while(p<end){
        Tlv rec;
        if(!esBer(p,end,tag,rec)||tag!=0xe3)return false;
        const uint8_t *q=rec.v,*e=q+rec.n;
        unsigned seen=0;
        while(q<e){
            Tlv f;
            if(!esBer(q,e,tag,f))return false;
            unsigned bit=0;
            switch(tag){
            case 0x5a:
                if(f.n!=10)return false;
                for(unsigned j=0;j<10;j++)
                    if((f.v[j]&15)>9 || ((f.v[j]>>4)>9 && !(j==9 && (f.v[j]>>4)==15)))return false;
                bit=1;break;
            case 0x9f70:if(f.n!=1||f.v[0]>1)return false;enabled+=f.v[0];bit=2;break;
            case 0x91:if(!f.n)return false;bit=4;break;
            case 0x90:bit=8;break;
            case 0x95:if(f.n!=1||f.v[0]>2)return false;bit=16;break;
            case 0xb7:bit=32;break;
            case 0x99:bit=64;break;
            default:return false;
            }
            if(seen&bit)return false;
            seen|=bit;
        }
        if((seen&7)!=7)return false;
        ++count;
    }
    if(count && !br76.tape.ready)
        __atomic_store_n(&bootProfiles84,(count<<16)|enabled,__ATOMIC_RELEASE);
    return count!=0;
}
static void esReply(const uint8_t *m,unsigned len,unsigned res,unsigned err){
    Tlv v={},s={};
    const unsigned curPhase=esPhase84();
    if(!curPhase)return;
    esResult84(curPhase,res,err);
    QF("ISDR phase=%u res=%x err=%x ",curPhase,res,err);
    if(curPhase==5){
        if(res && ++es.closeTries<2u){esQueue(5);return;}
        // A failed close cannot prove that the remote channel was closed.
        // Retire local ownership without publishing capability or close time.
        esFinish84(res==0);
        return;
    }
    if(curPhase==1){
        es.closeTries=0u;
        if(!br76.tape.ready)bzero(&br76.tape.len,sizeof br76.tape.len);
        if(res || !tlv(m,len,0x10,v) || v.n!=1 || !v.v[0] || v.v[0]>19){
            if(!res)esResult84(1u,0xffffu,1u);
            qadd("open failed\n");esFinish84(false);return;
        }
        __atomic_store_n(&es.ch,v.v[0],__ATOMIC_RELEASE);
        unsigned sw=tlv(m,len,0x11,s) && s.n==2?s.v[0]*256+s.v[1]:0;
        unsigned fci=tlv(m,len,0x12,s) && s.n>1?s.v[1]:0;
        QF("open ch=%u sw=%04x fci=%x\n",esCh84(),sw,fci);
        esQueue(sw && sw!=0x9000?5:2);return;
    }
    if(res || !tlv(m,len,0x10,v) || v.n<4 || g16(v.v)!=v.n-2 || es.used>sizeof es.rx || v.n-4>sizeof es.rx-es.used){
        qadd("bad response\n");esQueue(5);return;
    }
    memcpy(es.rx+es.used,v.v+2,v.n-4);es.used+=v.n-4;
    unsigned sw=v.v[v.n-2]*256+v.v[v.n-1];
    QF("sw=%04x bytes=%u ",sw,es.used);
    if((sw>>8)==0x61 && ++es.rounds<=12){es.le=sw&255;esQueue(esPhase84());qadd("\n");return;}
    const uint8_t *p=es.rx,*end=p+es.used;unsigned tag=0;
    if(sw==0x9000 && esBer(p,end,tag,s) && p==end){
        if(esPhase84()==2 && tag==0xbf3e && s.n==18 && s.v[0]==0x5a && s.v[1]==16){
            const uint8_t *e=s.v+2;
            bool bcd=true;for(unsigned j=0;j<16;j++)if((e[j]>>4)>9 || (e[j]&15)>9)bcd=false;
            bool match=bcd&&__atomic_load_n(&es.valid,__ATOMIC_ACQUIRE)&&!memcmp(es.eid,e,16);
            if(match&&!br76.tape.ready)br76.tape.save(0,es.rx,es.used);
            QF("eid=masked bcd=%u slotMatch=%u",bcd,match);
        } else if(esPhase84()==3 && tag==0xbf20){
            if(!br76.tape.ready)br76.tape.save(1,es.rx,es.used);
            QF("info1=%u",s.n);
        }
        else if((esPhase84()==4 || esPhase84()==6) && tag==0xbf2d){
            unsigned count=0;bool ok=esPhase84()==6?esStandard84(s,count):esList(s,0,count);if(ok&&!br76.tape.ready && (esPhase84()==4 || (s.n && s.v[0]==0xa0)))
                br76.tape.save(esPhase84()==4?2:esPhase84()-3,es.rx,es.used);
            QF(" profiles=%u complete=%u",count,ok);
        } else QF("unexpected=%x",tag);
    }
    qadd("\n");// Preserve phase 5 for close and timeout cleanup.
    if(esPhase84()==4 && br76.tape.len[2] && !br76.tape.ready)esQueue(6);
    else if(esPhase84()==6)esQueue(5);
    else esQueue(esPhase84()+1);
}
