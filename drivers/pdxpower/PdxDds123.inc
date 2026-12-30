// c123: the power-up DDS is not constant (slot 2 in c115..c118prep, slot 1 in c122b-d0). 3 s after the modem announces DSD, read it on
// the private port 0x400b; only if it is not 1/permanent send ONE 0x4e (dds 1, type 0) and read back. Then note profiles 1 and 2.
// Runs on the GLINK worker through the existing one-at-a-time QMI pump. "MODEM cc dds 0" before DSD appears turns it off.
enum Dds123State:unsigned {DdsWait,DdsDelay,DdsRead,DdsSwitch,DdsSettle,DdsBack,DdsProf,DdsEnd};
enum Dds123Why:unsigned {DdsNone,DdsAlready,DdsSwitched,DdsOff,DdsNoRead,DdsSwErr,DdsBackBad};
static struct Dds123 {
    unsigned on=1,st=DdsWait,why=DdsNone,at=0,seen=0,reads=0,end=0;
    unsigned first=0,firstType=255,firstMs=0,cur=0,curType=255,curMs=0,res=0xffff,err=0xffff;
    unsigned swMs=0,swRes=0xffff,swErr=0xffff;
    unsigned ok=0,mux=0;               // kQ bits whose latest answer was 0/0; M6 bound mux 1 itself
    unsigned pdp[2]={255,255},apn[2]={0,0};  // apn: 0 not read, 1 empty, 2 3gnet, 3 internet, 4 other
    unsigned targetSlot=1;                   // c132: DSD 0x4E target slot (1 or 2; boot default = 1)
} dds123;
enum DdsSw132State:unsigned {DdsSwIdle,DdsSwDrain,DdsSwSend,DdsSwSettle,DdsSwRead};
#define PDX_DDS_SW132 1
static struct DdsSw132 {
    unsigned st=DdsSwIdle,target=1,type=0,at=0,reqCnt=0,okCnt=0,errCnt=0,lastWhy=0,lastMs=0;
} ddsSw132;
static inline bool ddsSwBusy132(){return ddsSw132.st!=DdsSwIdle;}
static unsigned apn123(const uint8_t *p,uint32_t n){
    const auto is=[&](const char *s){
        if(n!=strlen(s))return false;
        for(uint32_t i=0;i<n;i++)if((p[i]|32)!=s[i])return false;
        return true;
    };
    return !n?1:is("3gnet")?2:is("internet")?3:4;
}
static void sent123(unsigned i){
    dds123.ok&=~(1u<<i);
    if(i==QBindMux)dds123.mux=1;
    if(i==QDds)dds123.res=dds123.err=0xffff;
}
static void answer123(unsigned i,const uint8_t *m,uint32_t len,uint32_t res,uint32_t err){
    auto &d=dds123;Tlv t={};
    if(!res&&!err)d.ok|=1u<<i;
    if(i==QDds){
        d.res=res;d.err=err;d.cur=0;d.curType=255;d.curMs=dMs(0);
        if(res||err)return;
        if(tlv(m,len,0x10,t)&&t.n==4)d.cur=g32(t.v);
        if(tlv(m,len,0x11,t)&&t.n==4)d.curType=g32(t.v);
        if(!d.first&&d.cur){d.first=d.cur;d.firstType=d.curType;d.firstMs=d.curMs;}
    }
    if(i==QDdsSw){d.swRes=res;d.swErr=err;}
    if((i==QProfGet||i==QProfGet2)&&!res&&!err){
        const unsigned k=i==QProfGet2;
        d.pdp[k]=tlv(m,len,0x11,t)&&t.n>=1?t.v[0]:255u;
        d.apn[k]=tlv(m,len,0x14,t)?apn123(t.v,t.n):1u;
    }
}
static void ddsDone(unsigned why){dds123.why=why;dds123.st=DdsProf;dds123.at=dMs(0);}
static bool ddsBusy(){return dds123.st>DdsWait&&dds123.st<DdsEnd;}
// dsd / wds: the live DSD and WDS servers exist.
static void ddsPump(bool dsd,bool wds){
    auto &d=dds123;
    const unsigned now=dMs(0);
    if(d.st==DdsEnd)return;
    if(d.st==DdsWait){
        if(!dsd)return;
        if(!d.on){d.why=DdsOff;d.st=DdsEnd;d.end=now;return;}
        d.seen=d.at=now;d.st=DdsDelay;return;
    }
    if(gQmiMask||gQmiCur>=0)return;        // one request at a time, any owner
    const auto ask=[&](unsigned bits,unsigned next){
        d.st=next;d.at=now;gQmiFresh=true;__atomic_fetch_or(&gQmiMask,bits,__ATOMIC_ACQ_REL);
    };
    switch(d.st){
    case DdsDelay:
        if(now-d.at<(d.reads?2000u:3000u))return;
        ++d.reads;ask(1u<<QDds,DdsRead);return;
    case DdsRead:
        if(d.res||d.err||(d.cur!=1&&d.cur!=2)){
            if(d.reads>=5)ddsDone(DdsNoRead);else {d.st=DdsDelay;d.at=now;}
            return;
        }
        if(d.cur==1&&d.curType==0){ddsDone(DdsAlready);return;}
        d.targetSlot=1;gQmiDdsType=0;d.swMs=now;ask(1u<<QDdsSw,DdsSwitch);return;
    case DdsSwitch:
        if(d.swRes||d.swErr){ddsDone(DdsSwErr);return;}
        d.st=DdsSettle;d.at=now;return;
    case DdsSettle:
        if(now-d.at<1000)return;
        ask(1u<<QDds,DdsBack);return;
    case DdsBack:
        ddsDone(!d.res&&!d.err&&d.cur==1&&d.curType==0?DdsSwitched:DdsBackBad);return;
    case DdsProf:
        if(!d.end){
            if(!wds&&now-d.at<10000)return;
            d.end=now;
            if(wds){ask(1u<<QProfGet|1u<<QProfGet2,DdsProf);return;}
        }
        d.st=DdsEnd;return;
    default:return;
    }
}

static inline unsigned ddsSwStart132(unsigned target,unsigned swType=0){
    if(target!=1u&&target!=2u)return 1u;
    if(ddsBusy()||ddsSwBusy132()||dds123.st!=DdsEnd)return 2u;
    ddsSw132.target=target;ddsSw132.type=swType?1u:0u;ddsSw132.at=dMs(0);ddsSw132.lastWhy=0;
    ddsSw132.st=DdsSwDrain;++ddsSw132.reqCnt;
    return 0u;
}
static inline unsigned ddsSwPump132(bool dsd,bool bearersIdle){
    auto &sw=ddsSw132;
    if(sw.st==DdsSwIdle)return 0u;
    const unsigned now=dMs(0);
    if(!dsd){sw.lastWhy=1;sw.st=DdsSwIdle;++sw.errCnt;sw.lastMs=now;return 2u;}
    switch(sw.st){
    case DdsSwDrain:
        if(!bearersIdle){
            if(now-sw.at>=6000u){sw.lastWhy=2;sw.st=DdsSwIdle;++sw.errCnt;sw.lastMs=now;return 2u;}
            return 0u;
        }
        if(gQmiMask||gQmiCur>=0)return 0u;
        dds123.targetSlot=sw.target;
        gQmiDdsType=sw.type;
        dds123.swRes=dds123.swErr=0xffffu;
        dds123.swMs=now;
        sw.st=DdsSwSend;sw.at=now;
        gQmiFresh=true;__atomic_fetch_or(&gQmiMask,1u<<QDdsSw,__ATOMIC_ACQ_REL);
        return 0u;
    case DdsSwSend:
        if(gQmiMask||gQmiCur>=0)return 0u;
        if(dds123.swRes||dds123.swErr){sw.lastWhy=3;sw.st=DdsSwIdle;++sw.errCnt;sw.lastMs=now;return 2u;}
        sw.st=DdsSwSettle;sw.at=now;
        return 0u;
    case DdsSwSettle:
        if(now-sw.at<800u)return 0u;
        if(gQmiMask||gQmiCur>=0)return 0u;
        sw.st=DdsSwRead;sw.at=now;
        gQmiFresh=true;__atomic_fetch_or(&gQmiMask,1u<<QDds,__ATOMIC_ACQ_REL);
        return 0u;
    case DdsSwRead:
        if(gQmiMask||gQmiCur>=0)return 0u;
        sw.lastMs=now;
        if(!dds123.res&&!dds123.err&&dds123.cur==sw.target){
            sw.lastWhy=0;sw.st=DdsSwIdle;++sw.okCnt;return 1u;
        }
        sw.lastWhy=4;sw.st=DdsSwIdle;++sw.errCnt;return 2u;
    default:
        sw.st=DdsSwIdle;return 0u;
    }
}
