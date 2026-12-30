#pragma once
#include "PdxQmux76.h"
// Serialized by lk73. No GLink calls from user client threads.
struct Packet76 { unsigned len; uint8_t d[1]; };
struct Queue76 {
    Packet76 *v[1024]; unsigned head,count;
    bool put(const uint8_t *p,unsigned n){
        if(count==1024 || !n || n>8200)return false;
        auto *f=(Packet76*)IOMallocData(sizeof(Packet76)+n);
        if(!f)return false;
        f->len=n;memcpy(f->d,p,n);v[(head+count++)%1024]=f;return true;
    }
    Packet76 *take(){
        if(!count)return nullptr;
        auto *f=v[head];head=(head+1)%1024;--count;return f;
    }
    static void done(Packet76 *f){if(f){volatile uint8_t *p=f->d;for(unsigned i=0;i<f->len;i++)p[i]=0;IOFreeData(f,sizeof(Packet76)+f->len);}}
};
#include "PdxPolicy90.h"
#include "PdxTape77.h"
#include "PdxLpa133.h"
uint32_t dMs(uint64_t since);
// AP IMS calls may never emit VOICE 2e. Retain time only, no media or addresses.
static unsigned lastRtp87[2];
static bool mediaBusy87(unsigned now){
    for(unsigned i=0;i<2;++i){
        const unsigned stamp=__atomic_load_n(lastRtp87+i,__ATOMIC_RELAXED);
        if(stamp&&now-stamp<=10000u)return true;
    }
    return false;
}
struct Bridge76 {
    Tape77 tape;
    unsigned stale85;
    unsigned ask82[2],got82[2],exhaust82,invalid82,req82[2],err82,ok82[5],cardSent82;
    unsigned nas34ok,nas34fail;
    unsigned miss[256],sent77,failed77;
    void answer77(const uint8_t *p,unsigned ch,unsigned idx){
        auto *t=tape.tlvs;
        unsigned cid=p[5];
        if(!idx){t[0]=17;cbq_wr16(t+1,16);memcpy(t+3,tape.der[0]+5,16);}
        emit(ch,cbq_private_answer(p+6,229,cid,0,t,idx?0:19,out,sizeof out));
        if(idx){
            unsigned n=tape.len[idx];
            for(unsigned at=0;at<n;at+=1500){
                unsigned z=n-at>1500?1500:n-at;
                memset(t,0,21);t[0]=1;t[1]=11;t[3]=p[16];memcpy(t+8,p+17,4);
                t[14]=16;cbq_wr16(t+15,z+4);cbq_wr16(t+17,(n+1499)/1500);cbq_wr16(t+19,at/1500);
                memcpy(t+21,tape.der[idx]+at,z);
                emit(ch,cbq_private_indication(0x1003,229,cid,t,z+21,out,sizeof out));
            }
        }
        memset(t,0,sizeof tape.tlvs);++tape.served;
    }
    cbq_bridge b;
    // Resolve on the GLINK worker, under lk73. Keep original discovery for comparison.
    struct Target115 { unsigned valid,node,port,ins; };
    Target115 target115(unsigned s) const {
        const auto *v=cbq_server_find(&b,s);
        if(!v)return {};
        return {1,v->node,v->port,(v->instance<<8)|v->version};
    }
    struct Dsd115 { unsigned tx,rx,res,err,get,gres,gerr,slot,ind,at,last; } dsd115;
    void reply115(const uint8_t *p,unsigned n,unsigned m){
        auto &d=dsd115;
        uint32_t len=0;
        const auto *v=cbq_tlv(p+7,n-7,2,&len);
        unsigned res=v&&len==4?cbq_rd16(v):65535,err=v&&len==4?cbq_rd16(v+2):65535;
        if(p[0]==2&&m==0x38){++d.rx;d.res=res;d.err=err;return;}
        const bool ind=p[0]==4&&m==0x50;
        if(!ind&&!(p[0]==2&&m==0x4f))return;
        v=cbq_tlv(p+7,n-7,ind?1:0x10,&len);
        unsigned slot=v&&len==4&&!v[1]&&!v[2]&&!v[3]&&(v[0]==1||v[0]==2)?v[0]:0;
        if(ind){++d.ind;d.at=dMs(0);d.last=slot;}
        else{++d.get;d.gres=res;d.gerr=err;d.slot=res||err?0:slot;}
    }
    Queue76 rx[2];
    struct Job {cbq_result r; uint8_t sdu[800];};
    Job jobs[256];unsigned head,count;
    struct Stat {unsigned svc,msg,len,hits,tx,rx,deny,high,hiLen,types[4],err,passed;};
    Stat st[512];unsigned used,overflow,drop[2],bad,del,servers;
    uint8_t out[8200];
    Stat *note(unsigned s,unsigned m,unsigned n){
        for(unsigned i=0;i<used;i++)if(st[i].svc==s&&st[i].msg==m&&st[i].len==n)return &st[i];
        if(used==512){overflow++;return nullptr;}
        auto *a=&st[used++];a->svc=s;a->msg=m;a->len=n;return a;
    }
    __attribute__((noinline)) void ackPrivate76(unsigned ch,const uint8_t *sdu,unsigned service,unsigned cid){
        emit(ch,cbq_private_answer(sdu,service,cid,0,nullptr,0,out,sizeof out));
    }
    void emit(unsigned ch,unsigned n){emit(ch,n,out);}
    void emit(unsigned ch,unsigned n,const uint8_t *data){
        if(!rx[ch].put(data,n))drop[ch]++;
    }
    // lk73 serializes host, modem and lifecycle. No identifiers in counters.
    struct Read89 {unsigned port,txn,file;};
    Read89 reads89[8];
    uint8_t ic89[10],im89[8];
    unsigned have89,act89,channel89,cid89,active89,card89,stamp89,issued89,ok89,mask89,cc89;
    unsigned bootUimPending,deferredInitial89;
    uint8_t a126EarlyHold84,a126Arming84,batchReadOnly84;
    unsigned armingAt84;
    unsigned mode89,modeSeen89,held89,delay89,transfers89,segments89,slot89[3];
    unsigned firstPush92,pushReq92,firstConfig92,eventBits92,resetRequest92;
    // c99: WDS 0xC8 (attach APN push) is answered locally, never forwarded; ft99 = fileType|total<<8 per transfer.
    unsigned apn99,ft99[8],nft99;
    // c113: WDS 0x27 (CreateProfile, exactly TLV 01=0 and 8f=0) is answered locally with profile 1, never forwarded.
    // 0xC7/0x29/0xC4/0x20 stay refused and are only counted. The first 8 distinct 0xC7 keep TLV ids/lengths, index, type
    // mask and APN; 1b/1c/1d/4e (user, password, auth) leave a length only.
    struct Mod113 {unsigned t,last,hits,cid,n,shape,nt,more,have;uint8_t tl[20],id[2],pdp,ims,dd[8],napn;uint16_t ln[20];char apn[41];};
    Mod113 mod113[8];
    unsigned prof113,bad113,wds113[4],nmod113,modOver113,first113[2],last113[2];
    static bool create113(const uint8_t *p,unsigned n){
        uint32_t l=0;const uint8_t *v;
        return n==21&&shape90(p+13,n-13)&&(v=cbq_tlv(p+13,n-13,1,&l))&&l==1&&!*v&&(v=cbq_tlv(p+13,n-13,0x8f,&l))&&l==1&&!*v;
    }
    void modify113(const uint8_t *p,unsigned n){
        Mod113 e={};
        e.t=e.last=dMs(0);e.hits=1;e.cid=p[5];e.n=n;e.shape=shape90(p+13,n-13);
        for(unsigned i=13;n-i>=3;){
            const unsigned t=p[i],l=cbq_rd16(p+i+1);const uint8_t *v=p+i+3;
            if(l>n-i-3){e.more|=0x100;break;}
            if(e.nt<20){e.tl[e.nt]=(uint8_t)t;e.ln[e.nt++]=(uint16_t)l;}else ++e.more;
            if(t==1&&l>=2){e.id[0]=v[0];e.id[1]=v[1];e.have|=1;}
            if(t==0x11&&l==1){e.pdp=v[0];e.have|=2;}
            if(t==0x29&&l==1){e.ims=v[0];e.have|=4;}
            if(t==0xdd&&l==8){memcpy(e.dd,v,8);e.have|=8;}
            if(t==0x14){
                e.have|=16;e.napn=(uint8_t)(l>255?255:l);
                for(unsigned k=0;k<l&&k<40;k++)e.apn[k]=v[k]>32&&v[k]<127?(char)v[k]:'.';
            }
            i+=3+l;
        }
        for(unsigned i=0;i<nmod113;i++){
            auto &q=mod113[i];
            if(q.n==e.n&&q.shape==e.shape&&q.nt==e.nt&&q.more==e.more&&q.have==e.have&&q.pdp==e.pdp&&q.ims==e.ims&&q.napn==e.napn&&
               !memcmp(q.tl,e.tl,sizeof e.tl)&&!memcmp(q.ln,e.ln,sizeof e.ln)&&!memcmp(q.id,e.id,2)&&!memcmp(q.dd,e.dd,8)&&!memcmp(q.apn,e.apn,sizeof e.apn)){
                ++q.hits;q.last=e.t;return;
            }
        }
        if(nmod113<8)mod113[nmod113++]=e;else ++modOver113;
    }
    // c114: WDS 0xC7 for profile 1 with APN exactly "3gnet" is answered locally with success and NEVER forwarded, so MPSS
    // is not changed; every other 0xC7 (ims) and all of 0x20/0x29/0xC4 stay refused. The first 9 distinct 0x20/0x29/0xC4
    // keep TLV ids/lengths; values only for TLVs of at most 2 bytes and dd/c2/3f/d1 (no address, user, password, auth).
    struct Req114 {unsigned t,last,hits,m,cid,cid2,n,shape,nt,more,nv;uint8_t tl[20],val[32];uint16_t ln[20];};
    struct Ev114 {unsigned t;uint16_t m;uint8_t cid,ok;};
    Req114 req114[9];
    Ev114 ev114[48];
    unsigned ok114,no114,nreq114,reqOver114,nev114,evOver114,ok114t[2];
    static bool apnBlocked127(const uint8_t *v,unsigned l){
        auto eq=[&](const char *s){
            unsigned n=0;while(s[n])++n;
            if(l!=n)return false;
            for(unsigned i=0;i<n;++i){
                uint8_t a=v[i];if(a>='A'&&a<='Z')a=(uint8_t)(a+32);
                if(a!=(uint8_t)s[i])return false;
            }
            return true;
        };
        return eq("ims")||eq("sos")||eq("xcap")||eq("3gwap");
    }
    static bool net114(const uint8_t *p,unsigned n){
        uint32_t l=0;const uint8_t *v;
        if(n<=13||!shape90(p+13,n-13))return false;
        if(!(v=cbq_tlv(p+13,n-13,1,&l))||l!=2||v[0]||v[1]!=1)return false;
        if(!(v=cbq_tlv(p+13,n-13,0x14,&l))||!l||l>64||apnBlocked127(v,l))return false;
        if((v=cbq_tlv(p+13,n-13,0x11,&l))&&(l!=1||(*v!=0&&*v!=2&&*v!=3)))return false;
        if(!(v=cbq_tlv(p+13,n-13,0xdd,&l))||l!=8)return false;
        for(unsigned i=2;i<8;i++)if(v[i])return false;
        return (v[0]==1&&!v[1])||(!v[0]&&v[1]==4);
    }
    void event114(unsigned m,unsigned cid,bool ok){
        if(nev114<48)ev114[nev114++]={dMs(0),(uint16_t)m,(uint8_t)cid,(uint8_t)ok};else ++evOver114;
    }
    void request114(const uint8_t *p,unsigned n,unsigned m){
        Req114 e={};
        e.t=e.last=dMs(0);e.hits=1;e.m=m;e.cid=e.cid2=p[5];e.n=n;e.shape=shape90(p+13,n-13);
        for(unsigned i=13;n-i>=3;){
            const unsigned t=p[i],l=cbq_rd16(p+i+1);const uint8_t *v=p+i+3;
            if(l>n-i-3){e.more|=0x100;break;}
            if(e.nt<20){e.tl[e.nt]=(uint8_t)t;e.ln[e.nt++]=(uint16_t)l;}else ++e.more;
            const bool small=l&&l<=2&&!(t>=0x10&&t<=0x1d);
            const bool known=l&&l<=8&&(t==0xdd||t==0xc2||t==0x3f||t==0xd1);
            if((small||known)&&e.nv+2+l<=sizeof e.val){
                e.val[e.nv++]=(uint8_t)t;e.val[e.nv++]=(uint8_t)l;memcpy(e.val+e.nv,v,l);e.nv+=l;
            }
            i+=3+l;
        }
        for(unsigned i=0;i<nreq114;i++){
            auto &q=req114[i];
            if(q.m==e.m&&q.n==e.n&&q.shape==e.shape&&q.nt==e.nt&&q.more==e.more&&q.nv==e.nv&&!memcmp(q.tl,e.tl,sizeof e.tl)&&
               !memcmp(q.ln,e.ln,sizeof e.ln)&&!memcmp(q.val,e.val,sizeof e.val)){++q.hits;q.last=e.t;q.cid2=e.cid;return;}
        }
        if(nreq114<9)req114[nreq114++]=e;else ++reqOver114;
    }
    // c100: post-reopen request ring, aging table, remote() drop classes, NAS server/destination check and the
    // NAS 0x34 replay (5 s without an answer -> cached real answer of this boot, txid/client rewritten). Metadata only.
    struct Req100 {unsigned t,s,m,cid,ch,txn,lport,node,port,verdict,ans;};
    Req100 ring100[32];unsigned nring100,li100;
    struct Pend100 {unsigned t,s,m,cid,ch,txn,lport,ri,state;};
    Pend100 pend100[64];unsigned pendOver100,orphan100;
    unsigned reopen100,ctl100[2][2],nasCid100,indRaw100[3],indOk100[3],nasRaw100,nasOk100,rxRaw100;
    unsigned drop100c[8];
    // c101: reg101 = first NAS 0x24 indication, blk101 = NAS 0x4f still refused after it (c107: see ports107); fc101 = QRTR flow control.
    unsigned reg101,blk101,blkLast101,fc101[8],fcPort101,fcMs101;
    // c102: every NAS request sent to the modem from boot (first 128 kept, c106); NAS 0x03 loses TLVs >= 0x80 before it is sent.
    struct Nas102 {unsigned t,cid,ch,txn,lport,m,n,sent,ntl,strip,ans,err;uint8_t tl[20];};
    Nas102 nas102[128];unsigned nnas102,over102,strip102,stripTlv102,ans102,err102,late102;
    // c103: NAS 0x03 also loses TLV 0x3f (MPSS answers 0x05 and stops answering NAS requests); an emptied 0x03 is answered locally.
    unsigned strip3f103,local103;
    // c105: the bridge opens no NAS client of its own. Its read-only requests (no TLVs, private txn) borrow the latest CC NAS
    // port that already had a successful forwarded answer. Returns the port, 0 = none usable (nothing queued).
    unsigned nasSend105(unsigned msg,unsigned txn){
        auto *srv=cbq_server_find(&b,3);
        if(!srv||count>=256)return 0;
        if(nasPoolEn128){
            const auto &np=nasPool128[0];
            if(!np.slot1||(!firstAns105&&!np.rxRspCnt))return 0;
            const unsigned ps=np.slot1-1u;
            if(ps>=CBQ_MAX_CLIENTS||!b.client[ps].used||b.client[ps].channel!=CBQ_INTERNAL||b.client[ps].service!=3u||cbq_port85(&b,ps)!=np.port)return 0;
            auto &j=jobs[(head+count++)%256];auto *q=j.sdu;
            j.r={CBQ_TO_MODEM,7,srv->node,srv->port,np.port,CBQ_INTERNAL,(uint8_t)3,b.client[ps].cid};
            q[0]=0;cbq_wr16(q+1,txn);cbq_wr16(q+3,msg);cbq_wr16(q+5,0);
            return np.port;
        }
        for(unsigned i=nnas102;i--;){
            const auto &e=nas102[i];
            if(!e.ans||e.strip==2||e.err||!cbq_range85(e.lport))continue;
            const unsigned k=cbq_slot85(e.lport);const auto &c=b.client[k];
            if(e.lport!=cbq_port85(&b,k)||!c.used||c.service!=3||c.channel>=CBQ_INTERNAL)continue;
            auto &j=jobs[(head+count++)%256];auto *q=j.sdu;
            j.r={CBQ_TO_MODEM,7,srv->node,srv->port,e.lport,c.channel,(uint8_t)3,c.cid};
            q[0]=0;cbq_wr16(q+1,txn);cbq_wr16(q+3,msg);cbq_wr16(q+5,0);
            return e.lport;
        }
        return 0;
    }
    // Internal 0x24/0x4d: txn 0xF200+n. Control probe: one 0x34, txn 0xF110, 500 ms after the first real NAS answer.
    // t = queued, wire = handed to QRTR, ans = ms since t + 1 (0 = none). The replies never reach CC.
    struct Ask105 {unsigned t,wire,msg,port,txn,ans,err,srv,radio;};
    Ask105 int105[16],ctl105;
    unsigned nint105,intSkip105,intFull105,late105,firstAns105,ctlDone105;
    void ask105(unsigned msg){
        if(nint105>=16){++intFull105;return;}
        const unsigned txn=0xF200u+nint105,port=nasSend105(msg,txn);
        if(!port){++intSkip105;return;}
        int105[nint105++]={dMs(0),0,msg,port,txn,0,0,0,0};
    }
    // c126/c127: default on (u125.en = 1; disable via "MODEM bb usage125 0") — zero-EFS NAS 0x0033 (usage=2) on Slot-1 registration.
    // c127: removed hard rounds>=8 cap in favor of 60s sliding-window rate limit (max 4/60s) + lpmSeen retrigger + dynamic Slot-1 CC NAS port lookup.
    enum U125Stage : uint8_t { U125Idle = 0, U125Pre34 = 1, U125Set33 = 2, U125Post34 = 3 };
    struct Tx125 { unsigned port; uint16_t txn, msg; uint8_t used, done; };
    struct Usage125 {
        uint8_t en = 1, regActive, stage, seq, lpmSeen, targetUsage129 = 2;
        uint8_t preUsageHave, preVoiceHave, setHave, postUsageHave, postVoiceHave;
        uint16_t txn;
        unsigned rounds, port, stageMs, setT, setMs, setRes, setErr;
        int preUsage, preVoice, postUsage, postVoice;
        unsigned skip, late, bad;
        unsigned winStartMs, winCount, rateSkip;
        Tx125 tx[32];
    } u125;
    uint8_t nasSub125[CBQ_MAX_CLIENTS];
    unsigned nasSubPort125[CBQ_MAX_CLIENTS];
    // c127: WDS active client quota diagnostics, DSD 0x34 counters, DMS LPM state & AppleIPAppender block mask.
    unsigned wdsOpen127[CBQ_MAX_CLIENTS], wdsLive127, wdsPeak127, wdsDel127;
    unsigned dsdDataOff127, dsdDataOn127, ccDataOff127;
    unsigned lpmActive127, dmsLpmCnt127, dmsOnlineCnt127;
    uint32_t pdpBlocked127;
    void wireWds127(unsigned port){
        if(!cbq_range85(port))return;
        unsigned &o=wdsOpen127[cbq_slot85(port)];
        if(o!=port){o=port;if(++wdsLive127>wdsPeak127)wdsPeak127=wdsLive127;}
    }
    void retireWds127(unsigned port){
        if(!cbq_range85(port))return;
        unsigned &o=wdsOpen127[cbq_slot85(port)];
        if(o!=port)return;
        o=0;if(wdsLive127)--wdsLive127;++wdsDel127;
    }
    // c128: (A) NAS 2-Port shared QRTR pool (default 1), (B) WMS 0x05 SMS + TLV 0x13=0 injection (default 1),
    // and one-shot zero-EFS IMSS (0x12) 0x0098->0x008F quiesce on temporary port (default 1). Zero PII/PDU stored.
    static constexpr unsigned kNasTxnCap128 = 128u, kNasTxnTmoMs128 = 15000u;
    struct NasPoolPort128 {
        unsigned slot1, port;
        uint8_t bindState;       // 0=unbound, 1=binding, 2=bound
        uint16_t bindMuxTxn;
        uint32_t indRegMask[4];  // 128-bit monotonic OR-union of 1B boolean flags (<0x80) in NAS 0x0003
        unsigned txCnt, rxRspCnt, rxIndCnt, fanoutCnt;
    };
    struct NasVirtCli128 { unsigned port; uint8_t sub, bound; };
    struct NasTxn128 {
        uint8_t used, sub, internal, abandoned, ch, cid;
        uint16_t vSlot, hostTxn, muxTxn, msg;
        unsigned vPort, atMs;
        uint32_t seq;
    };
#define PDX_S2SVC_135 1
#define PDX_S2STAB_136B 1
    uint8_t nasPoolEn128 = 1, wmsEn128 = 1, imssEn128 = 1, imsEn129 = 1, dsdsEn132 = 1, lpaEn133 = 1, s2RoamEn134 = 1, s2SvcEn135 = 1, s2StabEn136b = 1;
    uint8_t isdrExtBusy133;
    Lpa133 lpa133;
    unsigned voice130=1,voiceLive=0,voicePeak=0,voiceDel=0,voice20Strip=0,voice64Ok=0,audioE1Ok=0,nas5562Ok=0,nasE4Ind=0;
    unsigned voicePort130[CBQ_MAX_CLIENTS]={};
    bool roomVoice130(unsigned port) const {
        if(!cbq_range85(port))return false;
        unsigned used=voiceLive;
        if(voicePort130[cbq_slot85(port)]==port)return true;
        // Include queued first sends, even before the QRTR worker drains.
        for(unsigned i=0;i<count;++i){
            const auto &r=jobs[(head+i)%256].r;
            if(r.service!=9)continue;
            if(r.local_port==port)return true;
            if(voicePort130[cbq_slot85(r.local_port)]==r.local_port)continue;
            bool dup=false;
            for(unsigned k=0;k<i;++k)if(jobs[(head+k)%256].r.local_port==r.local_port){dup=true;break;}
            if(!dup)++used;
        }
        return used<18;
    }
    void wireVoice130(unsigned port){
        unsigned &v=voicePort130[cbq_slot85(port)];
        if(v==port)return;
        v=port;if(++voiceLive>voicePeak)voicePeak=voiceLive;
    }
    void retireVoice130(unsigned port){
        unsigned &v=voicePort130[cbq_slot85(port)];
        if(v!=port)return;
        v=0;if(voiceLive)--voiceLive;++voiceDel;
    }
    static unsigned stripDial130(uint8_t *p,unsigned n){
        if(!p||n<7||cbq_rd16(p+5)!=n-7||!shape90(p+7,n-7))return 0;
        unsigned w=7;
        for(unsigned i=7;i<n;){
            unsigned z=3u+cbq_rd16(p+i+1);
            if(p[i]<0x60){for(unsigned k=0;k<z;k++)p[w++]=p[i+k];}
            i+=z;
        }
        cbq_wr16(p+5,w-7);
        if(w<n)wipe89(p+w,n-w);
        return w;
    }
    unsigned qosOpen129[CBQ_MAX_CLIENTS], qosLive129, qosPeak129, qosDel129, qos2bRewrite129;
    unsigned mavimsOk129, audioOk129, nasUac1007_129, nasImsE6_129, nasIms10B_129, nasImsPrefPatch129;
    unsigned ms52Ok129, ms52Ind129, uimAuth129;
    uint8_t nasLastSysMode129[2]={}, nasSeen73_129[2]={}, nasSentSm73_129[2]={};
    void wireQos129(unsigned port){
        if(!cbq_range85(port))return;
        unsigned &o=qosOpen129[cbq_slot85(port)];
        if(o!=port){o=port;if(++qosLive129>qosPeak129)qosPeak129=qosLive129;}
    }
    void retireQos129(unsigned port){
        if(!cbq_range85(port))return;
        unsigned &o=qosOpen129[cbq_slot85(port)];
        if(o!=port)return;
        o=0;if(qosLive129)--qosLive129;++qosDel129;
    }
    // c129: Force outbound QOS 0x002B (BindDataPort) TLV 0x10 = {ep_type=4 (EMBEDDED), iface_id=1}, keeping TLV 0x11 = mux_id (1..4).
    static unsigned rewriteQos2B_129(uint8_t *sdu,unsigned sduLen,unsigned room,bool &rewrote){
        rewrote=false;
        if(!sdu||sduLen<7u||sduLen>room||cbq_rd16(sdu+5u)!=sduLen-7u||!shape90(sdu+7u,sduLen-7u))return 0u;
        uint32_t l11=0;
        const uint8_t *v11=cbq_tlv(sdu+7u,sduLen-7u,0x11u,&l11);
        if(!v11||l11!=1u||v11[0]<1u||v11[0]>4u)return 0u;
        static const uint8_t kEpEmbedded[8]={0x04,0x00,0x00,0x00,0x01,0x00,0x00,0x00};
        for(unsigned pos=7u;pos+3u<=sduLen;){
            const uint8_t t=sdu[pos];
            const unsigned l=cbq_rd16(sdu+pos+1u);
            if(pos+3u+l>sduLen)return 0u;
            if(t==0x10u){
                if(l!=8u)return 0u;
                if ((size_t)(8u) > __builtin_dynamic_object_size(sdu+pos+3u, 1)) {return 0u;} memcpy(sdu+pos+3u,kEpEmbedded,8u);
                rewrote=true;
                return sduLen;
            }
            pos+=3u+l;
        }
        if(sduLen+11u>room||(sduLen-7u)+11u>0xffffu)return 0u;
        memmove(sdu+18u,sdu+7u,sduLen-7u);
        sdu[7]=0x10u;sdu[8]=0x08u;sdu[9]=0x00u;
        memcpy(sdu+10u,kEpEmbedded,8u);
        sduLen+=11u;
        cbq_wr16(sdu+5u,sduLen-7u);
        rewrote=true;
        return sduLen;
    }
    static unsigned stripVendor80_129(uint8_t *q,unsigned len){
        unsigned w=7u,r=7u,cut=0u;
        while(r+3u<=len){
            const unsigned t=q[r],z=3u+cbq_rd16(q+r+1u);
            if(r+z>len)break;
            if(t>=0x80u)++cut;
            else{if(z>__builtin_dynamic_object_size(q+w,1))return 0u;if(w!=r)memmove(q+w,q+r,z);w+=z;}
            r+=z;
        }
        if(cut)cbq_wr16(q+5u,w-7u);
        return cut?w:len;
    }
    uint8_t effNasSysMode129(uint8_t sub)const{
        if(sub<2u&&(nasLastSysMode129[sub]==0x0cu||nasLastSysMode129[sub]==0x08u))return nasLastSysMode129[sub];
        if(sub==0u){
            if(radio96&(1u<<12))return 0x0cu;
            if(radio96&(1u<<8))return 0x08u;
        }
        return 0u;
    }
    uint8_t observeNasSysMode129(uint8_t sub,unsigned m,const uint8_t *p,unsigned n){
        if(sub>=2u||!p||n<7u||(p[0]!=2u&&p[0]!=4u))return 0u;
        if(p[0]==2u&&!success89(p,n))return 0u;
        uint8_t sm=0u;
        if(m==0x24u){
            uint32_t l=0;const uint8_t *v=cbq_tlv(p+7u,n-7u,1u,&l);
            if(v&&l>=6u&&v[0]==1u&&v[4]>=1u&&v[4]<=l-5u){
                for(unsigned j=0;j<v[4];++j){
                    const uint8_t r=v[5u+j];
                    if(r==0x0cu){sm=0x0cu;break;}
                    if(r==0x08u)sm=0x08u;
                }
            }
        }else if(m==0x4du||m==0x4eu){
            uint32_t l=0;const uint8_t *v=cbq_tlv(p+7u,n-7u,0x4cu,&l);
            if(v&&l==3u&&v[0]==2u)sm=0x0cu;
            else if((v=cbq_tlv(p+7u,n-7u,0x14u,&l))&&l==3u&&v[0]==2u)sm=0x08u;
        }
        if(sm!=0x08u&&sm!=0x0cu)return 0u;
        nasLastSysMode129[sub]=sm;
        if(imsEn129&&nasSeen73_129[sub]&&nasSentSm73_129[sub]!=sm)return sm;
        return 0u;
    }
    void emitProactiveNas74_129(uint8_t sub,uint8_t sm){
        if(!imsEn129||sub>=2u||(sm!=0x08u&&sm!=0x0cu))return;
        const uint8_t tlv74[12]={0x01u,9u,0u,sm,0x03u,0,0,0,0,0,0,0};
        bool any=false;
        for(unsigned k=0;k<CBQ_MAX_CLIENTS;++k){
            const auto &vc=b.client[k];
            if(!vc.used||vc.private_service||vc.service!=3u||vc.channel>=CBQ_CHANNELS)continue;
            const unsigned vPort=cbq_port85(&b,k);
            const uint8_t vSub=nasPoolEn128?getNasVirtSub128(k,vPort):(isSlot2Port125(vPort)?1u:0u);
            if(vSub!=sub)continue;
            const unsigned flen=cbq_private_indication(0x0074u,3u,vc.cid,tlv74,sizeof tlv74,out,sizeof out);
            if(flen){emit(vc.channel,flen);wipe89(out,flen);any=true;}
        }
        if(any){nasSentSm73_129[sub]=sm;++nasImsPrefPatch129;}
    }
    bool patchNasImsPref129(uint8_t sub,uint8_t *sdu,unsigned sduLen,uint8_t targetTlv){
        if(!imsEn129||sub>=2u||!sdu||sduLen<=7u)return false;
        const uint8_t effSm=effNasSysMode129(sub);
        for(unsigned pos=7u;pos+3u<=sduLen;){
            const uint8_t t=sdu[pos];
            const unsigned l=cbq_rd16(sdu+pos+1u);
            if(pos+3u+l>sduLen)break;
            if(t==targetTlv&&l==9u){
                uint8_t *v=sdu+pos+3u;
                const uint8_t curSm=v[0];
                const uint8_t targetSm=effSm?effSm:((curSm==0x08u||curSm==0x0cu)?curSm:0u);
                if(targetSm==0x08u||targetSm==0x0cu){
                    bool chg=false;
                    if(v[0]!=targetSm){v[0]=targetSm;chg=true;}
                    if((v[1]&0x03u)!=0x03u){v[1]|=0x03u;chg=true;}
                    if(chg)++nasImsPrefPatch129;
                    nasSentSm73_129[sub]=v[0];
                    return true;
                }
                return false;
            }
            pos+=3u+l;
        }
        return false;
    }
    NasPoolPort128 nasPool128[2];
    NasVirtCli128 nasVirt128[CBQ_MAX_CLIENTS];
    NasTxn128 nasTxn128[kNasTxnCap128];
    uint16_t nasNextTxn128, nasNextBindTxn128;
    uint32_t nasTxnSeq128;
    unsigned nasVirtPeak128, nasBindLocal128, nasPoolBindOk128, nasPoolBindErr128;
    unsigned nasTxnRemap128, nasTxnTimeout128, nasTxnAbandoned128, nasTxnMiss128;
    unsigned nasIndOrMerged128, nasIndNoSub128;

    // c132 Pack D-1: Per-subscription isolated network telemetry, NAS 0x004B, UIM 0x006E / PIN counters.
    struct SubNet132 {
        uint8_t reg;       // 0=notReg, 1=reg, 2=searching, 3=denied, 4=unknown, 0xff=unseen
        uint8_t rat;       // 0=NONE, 4=GSM, 5=UMTS, 8=LTE, 12=NR
        uint8_t csAttach, psAttach, roam;
        uint16_t mcc, mnc;
        unsigned srvCnt, ind24Cnt, rej68Cnt, lastRejDomain, lastRejCause, lastRejRat, lastMs;
    } subNet132[2];
    struct Nas4b132 {
        uint8_t wantMask, sentMask, ackMask, inFlight, retries;
        uint16_t txn;
        unsigned port, stepMs, txCnt, okCnt, errCnt, lastRes, lastErr, skipVoice;
    } nas4b132;
    unsigned uim6eSeen132, uim6eLastMap132, uimPinPass132, uimPinDeny132, secEfOk132;
    uint8_t voiceActive132, ddsSwitching132;
    unsigned activeDds132 = 1u;
    unsigned voiceActMs132;
    static const char *ratName132(uint8_t r){
        switch(r){
        case 0x0cu:return "NR";
        case 0x08u:return "LTE";
        case 0x05u:return "UMTS";
        case 0x04u:return "GSM";
        case 0x0bu:return "TDS";
        default:return "NONE";
        }
    }
    void observeSubNet132(uint8_t sub,unsigned m,const uint8_t *p,unsigned n){
        if(sub>=2u||!p||n<7u)return;
        auto &sn=subNet132[sub];
        if(m==0x24u&&((p[0]==2u&&success89(p,n))||p[0]==4u)){
            uint32_t l=0;const uint8_t *v=cbq_tlv(p+7u,n-7u,1u,&l);
            if(v&&l>=5u&&v[0]<=4u&&v[4]<=l-5u){
                if(sub==0u&&lpa133.hadActivity){
                    if(lpa133.prevS1Up&&v[0]!=1u){
                        if(s2StabEn136b&&(lpmActive127||(modeSeen89&&mode89!=0u))){++s2Stab136b.s1LpmDropFiltered;lpa133.prevS1Up=0u;}
                        else{++lpa133.slot1Drops;lpa133.prevS1Up=0u;}
                    }else if(v[0]==1u&&!stopped91&&(!s2StabEn136b||(!lpmActive127&&(!modeSeen89||mode89==0u)))){
                        lpa133.prevS1Up=1u;
                    }
                }
                sn.reg=v[0];sn.csAttach=v[1];sn.psAttach=v[2];
                if(v[4]>=1u)sn.rat=v[5];else sn.rat=0u;
                sn.lastMs=dMs(0);
                ++sn.srvCnt;
                if(p[0]==4u)++sn.ind24Cnt;
            }
            const uint8_t *vr=cbq_tlv(p+7u,n-7u,0x10u,&l);
            if(vr&&l==1u)sn.roam=vr[0];
            const uint8_t *vp=cbq_tlv(p+7u,n-7u,0x12u,&l);
            if(vp&&l>=4u){
                const uint16_t mcc=cbq_rd16(vp),mnc=cbq_rd16(vp+2u);
                if(mcc<=999u&&mnc<=999u){sn.mcc=mcc;sn.mnc=mnc;}
            }
        }else if((m==0x4du&&p[0]==2u&&success89(p,n))||(m==0x4eu&&p[0]==4u)){
            const uint8_t sm=effNasSysMode129(sub);
            if(sm&&(sn.rat==0u||sm==0x0cu||sm==0x08u))sn.rat=sm;
            sn.lastMs=dMs(0);
        }else if(m==0x68u&&p[0]==4u){
            ++sn.rej68Cnt;sn.lastMs=dMs(0);
            uint32_t l=0;
            const uint8_t *v1=cbq_tlv(p+7u,n-7u,1u,&l);if(v1&&l==1u)sn.lastRejDomain=v1[0];
            const uint8_t *v2=cbq_tlv(p+7u,n-7u,2u,&l);if(v2&&l==1u)sn.lastRejCause=v2[0];
            const uint8_t *v3=cbq_tlv(p+7u,n-7u,3u,&l);if(v3&&l==1u)sn.lastRejRat=v3[0];
        }
    }
    void observeVoice132(unsigned m,const uint8_t *p,unsigned n,bool fromHost){
        if(!p||n<7u)return;
        const unsigned now=dMs(0);
        if(fromHost){
            if(m==0x20u||m==0x22u){voiceActive132=1u;voiceActMs132=now?now:1u;}
            else if(m==0x21u){voiceActive132=0u;voiceActMs132=0u;}
            return;
        }
        if(p[0]==4u&&m==0x2eu){
            // QMI VOICE ALL_CALL_STATUS_IND: TLV 0x01 = {u8 num_calls, struct(call_id, call_state, ...)}
            uint32_t l=0;const uint8_t *v=cbq_tlv(p+7u,n-7u,1u,&l);
            if(v&&l>=1u){
                const unsigned nc=v[0];
                bool anyAct=false;
                for(unsigned k=0;k<nc&&1u+k*8u+2u<=l;++k){
                    const uint8_t cst=v[1u+k*8u+1u];
                    if(cst>=1u&&cst<=7u&&cst!=8u)anyAct=true;
                }
                voiceActive132=anyAct?1u:0u;
                voiceActMs132=anyAct?(now?now:1u):0u;
            }
        }
    }
    bool voiceBusy132()const{
        if(mediaBusy87(dMs(0)))return true;
        if(!voiceActive132)return false;
        const unsigned now=dMs(0);
        if(voiceActMs132&&now-voiceActMs132>180000u)return false;
        return true;
    }
    __attribute__((noinline)) void releaseNasPool128(uint8_t sub){
        auto &np=nasPool128[sub];
        if(np.slot1){
            const unsigned ps=np.slot1-1u;
            if(ps<CBQ_MAX_CLIENTS&&b.client[ps].used&&b.client[ps].channel==CBQ_INTERNAL&&b.client[ps].service==3u){
                for(unsigned k=0;k<count;++k){
                    auto &j=jobs[(head+k)%256];
                    if(j.r.local_port==np.port)j.r.cid=0;
                }
                cbq_client_free(&b,ps);
            }
        }
        np={};
    }
    void retireNasPoolSub132(uint8_t sub){
        if(sub>=2u)return;
        releaseNasPool128(sub);
        if(sub==1u&&s2RoamEn134){s2Roam134.boundPort=0u;if(!s2Roam134.bounceBusy){s2Roam134.step=S2Idle134;s2Roam134.needInit=1u;}}
        for(unsigned i=0;i<kNasTxnCap128;++i)if(nasTxn128[i].used&&nasTxn128[i].sub==sub){
            replyNasUnavail128(nasTxn128[i]);nasTxn128[i]={};
        }
        prune91();
    }
    bool sendNas4b132(uint8_t mask){
        if(stopped91||(mask!=1u&&mask!=3u)||count>=256u)return false;
        auto *srv=cbq_server_find(&b,3u);
        if(!srv)return false;
        unsigned p0=0u;
        uint16_t txn=0u;
        uint8_t ch=CBQ_INTERNAL,cid=0u;
        if(nasPoolEn128){
            if(!nasPool128[0].slot1||nasPool128[0].bindState!=2u)return false;
            p0=nasPool128[0].port;
            const unsigned ps=nasPool128[0].slot1-1u;
            if(ps>=CBQ_MAX_CLIENTS||!b.client[ps].used||cbq_port85(&b,ps)!=p0)return false;
            cid=b.client[ps].cid;
            txn=allocNasMuxTxn128(0u,true,ps,p0,CBQ_INTERNAL,cid,0u,0x004bu);
            ++nasPool128[0].txCnt;
            auto &j=jobs[(head+count++)%256];
            j.r={CBQ_TO_MODEM,18u,srv->node,srv->port,p0,ch,3u,cid};
            // SM8550 IDL verified: NAS 0x004B TLV 0x14 = u64 active_subs_mask (8 bytes LE).
            const uint8_t sdu4b[18]={
                0x00u,(uint8_t)txn,(uint8_t)(txn>>8),0x4bu,0x00u,0x0bu,0x00u,
                0x14u,0x08u,0x00u,mask,0,0,0,0,0,0,0
            };
            memcpy(j.sdu,sdu4b,sizeof sdu4b);
        }else{
            const uint8_t tlv14[11]={0x14u,0x08u,0x00u,mask,0,0,0,0,0,0,0};
            txn=(uint16_t)(0xF4F0u+(nas4b132.txCnt&0x0fu));
            p0=nasSendTlv125(0u,0x004bu,txn,tlv14,sizeof tlv14);
            if(!p0)return false;
        }
        nas4b132.sentMask=mask;
        nas4b132.inFlight=1u;
        nas4b132.txn=txn;
        nas4b132.port=p0;
        nas4b132.stepMs=dMs(0)?dMs(0):1u;
        ++nas4b132.txCnt;
        return true;
    }
    bool replyNas4bNonPool132(unsigned dp,const uint8_t *p,unsigned n){
        if(!nas4b132.inFlight||p[0]!=2u||dp!=nas4b132.port)return false;
        const uint16_t txn=cbq_rd16(p+1u),m=cbq_rd16(p+3u);
        if(m!=0x004bu||txn!=nas4b132.txn)return false;
        replyNas4b132(p,n);
        return true;
    }
    void workNas4b132(){
        if(stopped91)return;
        if(!dsdsEn132&&!nas4b132.wantMask&&!nas4b132.inFlight)return;
        const unsigned now=dMs(0);
        if(nas4b132.inFlight){
            if(now-nas4b132.stepMs>=4000u){
                nas4b132.inFlight=0u;
                ++nas4b132.errCnt;
            }
            return;
        }
        if(s2RoamEn134&&s2Roam134.bounceBusy)return;
        if(dsdsEn132){
            if(tape.seen92&&tape.latest92.secondary==2u&&tape.states[1]==1u){
                nas4b132.wantMask=0x03u;
            }
        }
        if(!nas4b132.wantMask||nas4b132.ackMask==nas4b132.wantMask)return;
        if(nas4b132.retries>=3u)return;
        if(!modeSeen89||mode89!=0u)return;
        if(s2StabEn136b&&(lpmActive127||ddsSwitching132||uiDds135.valid||wmsSmsWin128||u125Busy136b(now)||s2Stab136b.s1Step!=0u))return;
        if(voiceBusy132()){++nas4b132.skipVoice;return;}
        if(nasPoolEn128){
            if(!nasPool128[0].slot1||nasPool128[0].bindState!=2u)return;
            if(sendNas4b132(nas4b132.wantMask))++nas4b132.retries;
        }else{
            if(sendNas4b132(nas4b132.wantMask))++nas4b132.retries;
        }
    }
    void replyNas4b132(const uint8_t *p,unsigned n){
        uint32_t l=0;const uint8_t *vr=cbq_tlv(p+7u,n-7u,2u,&l);
        const unsigned res=vr&&l==4u?cbq_rd16(vr):0xffffu,err=vr&&l==4u?cbq_rd16(vr+2u):0xffffu;
        nas4b132.lastRes=res;nas4b132.lastErr=err;nas4b132.inFlight=0u;
        if(res==0u||err==0x1au){
            nas4b132.ackMask=nas4b132.sentMask;
            nas4b132.retries=0u;
            ++nas4b132.okCnt;
        }else{
            ++nas4b132.errCnt;
        }
    }
    // c134: Slot 2 eSIM roaming attach, persistent NAS 0x0003 re-registration, zero-EFS NAS 0x0034/0x0033/0x0022,
    // automatic SUB2 NAS 0x004B (0x01->0x03) POWER_SAVE wake bounce, and read-only s2diag134 telemetry (0 PII).
    // Strictly gated by s2RoamEn134 (0 = byte-for-byte parity vs .before134).
    enum S2RoamStep134 : uint8_t {
        S2Idle134 = 0,
        S2WaitInd03_134 = 1,
        S2WaitPre34_134 = 2,
        S2WaitSet33_134 = 3,
        S2WaitPost34_134 = 4,
        S2WaitReg22_134 = 5,
        S2WaitRefresh_134 = 6,
        S2Done134 = 7,
        S2WaitBounceOff134 = 8,
        S2BounceWait134 = 9,
        S2WaitBounceOn134 = 10
    };
    uint32_t nasIndSavedMask134[2][4] = {};
    struct S2Roam134 {
        uint8_t step, needInit, lteOnly, lteFbDone, reg22Done, set33Slim, sawNrRej, refreshSent;
        uint8_t manualAction; // 0=none, 1=kick(auto), 2=lte, 3=nr, 4=reg22, 5=pref34, 6=bounce
        uint8_t prefValid, netSelPref, srvStatus, srvCap, lteSrvSt, nrSrvSt, sigValid;
        uint8_t lastRejRat, lastRejDomain, lastRejCause;
        uint8_t simAvail, bounceBusy, bounceDone, sawOffMode;
        uint16_t modePref, roamPref, disabledModes, lastRejMcc, lastRejMnc;
        uint32_t srvDomain, regRestrict, usagePref, voiceDomain;
        int16_t lteRsrp, nrRsrp, rssi;
        unsigned boundPort, stepMs, doneMs, nrRejMs;
        unsigned rounds, ind03Ok, ind03Err, pref34Ok, pref34Err;
        unsigned nas33Ok, nas33Err, nas33Deny, reg22Ok, reg22Err;
        unsigned ind24Cnt, ind4eCnt, ind4fCnt, ind51Cnt, rej68Cnt;
        unsigned lastRes, lastErr, epoch, bounceCnt;
    } s2Roam134 = {};
    // c136b: Generic multi-cause reject avoidance (pure RAM, 0 EFS / 0 EF_FPLMN),
    // bounded cooldown self-heal for Slot 2, Slot 1 isolation & conservative NO_SERVICE guardrail.
    static constexpr unsigned kS2RejFbDelayMs136b = 2000u;
    static constexpr unsigned kS2NoSrvHealMs136b = 35000u;
    static constexpr unsigned kS2BounceCoolMs136b = 60000u;
    static constexpr unsigned kS2FullResetMs136b = 30000u;
    static constexpr uint8_t  kS2HealMax136b = 3u;
    static constexpr unsigned kS1NoSrvGuardMs136b = 45000u;
    static constexpr unsigned kS1GuardCoolMs136b = 60000u;
    static constexpr unsigned kS1FullResetMs136b = 30000u;
    static constexpr uint8_t  kS1GuardMax136b = 3u;
    struct S2Stab136b {
        uint16_t rejPlmnMcc, rejPlmnMnc;
        uint8_t rejStreak, rejPostLteStreak, lastCause, lastRat, ltePending, rejBouncePending;
        unsigned lastRejMs, lastLteFbMs, rejLteFbCnt, rejBounceCnt;
        uint8_t healCount, healActive;
        unsigned noSrvSinceMs, fullSinceMs, lastBounceMs, healCnt, healResetCnt, profileSyncCnt;
        uint8_t s1Step, s1GuardUsed, s1SawOffMode;
        unsigned s1NoSrvSinceMs, s1FullSinceMs, s1LastGuardMs, s1StepMs, s1GuardCnt;
        unsigned s1Reg22Ok, s1Reg22Err, s1Set33Ok, s1Set33Err, s1LpmDropFiltered;
        uint8_t lastVinylDenySub, lastVinylDenyLen;
        unsigned vinylDeny0x1000Cnt, set33MinOk;
    } s2Stab136b = {};
    // nm-r84 b2 (fix84 bits 0x04/0x08/0x10/0x20/0x80): pure RAM, telemetry 0 PII.
    static constexpr unsigned kLteRetryMs84 = 600000u;     // NR re-try after 10 min stable LTE, x2 each retry (cap x16)
    static constexpr unsigned kLtePlmnMinMs84 = 60000u;
    static constexpr unsigned kHealStableMs84 = 600000u;   // heal budget refills only after 10 min full service
    static constexpr unsigned kHealTotalMax84 = 8u;
    struct S84 {
        uint8_t autoLte, nrRestore, s1PrefOk, s1NetSel;
        uint16_t regMcc, regMnc, s1Mode;
        unsigned fbMs, lteFullSince, lteRetry, lteClrLpm, lteClrPlmn, lteClrTimer, nrRestoreOk;
        unsigned healTotal, healTotalReset, bounceAbort;
        unsigned s1PrefMs, s1ReadOk, s1ReadErr, s1ReadBad, s1SkipManual, s1ModeUsed, rej68NoPlmn;
    } s84 = {};
    bool healRoom84(const S2Stab136b &st)const{
        return st.healCount<kS2HealMax136b&&(!pdxFix84(8u)||s84.healTotal<kHealTotalMax84);
    }
    unsigned coolMs84()const{
        if(!pdxFix84(8u))return kS2BounceCoolMs136b;
        const unsigned sh=s84.healTotal<4u?s84.healTotal:4u;
        return kS2BounceCoolMs136b<<sh;
    }
    void noteLteFb84(unsigned now){
        s84.autoLte=1u;s84.fbMs=now;s84.lteFullSince=0u;s84.regMcc=0u;s84.regMnc=0u;
    }
    bool ltePlmnMoved84(unsigned now)const{
        return s84.regMcc&&subNet132[1].mcc&&(subNet132[1].mcc!=s84.regMcc||subNet132[1].mnc!=s84.regMnc)&&
               s84.fbMs&&now>=s84.fbMs&&now-s84.fbMs>=kLtePlmnMinMs84;
    }
    bool lteRecoverDue84(unsigned now)const{
        if(!pdxFix84(4u)||!s84.autoLte)return false;
        const auto &r=s2Roam134;
        if(!r.lteOnly||r.step!=S2Done134||subNet132[1].reg!=1u||r.bounceBusy)return false;
        if(ltePlmnMoved84(now))return true;
        const unsigned sh=s84.lteRetry<4u?s84.lteRetry:4u;
        return s84.lteFullSince&&now>=s84.lteFullSince&&now-s84.lteFullSince>=(kLteRetryMs84<<sh);
    }
    void clearLteOnly84(unsigned why){
        auto &r=s2Roam134;
        r.lteOnly=0u;r.lteFbDone=0u;r.set33Slim=0u;r.sawNrRej=0u;r.nrRejMs=0u;r.needInit=1u;
        s84.autoLte=0u;s84.nrRestore=1u;s84.lteFullSince=0u;
        if(why==0u)++s84.lteClrLpm;
        else{if(why==1u)++s84.lteClrPlmn;else ++s84.lteClrTimer;if(s84.lteRetry<255u)++s84.lteRetry;}
        if(s2StabEn136b){auto &st=s2Stab136b;st.ltePending=0u;st.rejStreak=0u;st.rejPostLteStreak=0u;st.rejBouncePending=0u;}
    }
    bool lteRecover84(unsigned now){
        if(!pdxFix84(4u)||!s84.autoLte)return false;
        const auto &r=s2Roam134;
        if(!r.lteOnly){s84.autoLte=0u;return false;}
        const bool full=(subNet132[1].reg==1u&&r.srvStatus==2u);
        if(full){
            if(!s84.lteFullSince)s84.lteFullSince=now;
            if(!s84.regMcc&&subNet132[1].mcc){s84.regMcc=subNet132[1].mcc;s84.regMnc=subNet132[1].mnc;}
        }else s84.lteFullSince=0u;
        if(!lteRecoverDue84(now))return false;
        clearLteOnly84(ltePlmnMoved84(now)?1u:2u);
        return true;
    }
    static inline bool isMultiRejCause136b(uint8_t c){
        return c==11u||c==12u||c==13u||c==14u||c==15u;
    }
    static inline bool isPostLteBounceCause136b(uint8_t c){
        return c==11u||c==12u||c==13u||c==15u;
    }
    bool lpaBusy136b()const{
        if(!lpaEn133)return false;
        if(lpa133.rebindPending||lpa133.activeSlot1||lpa133.step!=Lpa133::StepIdle||
           lpa133.chOpen||lpa133.session!=Lpa133::SessNone||lpa133.donePending||isdrExtBusy133)return true;
        for(unsigned i=0;i<Lpa133::kJobs;++i)if(lpa133.jobs[i].state!=Lpa133::JobFree)return true;
        return false;
    }
    // Only a live, idle, query-only lease is independent of data setup.
    bool lpaIdleBatch136b()const{
        const auto &l=lpa133;
        if(!lpaEn133||!batchReadOnly84||l.session!=Lpa133::SessBatch||!l.chOpen||!l.chId||
           l.rebindPending||sec132.rebind133||l.activeSlot1||l.step!=Lpa133::StepIdle||
           l.waitMsg||l.donePending||isdrExtBusy133||(int32_t)(l.sessDeadline-dMs(0))<=0||
           cbq_client_find(&b,l.sessCh,Lpa133::kSvcVinyl,l.sessCid)<0)return false;
        for(const auto &j:l.jobs)if(j.state!=Lpa133::JobFree)return false;
        return true;
    }
    bool lpaWriteOrActive136b()const{
        if(isdrExtBusy133||sec132.rebind133||lpa133.rebindPending||lpa133.waitMsg)return true;
        return lpaBusy136b()&&!lpaIdleBatch136b();
    }
    void clearAuto84(){
        a126EarlyHold84=a126Arming84=0u;
        armingAt84=0;
    }
    bool protectedAuto84()const{
        return stopped91||restart94||down95||resetRequest92||lastResetReq132||cycles96||
            firstReset91||firstConfig92||firstPush92||abort91[0]||abort91[1]||absent90||
            lpaWriteOrActive136b()||voiceBusy132()||ddsSwitching132;
    }
    bool u125Busy136b(unsigned now)const{
        return u125.stage!=U125Idle&&now>=u125.stageMs&&now-u125.stageMs<5000u;
    }
    bool s2BounceSafe136b()const{
        if(nas4b132.inFlight||voiceBusy132()||lpa133.rebindPending)return false;
        const unsigned now=dMs(0);
        // Bound deferral even if the auto pump is suspended or NAS needs recovery.
        if(a126Arming84 && now-armingAt84<8000u)return false;
        if(!s2StabEn136b)return true;
        if(lpaBusy136b()||ddsSwitching132||uiDds135.valid||wmsSmsWin128||
           u125Busy136b(now)||lpmActive127||!modeSeen89||mode89!=0u||s2Stab136b.s1Step!=0u)return false;
        return true;
    }
    bool s2CoolOk136b(unsigned now)const{
        return !s2Stab136b.lastBounceMs||(now>=s2Stab136b.lastBounceMs&&now-s2Stab136b.lastBounceMs>=coolMs84());
    }
    void setS2Stab136b(bool on){
        const uint8_t next=on?1u:0u;
        if(s2StabEn136b==next)return;
        s2StabEn136b=next;
        if(!next){
            auto &st=s2Stab136b;
            st.ltePending=0u;st.rejBouncePending=0u;st.healActive=0u;
            st.noSrvSinceMs=0u;st.fullSinceMs=0u;
            st.s1Step=0u;st.s1NoSrvSinceMs=0u;st.s1FullSinceMs=0u;
            for(unsigned i=0;i<kNasTxnCap128;++i){
                auto &e=nasTxn128[i];
                if(e.used&&e.internal&&e.sub==0u&&(e.msg==0x0022u||e.msg==0x0033u))e={};
            }
        }
    }
    void updateS2StabTimers136b(unsigned now){
        if(!s2StabEn136b||!s2RoamEn134||!dsdsEn132||stopped91)return;
        auto &r=s2Roam134;
        auto &st=s2Stab136b;
        if(lpmActive127||(modeSeen89&&mode89!=0u)){
            st.noSrvSinceMs=0u;st.fullSinceMs=0u;st.ltePending=0u;st.rejBouncePending=0u;
            return;
        }
        if(!modeSeen89||!tape.seen92||tape.latest92.secondary!=2u||tape.states[1]!=1u){
            st.noSrvSinceMs=0u;st.fullSinceMs=0u;
            return;
        }
        const bool s2Full=(subNet132[1].reg==1u&&r.srvStatus==2u);
        if(s2Full){
            st.noSrvSinceMs=0u;
            st.ltePending=0u;st.rejBouncePending=0u;
            st.rejStreak=0u;st.rejPostLteStreak=0u;
            if(!st.fullSinceMs)st.fullSinceMs=now;
            else if(now>=st.fullSinceMs&&now-st.fullSinceMs>=kS2FullResetMs136b){
                if(st.healCount>0u){st.healCount=0u;++st.healResetCnt;}
                if(pdxFix84(8u)&&s84.healTotal&&now-st.fullSinceMs>=kHealStableMs84){s84.healTotal=0u;++s84.healTotalReset;}
            }
            return;
        }
        st.fullSinceMs=0u;
        const bool stuckNoSrv=(subNet132[1].reg!=1u)&&(r.srvStatus==0u||r.srvStatus==4u||r.lteSrvSt==4u||r.nrSrvSt==4u);
        const bool simReady=(tape.sec132.state==7u&&r.simAvail==1u);
        if(stuckNoSrv&&simReady&&!r.bounceBusy){
            if(!st.noSrvSinceMs&&r.step==S2Done134)st.noSrvSinceMs=now;
        }else{
            st.noSrvSinceMs=0u;
        }
    }

    void observeS2Pref34_134(const uint8_t *p,unsigned n){
        if(!p||n<7u||p[0]!=2u||!success89(p,n)||!shape90(p+7u,n-7u))return;
        auto &r=s2Roam134;
        uint32_t l=0;const uint8_t *v=nullptr;
        if((v=cbq_tlv(p+7u,n-7u,0x11u,&l))&&l==2u)r.modePref=cbq_rd16(v);
        if((v=cbq_tlv(p+7u,n-7u,0x14u,&l))&&l==2u)r.roamPref=cbq_rd16(v);
        if((v=cbq_tlv(p+7u,n-7u,0x16u,&l))&&l>=1u)r.netSelPref=v[0];
        if((v=cbq_tlv(p+7u,n-7u,0x18u,&l))&&l==4u)r.srvDomain=rd32_125(v);
        if((v=cbq_tlv(p+7u,n-7u,0x1du,&l))&&l==4u)r.regRestrict=rd32_125(v);
        if((v=cbq_tlv(p+7u,n-7u,0x1fu,&l))&&l==4u)r.usagePref=rd32_125(v);
        if((v=cbq_tlv(p+7u,n-7u,0x20u,&l))&&l==4u)r.voiceDomain=rd32_125(v);
        if((v=cbq_tlv(p+7u,n-7u,0x22u,&l))&&l==2u)r.disabledModes=cbq_rd16(v);
        r.prefValid=1u;
    }
    void observeS2Net134(unsigned m,const uint8_t *p,unsigned n){
        if(!p||n<7u||!shape90(p+7u,n-7u))return;
        auto &r=s2Roam134;
        uint32_t l=0;const uint8_t *v=nullptr;
        if(m==0x24u&&((p[0]==2u&&success89(p,n))||p[0]==4u)){
            if(p[0]==4u)++r.ind24Cnt;
            if((v=cbq_tlv(p+7u,n-7u,0x22u,&l))&&l>=2u){r.srvStatus=v[0];r.srvCap=v[1];}
        }else if((m==0x4du&&p[0]==2u&&success89(p,n))||(m==0x4eu&&p[0]==4u)){
            if(m==0x4eu&&p[0]==4u)++r.ind4eCnt;
            if((v=cbq_tlv(p+7u,n-7u,0x14u,&l))&&l>=1u)r.lteSrvSt=v[0];
            if((v=cbq_tlv(p+7u,n-7u,0x4cu,&l))&&l>=1u)r.nrSrvSt=v[0];
            if((v=cbq_tlv(p+7u,n-7u,0x28u,&l))&&l==4u)r.simAvail=(rd32_125(v)==1u)?1u:0u;
        }else if((m==0x4fu&&p[0]==2u&&success89(p,n))||(m==0x51u&&p[0]==4u)){
            if(m==0x4fu&&p[0]==2u)++r.ind4fCnt;
            if(m==0x51u&&p[0]==4u)++r.ind51Cnt;
            if((v=cbq_tlv(p+7u,n-7u,0x14u,&l))&&l==6u){
                const int8_t rssiVal=(int8_t)v[0];
                const int16_t rsrpVal=(int16_t)cbq_rd16(v+2u);
                if(rssiVal>-125&&rssiVal<0){r.rssi=rssiVal;r.sigValid|=4u;}
                if(rsrpVal>-160&&rsrpVal<0){r.lteRsrp=rsrpVal;r.sigValid|=1u;}
            }
            if((v=cbq_tlv(p+7u,n-7u,0x17u,&l))&&l==4u){
                const int16_t nrVal=(int16_t)cbq_rd16(v);
                if(nrVal>-160&&nrVal<0){r.nrRsrp=nrVal;r.sigValid|=2u;}
            }
            if((v=cbq_tlv(p+7u,n-7u,0x13u,&l))&&l>=1u){
                const int8_t wVal=(int8_t)v[0];
                if(wVal>-125&&wVal<0){r.rssi=wVal;r.sigValid|=4u;}
            }else if((v=cbq_tlv(p+7u,n-7u,0x12u,&l))&&l>=1u){
                const int8_t gVal=(int8_t)v[0];
                if(gVal>-125&&gVal<0){r.rssi=gVal;r.sigValid|=4u;}
            }
        }else if(m==0x68u&&p[0]==4u){
            ++r.rej68Cnt;
            uint8_t rejRat=r.lastRejRat,rejCause=r.lastRejCause;
            uint16_t rejMcc=r.lastRejMcc,rejMnc=r.lastRejMnc;
            if((v=cbq_tlv(p+7u,n-7u,0x01u,&l))&&l==1u){r.lastRejRat=v[0];rejRat=v[0];}
            if((v=cbq_tlv(p+7u,n-7u,0x02u,&l))&&l==1u)r.lastRejDomain=v[0];
            if((v=cbq_tlv(p+7u,n-7u,0x03u,&l))&&l==1u){r.lastRejCause=v[0];rejCause=v[0];}
            if((v=cbq_tlv(p+7u,n-7u,0x10u,&l))&&l>=4u){
                const uint16_t mcc=cbq_rd16(v),mnc=cbq_rd16(v+2u);
                if(mcc<=999u&&mnc<=999u){r.lastRejMcc=mcc;r.lastRejMnc=mnc;rejMcc=mcc;rejMnc=mnc;}
            }else if(pdxFix84(0x80u)){
                // nm-r84 b2: no PLMN TLV -> attribute to the camped PLMN (0 = unknown), never to a stale old reject.
                rejMcc=subNet132[1].mcc;rejMnc=subNet132[1].mnc;++s84.rej68NoPlmn;
            }
            const unsigned now=dMs(0)?dMs(0):1u;
            if(r.lastRejRat==0x0cu&&(r.lastRejCause==27u||r.lastRejCause==11u||r.lastRejCause==15u||
                                     r.lastRejCause==7u||r.lastRejCause==3u||r.lastRejCause==2u)){
                r.sawNrRej=1u;
                r.nrRejMs=now;
            }
            if(s2StabEn136b){
                auto &st=s2Stab136b;
                const bool s2Full=(subNet132[1].reg==1u&&r.srvStatus==2u);
                if(isMultiRejCause136b(rejCause)||rejCause==27u){
                    st.lastCause=rejCause;st.lastRat=rejRat;
                }
                if(!s2Full&&(isMultiRejCause136b(rejCause)||rejCause==27u)){
                    st.lastRejMs=now;
                    const bool samePlmn=(rejMcc!=0u&&st.rejPlmnMcc==rejMcc&&st.rejPlmnMnc==rejMnc)||
                                        (rejMcc==0u&&st.rejPlmnMcc==0u&&st.rejStreak>0u);
                    if(!samePlmn){
                        st.rejPlmnMcc=rejMcc;st.rejPlmnMnc=rejMnc;
                        st.rejStreak=1u;st.rejPostLteStreak=0u;
                    }else if(st.rejStreak<255u){
                        ++st.rejStreak;
                    }
                    const bool hasNrMode=(r.lteOnly==0u)||(r.prefValid&&(r.modePref&0x0040u)!=0u);
                    const bool fbCool=(!st.lastLteFbMs||(now>=st.lastLteFbMs&&now-st.lastLteFbMs>=15000u));
                    if(hasNrMode&&(!r.lteFbDone||fbCool)){
                        if((isMultiRejCause136b(rejCause)&&st.rejStreak>=2u)||rejCause==27u){
                            st.ltePending=1u;
                        }
                    }else if(r.lteOnly!=0u&&isPostLteBounceCause136b(rejCause)){
                        if(st.rejPostLteStreak<255u)++st.rejPostLteStreak;
                        if(st.rejPostLteStreak>=2u)st.rejBouncePending=1u;
                    }
                }
            }
        }
        if(s2StabEn136b)updateS2StabTimers136b(dMs(0)?dMs(0):1u);
    }
    void onS2ProfileChanged134(){
        auto &r=s2Roam134;
        ++r.epoch;
        r.step=S2Idle134;
        r.needInit=1u;
        r.lteOnly=0u;
        r.lteFbDone=0u;
        r.reg22Done=0u;
        r.set33Slim=0u;
        r.sawNrRej=0u;
        r.refreshSent=0u;
        r.simAvail=0u;
        r.bounceBusy=0u;
        r.bounceDone=0u;
        r.boundPort=0u;
        r.stepMs=0u;
        r.doneMs=0u;
        r.nrRejMs=0u;
        r.sigValid=0u;
        r.srvStatus=0u;
        r.srvCap=0u;
        r.lteSrvSt=0u;
        r.nrSrvSt=0u;
        subNet132[1].reg=0u;
        subNet132[1].rat=0u;
        subNet132[1].mcc=0u;
        subNet132[1].mnc=0u;
        if(s2StabEn136b){
            auto &st=s2Stab136b;
            st.rejPlmnMcc=0u;st.rejPlmnMnc=0u;
            st.rejStreak=0u;st.rejPostLteStreak=0u;
            st.ltePending=0u;st.rejBouncePending=0u;
            st.lastRejMs=0u;st.lastLteFbMs=0u;
            st.healCount=0u;st.healActive=0u;
            st.noSrvSinceMs=0u;st.fullSinceMs=0u;st.lastBounceMs=0u;
            ++st.profileSyncCnt;
        }
        s84.autoLte=0u;s84.nrRestore=0u;s84.lteRetry=0u;s84.lteFullSince=0u;s84.healTotal=0u;
    }
    void setS2Roam134(bool en){
        const uint8_t next=en?1u:0u;
        if(s2RoamEn134==next)return;
        s2RoamEn134=next;
        if(!next){
            if(s2Roam134.bounceBusy){
                s2Roam134.bounceBusy=0u;
                if(dsdsEn132&&tape.seen92&&tape.latest92.secondary==2u&&tape.states[1]==1u){
                    nas4b132.wantMask=0x03u;nas4b132.retries=0u;
                }
            }
            s2Roam134.step=S2Idle134;
            s2Roam134.manualAction=0u;
            s2Roam134.needInit=0u;
            for(unsigned i=0;i<kNasTxnCap128;++i){
                auto &e=nasTxn128[i];
                if(e.used&&e.internal&&e.sub==1u&&e.msg!=0x0045u)e={};
            }
        }else{
            s2Roam134.needInit=1u;
        }
    }
    void triggerS2Action134(uint8_t act){
        if(!s2RoamEn134||stopped91)return;
        auto &r=s2Roam134;
        if(r.bounceBusy)return;
        r.manualAction=act;
        if(act==1u){r.lteOnly=0u;r.set33Slim=0u;}
        else if(act==2u){r.lteOnly=1u;r.lteFbDone=1u;r.set33Slim=0u;s84.autoLte=0u;}
        else if(act==3u){r.lteOnly=0u;r.set33Slim=0u;}
        else if(act==6u){r.bounceDone=0u;}
        if(r.step==S2Done134)r.step=S2Idle134;
    }
    bool startS2Bounce134(unsigned now){
        if(!s2BounceSafe136b())return false;
        auto &r=s2Roam134;
        r.bounceBusy=1u;
        r.bounceDone=1u;
        ++r.bounceCnt;
        if(s2StabEn136b)s2Stab136b.lastBounceMs=now;
        retireNasPoolSub132(1u);
        nas4b132.wantMask=0x01u;nas4b132.retries=0u;
        r.step=S2WaitBounceOff134;r.stepMs=now;
        if(!sendNas4b132(0x01u)){
            r.bounceBusy=0u;
            nas4b132.wantMask=0x03u;nas4b132.retries=0u;
            r.step=S2Done134;r.doneMs=now;
            return false;
        }
        return true;
    }
    __attribute__((noinline)) bool sendPoolNas128(uint8_t sub,uint16_t msg,const uint8_t *tlvs,unsigned len){
        if(!nasPoolEn128||stopped91||count>=255u)return false;
        auto *srv=cbq_server_find(&b,3u);
        if(!srv||len>sizeof jobs[0].sdu-7u||(len&&!tlvs))return false;
        auto &np=nasPool128[sub];
        if(!np.slot1||np.bindState!=2u)return false;
        const unsigned ps=np.slot1-1u;
        if(ps>=CBQ_MAX_CLIENTS||!b.client[ps].used||b.client[ps].channel!=CBQ_INTERNAL||b.client[ps].service!=3u)return false;
        const uint16_t txn=allocNasMuxTxn128(sub,true,ps,np.port,CBQ_INTERNAL,b.client[ps].cid,0u,msg);
        auto &j=jobs[(head+count++)%256];
        j.r={CBQ_TO_MODEM,(uint32_t)(7u+len),srv->node,srv->port,np.port,CBQ_INTERNAL,3u,b.client[ps].cid};
        j.sdu[0]=0u;cbq_wr16(j.sdu+1u,txn);cbq_wr16(j.sdu+3u,msg);cbq_wr16(j.sdu+5u,len);
        if(len)memcpy(j.sdu+7u,tlvs,len);
        ++np.txCnt;
        return true;
    }
    bool sendS2Nas134(uint16_t msg,const uint8_t *tlvs,unsigned len){
        return s2RoamEn134&&dsdsEn132&&sendPoolNas128(1u,msg,tlvs,len);
    }
    bool sendS2Ind03_134(){
        uint32_t mask[4]={};
        for(unsigned w=0;w<4u;++w)mask[w]=nasIndSavedMask134[1][w]|nasPool128[1].indRegMask[w];
        // Essential Slot 2 indications: 0x10 sys_sel_pref, 0x13 serving_system, 0x15 sub_info,
        // 0x18 sys_info, 0x19 sig_info, 0x1e plmn_name.
        static const uint8_t reqTags[]={0x10u,0x13u,0x15u,0x18u,0x19u,0x1eu};
        for(unsigned k=0;k<sizeof reqTags;++k){
            const unsigned t=reqTags[k];
            mask[t>>5]|=(1u<<(t&31u));
        }
        uint8_t buf[240];
        unsigned len=0u;
        for(unsigned t=0x10u;t<0x80u&&len+4u<=230u;++t){
            if(t==0x21u||t==0x3fu)continue; // 0x21 is 2B struct appended below; 0x3f stripped by strip102f
            if(mask[t>>5]&(1u<<(t&31u))){
                buf[len++]=(uint8_t)t;buf[len++]=1u;buf[len++]=0u;buf[len++]=1u;
                nasPool128[1].indRegMask[t>>5]|=(1u<<(t&31u));
            }
        }
        // TLV 0x21 (Network Reject Info): {enable_net_rej_ind=1, suppress_sys_info_ind=0}
        buf[len++]=0x21u;buf[len++]=2u;buf[len++]=0u;buf[len++]=1u;buf[len++]=0u;
        return sendS2Nas134(0x0003u,buf,len);
    }
    bool sendS2Set33_134(bool lteOnly,bool slim){
        // Strictly zero-EFS (TLV 0x17 = 0x00 POWER_CYCLE):
        // 0x11 mode_pref (u16), 0x14 roam_pref (u16=0x00FF ANY), 0x16 net_sel (5B AUTO),
        // 0x17 change_duration (u8=0 POWER_CYCLE), 0x18 srv_domain (u32=2 CS_PS),
        // [optional] 0x1F reg_restriction (u32=0 UNRESTRICTED).
        const uint16_t mp=lteOnly?0x001cu:0x005cu;
        const uint8_t tlvs[36]={
            0x11u,0x02u,0x00u,(uint8_t)mp,(uint8_t)(mp>>8),
            0x14u,0x02u,0x00u,0xffu,0x00u,
            0x16u,0x05u,0x00u,0x00u,0x00u,0x00u,0x00u,0x00u,
            0x17u,0x01u,0x00u,0x00u,
            0x18u,0x04u,0x00u,0x02u,0x00u,0x00u,0x00u,
            0x1fu,0x04u,0x00u,0x00u,0x00u,0x00u,0x00u
        };
        return sendS2Nas134(0x0033u,tlvs,slim?29u:36u);
    }
    bool sendS2Set33Stage136b(bool lteOnly,uint8_t stage){
        if(stage<=1u)return sendS2Set33_134(lteOnly,stage==1u);
        const uint16_t mp=lteOnly?0x001cu:0x005cu;
        if(stage==2u){
            const uint8_t u=(s2Roam134.prefValid&&s2Roam134.usagePref>=1u&&s2Roam134.usagePref<=2u)?(uint8_t)s2Roam134.usagePref:1u;
            const uint8_t tlvs[16]={
                0x11u,0x02u,0x00u,(uint8_t)mp,(uint8_t)(mp>>8),
                0x17u,0x01u,0x00u,0x00u,
                0x21u,0x04u,0x00u,u,0x00u,0x00u,0x00u
            };
            return sendS2Nas134(0x0033u,tlvs,sizeof tlvs);
        }
        const uint8_t tlvs[9]={
            0x11u,0x02u,0x00u,(uint8_t)mp,(uint8_t)(mp>>8),
            0x17u,0x01u,0x00u,0x00u
        };
        return sendS2Nas134(0x0033u,tlvs,sizeof tlvs);
    }
    bool sendS2Reg22_134(){
        // Strictly zero-EFS (TLV 0x11 = 0x00 POWER_CYCLE):
        // 0x01 action = 0x01 (AUTOMATIC), 0x11 change_duration = 0x00 (POWER_CYCLE).
        const uint8_t tlvs[8]={0x01u,0x01u,0x00u,0x01u,0x11u,0x01u,0x00u,0x00u};
        return sendS2Nas134(0x0022u,tlvs,sizeof tlvs);
    }
    bool s2RoamReady134()const{
        return s2RoamEn134&&dsdsEn132&&nasPoolEn128&&!stopped91&&modeSeen89&&mode89==0u&&
               tape.seen92&&tape.latest92.secondary==2u&&tape.states[1]==1u&&
               (nas4b132.ackMask==0x03u||s2Roam134.bounceBusy)&&
               nasPool128[0].slot1&&nasPool128[0].bindState==2u;
    }
    bool s2RoamDue134(unsigned now)const{
        if(!s2RoamReady134())return false;
        const auto &r=s2Roam134;
        if(r.bounceBusy)return true;
        if(r.step>=S2WaitInd03_134&&r.step<=S2WaitRefresh_134)return true;
        if(r.manualAction!=0u)return true;
        if(!nasPool128[1].slot1&&!lpa133.rebindPending)return true;
        if(nasPool128[1].slot1&&nasPool128[1].bindState==2u){
            if(r.boundPort!=nasPool128[1].port||r.needInit||r.rounds==0u)return true;
            if(r.step==S2Done134&&subNet132[1].reg==1u&&!r.refreshSent)return true;
            if(r.step==S2Done134&&subNet132[1].reg!=1u){
                const bool simReady134=(tape.sec132.state==7u||r.simAvail!=0u);
                const bool stuckPwrSave134=(r.srvStatus==4u||r.lteSrvSt==4u||r.nrSrvSt==4u);
                const bool stuckIdle134=(r.srvStatus==0u&&r.srvCap==0u&&subNet132[1].reg==0u&&!r.sawNrRej&&r.doneMs&&now>=r.doneMs&&now-r.doneMs>=4000u);
                if(!r.bounceDone&&simReady134&&r.doneMs&&now>=r.doneMs&&((stuckPwrSave134&&now-r.doneMs>=2500u)||stuckIdle134))return true;
                if(r.sawNrRej&&!r.lteFbDone&&r.nrRejMs&&now>=r.nrRejMs&&now-r.nrRejMs>=3000u)return true;
                if(!r.reg22Done&&r.doneMs&&now>=r.doneMs&&now-r.doneMs>=18000u&&(r.srvStatus==4u||subNet132[1].reg==0u))return true;
                if(!r.lteFbDone&&r.doneMs&&now>=r.doneMs&&now-r.doneMs>=35000u)return true;
                if(s2StabEn136b){
                    const auto &st=s2Stab136b;
                    if(st.ltePending&&st.lastRejMs&&now>=st.lastRejMs&&now-st.lastRejMs>=kS2RejFbDelayMs136b)return true;
                    const bool s2SimRdy=(tape.sec132.state==7u&&r.simAvail==1u);
                    if(s2SimRdy&&healRoom84(st)&&s2CoolOk136b(now)&&s2BounceSafe136b()){
                        if(st.rejBouncePending&&r.lteOnly)return true;
                        if(st.noSrvSinceMs&&now>=st.noSrvSinceMs&&now-st.noSrvSinceMs>=kS2NoSrvHealMs136b)return true;
                    }
                }
            }
            if(lteRecoverDue84(now))return true;
            if(s2StabEn136b&&subNet132[1].reg==1u&&r.srvStatus==2u&&s2Stab136b.healCount>0u&&
               s2Stab136b.fullSinceMs&&now>=s2Stab136b.fullSinceMs&&now-s2Stab136b.fullSinceMs>=kS2FullResetMs136b)return true;
        }
        return false;
    }
    bool sendS1Nas136b(uint16_t msg,const uint8_t *tlvs,unsigned len){
        return s2StabEn136b&&sendPoolNas128(0u,msg,tlvs,len);
    }
    bool s1GuardSafe136b()const{
        const unsigned now=dMs(0);
        return s2StabEn136b&&nasPoolEn128&&!stopped91&&modeSeen89&&mode89==0u&&!lpmActive127&&
               tape.seen92&&tape.states[0]==1u&&tape.latest92.primary==2u&&
               nasPool128[0].slot1&&nasPool128[0].bindState==2u&&
               !voiceBusy132()&&!wmsSmsWin128&&!ddsSwitching132&&!uiDds135.valid&&
               !u125Busy136b(now)&&!nas4b132.inFlight&&!s2Roam134.bounceBusy&&!(pdxFix84(0x20u)&&lpaBusy136b());
    }
    bool s1GuardReadyNow136b(unsigned now)const{
        if(!s1GuardSafe136b())return false;
        const auto &st=s2Stab136b;
        if(st.s1Step!=0u)return true;
        if(subNet132[0].reg==1u){
            return st.s1GuardUsed>0u&&st.s1FullSinceMs&&now>=st.s1FullSinceMs&&now-st.s1FullSinceMs>=kS1FullResetMs136b;
        }
        if(subNet132[0].srvCnt==0u||st.s1GuardUsed>=kS1GuardMax136b)return false;
        if(!st.s1NoSrvSinceMs||now<st.s1NoSrvSinceMs||now-st.s1NoSrvSinceMs<kS1NoSrvGuardMs136b)return false;
        if(st.s1LastGuardMs&&(now<st.s1LastGuardMs||now-st.s1LastGuardMs<kS1GuardCoolMs136b))return false;
        return true;
    }
    void workS1Guard136b(){
        if(!s2StabEn136b||stopped91)return;
        auto &st=s2Stab136b;
        const unsigned now=dMs(0)?dMs(0):1u;
        if(lpmActive127||(modeSeen89&&mode89!=0u)){
            st.s1SawOffMode=1u;st.s1NoSrvSinceMs=0u;st.s1FullSinceMs=0u;st.s1Step=0u;
            return;
        }
        if(!modeSeen89||!nasPoolEn128||!tape.seen92||tape.states[0]!=1u||tape.latest92.primary!=2u)return;
        if(st.s1SawOffMode){st.s1SawOffMode=0u;st.s1GuardUsed=0u;st.s1LastGuardMs=0u;st.s1NoSrvSinceMs=0u;}
        if(st.s1Step!=0u){
            if(now>=st.s1StepMs&&now-st.s1StepMs>=5000u){
                if(st.s1Step==1u)++st.s1Reg22Err;
                else if(st.s1Step==3u){++s84.s1ReadErr;st.s1LastGuardMs=now;++st.s1GuardUsed;}
                else ++st.s1Set33Err;
                st.s1Step=0u;
            }
            return;
        }
        if(subNet132[0].reg==1u){
            st.s1NoSrvSinceMs=0u;
            if(!st.s1FullSinceMs)st.s1FullSinceMs=now;
            else if(now>=st.s1FullSinceMs&&now-st.s1FullSinceMs>=kS1FullResetMs136b)st.s1GuardUsed=0u;
            return;
        }
        st.s1FullSinceMs=0u;
        if(subNet132[0].srvCnt==0u)return;
        if(!st.s1NoSrvSinceMs)st.s1NoSrvSinceMs=now;
        if(!s1GuardReadyNow136b(now))return;
        const bool rf84=pdxFix84(0x20u);
        if(rf84){
            // nm-r84 b2: read slot-1 0x0034 first; never overwrite a manual network selection, never guess mode_pref.
            if(!(s84.s1PrefMs&&now>=s84.s1PrefMs&&now-s84.s1PrefMs<5000u)){
                if(sendS1Nas136b(0x0034u,nullptr,0u)){st.s1Step=3u;st.s1StepMs=now;}
                return;
            }
            s84.s1PrefMs=0u;
            if(!s84.s1PrefOk){++s84.s1ReadBad;st.s1LastGuardMs=now;++st.s1GuardUsed;return;}
            if(st.s1GuardUsed==0u&&s84.s1NetSel==1u){++s84.s1SkipManual;st.s1LastGuardMs=now;++st.s1GuardUsed;return;}
        }
        if(st.s1GuardUsed==0u){
            // Zero-EFS NAS 0x0022 (AUTOMATIC, change_duration=0 POWER_CYCLE)
            const uint8_t tlvs22[8]={0x01u,0x01u,0x00u,0x01u,0x11u,0x01u,0x00u,0x00u};
            if(sendS1Nas136b(0x0022u,tlvs22,sizeof tlvs22)){
                st.s1Step=1u;st.s1StepMs=now;st.s1LastGuardMs=now;++st.s1GuardUsed;++st.s1GuardCnt;
            }
        }else{
            // Zero-EFS NAS 0x0033 (exact sendWmsNasMode128 16B format proven on SM8550: mode_pref + change_duration=0 + usage_pref)
            const uint16_t mp=wmsOrigMode128?wmsOrigMode128:((rf84&&s84.s1Mode)?s84.s1Mode:0x005cu);
            if(rf84&&!wmsOrigMode128&&s84.s1Mode)++s84.s1ModeUsed;
            const uint8_t u=(imsEn129&&u125.targetUsage129==1u)?1u:2u;
            const uint8_t tlvs33[16]={
                0x11u,0x02u,0x00u,(uint8_t)mp,(uint8_t)(mp>>8),
                0x17u,0x01u,0x00u,0x00u,
                0x21u,0x04u,0x00u,u,0x00u,0x00u,0x00u
            };
            if(sendS1Nas136b(0x0033u,tlvs33,sizeof tlvs33)){
                st.s1Step=2u;st.s1StepMs=now;st.s1LastGuardMs=now;++st.s1GuardUsed;++st.s1GuardCnt;
            }
        }
    }
    bool replyS1Guard136b(uint16_t msg,const uint8_t *p,unsigned n){
        if(msg==0x0034u&&s2Stab136b.s1Step==3u){
            uint32_t l=0;const uint8_t *vr=cbq_tlv(p+7u,n-7u,2u,&l);
            const bool ok=vr&&l==4u&&cbq_rd16(vr)==0u&&cbq_rd16(vr+2u)==0u;
            const uint8_t *v11=ok?cbq_tlv(p+7u,n-7u,0x11u,&l):nullptr;
            const bool m11=v11&&l==2u;
            s84.s1Mode=m11?cbq_rd16(v11):0u;
            const uint8_t *v16=ok?cbq_tlv(p+7u,n-7u,0x16u,&l):nullptr;
            s84.s1NetSel=(v16&&l>=1u)?v16[0]:0u;
            s84.s1PrefOk=(ok&&m11)?1u:0u;
            if(s84.s1PrefOk)++s84.s1ReadOk;
            s84.s1PrefMs=dMs(0)?dMs(0):1u;
            s2Stab136b.s1Step=0u;
            return true;
        }
        if(msg!=0x0022u&&msg!=0x0033u)return false;
        auto &st=s2Stab136b;
        uint32_t l=0;const uint8_t *vr=cbq_tlv(p+7u,n-7u,2u,&l);
        const unsigned res=(vr&&l==4u)?cbq_rd16(vr):0xffffu,err=(vr&&l==4u)?cbq_rd16(vr+2u):0xffffu;
        const bool ok=(res==0u||err==0x1au);
        if(msg==0x0022u){if(ok)++st.s1Reg22Ok;else ++st.s1Reg22Err;if(st.s1Step==1u)st.s1Step=0u;return true;}
        if(msg==0x0033u){if(ok)++st.s1Set33Ok;else ++st.s1Set33Err;if(st.s1Step==2u)st.s1Step=0u;return true;}
        return false;
    }
    bool s2StabSlowDue136b(unsigned now)const{
        (void)now;
        if(!s2StabEn136b||stopped91||lpmActive127||!modeSeen89||mode89!=0u)return false;
        const auto &r=s2Roam134;
        const auto &st=s2Stab136b;
        if(s2RoamReady134()&&nasPool128[1].slot1&&nasPool128[1].bindState==2u&&r.step==S2Done134){
            if(st.ltePending)return true;
            if(st.rejBouncePending&&r.lteOnly&&healRoom84(st))return true;
            if(st.noSrvSinceMs&&healRoom84(st))return true;
            if(st.fullSinceMs&&st.healCount>0u)return true;
            if(pdxFix84(4u)&&s84.autoLte&&r.lteOnly)return true;
            if(subNet132[1].reg!=1u&&(!r.bounceDone||!r.lteFbDone||!r.reg22Done))return true;
        }
        if(nasPoolEn128&&nasPool128[0].slot1&&nasPool128[0].bindState==2u&&tape.seen92&&tape.states[0]==1u&&tape.latest92.primary==2u){
            if(st.s1NoSrvSinceMs&&st.s1GuardUsed<kS1GuardMax136b)return true;
            if(st.s1FullSinceMs&&st.s1GuardUsed>0u)return true;
        }
        return false;
    }
    void workS2Roam134(){
        if(!s2RoamEn134||!dsdsEn132||stopped91)return;
        auto &r=s2Roam134;
        if(modeSeen89&&mode89!=0u){
            r.sawOffMode=1u;
            if(r.bounceBusy){
                r.bounceBusy=0u;
                r.bounceDone=0u;
                r.step=S2Idle134;
            }
            return;
        }
        if(!s2RoamReady134())return;
        if(voiceBusy132())return;
        const unsigned now=dMs(0)?dMs(0):1u;
        if(r.sawOffMode){
            r.sawOffMode=0u;
            r.bounceDone=0u;
            if(pdxFix84(4u)&&r.lteOnly&&s84.autoLte){clearLteOnly84(0u);s84.lteRetry=0u;}
            if(s2StabEn136b){
                auto &st=s2Stab136b;
                st.healCount=0u;st.healActive=0u;st.rejStreak=0u;st.rejPostLteStreak=0u;
                st.ltePending=0u;st.rejBouncePending=0u;st.noSrvSinceMs=0u;st.fullSinceMs=0u;st.lastBounceMs=0u;
                if(r.lteOnly!=0u)r.needInit=1u;
            }
            if(r.step==S2Done134)r.doneMs=now;
        }
        if(s2StabEn136b)updateS2StabTimers136b(now);
        if(r.bounceBusy){
            if(pdxFix84(0x10u)&&(r.step==S2WaitBounceOff134||r.step==S2BounceWait134)&&
               (lpaBusy136b()||ddsSwitching132||uiDds135.valid)){
                // nm-r84 b2: LPA/DDS started mid-bounce -> stop here; the regular 0x4b worker restores 0x03 when safe.
                ++s84.bounceAbort;
                r.bounceBusy=0u;r.step=S2Idle134;r.boundPort=0u;r.needInit=1u;
                nas4b132.wantMask=0x03u;nas4b132.retries=0u;
                if(s2StabEn136b){s2Stab136b.healActive=0u;s2Stab136b.noSrvSinceMs=0u;s2Stab136b.lastBounceMs=now;}
                return;
            }
            if(r.step==S2WaitBounceOff134){
                if(nas4b132.ackMask==0x01u&&!nas4b132.inFlight){
                    r.step=S2BounceWait134;r.stepMs=now;
                }else if(!nas4b132.inFlight){
                    if(now-r.stepMs>=4500u){
                        r.step=S2WaitBounceOn134;r.stepMs=now;
                        nas4b132.wantMask=0x03u;nas4b132.retries=0u;
                        sendNas4b132(0x03u);
                    }else{
                        nas4b132.wantMask=0x01u;nas4b132.retries=0u;
                        sendNas4b132(0x01u);
                    }
                }
                return;
            }
            if(r.step==S2BounceWait134){
                if(now>=r.stepMs&&now-r.stepMs>=1800u&&!nas4b132.inFlight){
                    nas4b132.wantMask=0x03u;nas4b132.retries=0u;
                    if(sendNas4b132(0x03u)){r.step=S2WaitBounceOn134;r.stepMs=now;}
                }
                return;
            }
            if(r.step==S2WaitBounceOn134){
                if(nas4b132.ackMask==0x03u&&!nas4b132.inFlight){
                    r.bounceBusy=0u;r.bounceDone=1u;
                    r.step=S2Idle134;r.boundPort=0u;r.needInit=1u;
                    r.srvStatus=0u;r.srvCap=0u;r.lteSrvSt=0u;r.nrSrvSt=0u;
                    if(s2StabEn136b){s2Stab136b.healActive=0u;s2Stab136b.noSrvSinceMs=0u;s2Stab136b.lastBounceMs=now;}
                }else if(!nas4b132.inFlight&&now-r.stepMs>=4500u){
                    r.bounceBusy=0u;r.bounceDone=1u;
                    nas4b132.wantMask=0x03u;nas4b132.retries=0u;
                    r.step=S2Idle134;r.boundPort=0u;r.needInit=1u;
                    if(s2StabEn136b){s2Stab136b.healActive=0u;s2Stab136b.noSrvSinceMs=0u;s2Stab136b.lastBounceMs=now;}
                }
                return;
            }
            r.bounceBusy=0u;
        }
        if(!nasPool128[1].slot1){
            if(!lpa133.rebindPending)ensureNasPool128(1u,1u);
            return;
        }
        if(nasPool128[1].bindState!=2u)return;
        if(r.step>=S2WaitInd03_134&&r.step<=S2WaitRefresh_134){
            if(now-r.stepMs>=5000u){
                if(r.step==S2WaitInd03_134)++r.ind03Err;
                else if(r.step==S2WaitPre34_134||r.step==S2WaitPost34_134)++r.pref34Err;
                else if(r.step==S2WaitSet33_134)++r.nas33Err;
                else if(r.step==S2WaitReg22_134)++r.reg22Err;
                r.step=S2Done134;r.doneMs=now;r.manualAction=0u;
            }
            return;
        }
        if(r.boundPort!=nasPool128[1].port){
            if(sendS2Ind03_134()){r.step=S2WaitInd03_134;r.stepMs=now;}
            return;
        }
        if(r.manualAction!=0u){
            const uint8_t act=r.manualAction;
            r.manualAction=0u;
            if(act==6u){
                startS2Bounce134(now);
            }else if(act==4u){
                if(sendS2Reg22_134()){r.step=S2WaitReg22_134;r.stepMs=now;}
            }else if(act==5u){
                if(sendS2Nas134(0x0034u,nullptr,0u)){r.step=S2WaitPost34_134;r.stepMs=now;}
            }else{
                ++r.rounds;
                if(sendS2Nas134(0x0034u,nullptr,0u)){r.step=S2WaitPre34_134;r.stepMs=now;}
            }
            return;
        }
        if(r.step==S2Done134)lteRecover84(now);
        if(r.needInit||r.rounds==0u){
            r.needInit=0u;
            const bool lteMis136b=(s2StabEn136b&&r.lteOnly!=0u&&(!r.prefValid||(r.modePref&0x0040u)!=0u))||
                                  (pdxFix84(4u)&&s84.nrRestore&&r.lteOnly==0u&&(!r.prefValid||(r.modePref&0x0040u)==0u));
            if(!lteMis136b&&subNet132[1].reg==1u&&r.prefValid&&r.roamPref==0x00ffu&&r.netSelPref==0u){
                r.step=S2Done134;r.doneMs=now;r.refreshSent=0u;
                return;
            }
            ++r.rounds;
            if(sendS2Nas134(0x0034u,nullptr,0u)){r.step=S2WaitPre34_134;r.stepMs=now;}
            return;
        }
        if(r.step==S2Done134&&subNet132[1].reg==1u&&!r.refreshSent){
            r.refreshSent=1u;
            if(sendS2Nas134(0x004fu,nullptr,0u)){r.step=S2WaitRefresh_134;r.stepMs=now;}
            return;
        }
        if(r.step==S2Done134&&subNet132[1].reg!=1u){
            const bool simReady134=(tape.sec132.state==7u||r.simAvail!=0u);
            const bool stuckPwrSave134=(r.srvStatus==4u||r.lteSrvSt==4u||r.nrSrvSt==4u);
            const bool stuckIdle134=(r.srvStatus==0u&&r.srvCap==0u&&subNet132[1].reg==0u&&!r.sawNrRej&&r.doneMs&&now>=r.doneMs&&now-r.doneMs>=4000u);
            if(!r.bounceDone&&simReady134&&r.doneMs&&now>=r.doneMs&&
               ((stuckPwrSave134&&now-r.doneMs>=2500u)||stuckIdle134)){
                if(startS2Bounce134(now))return;
            }
            if(s2StabEn136b){
                auto &st=s2Stab136b;
                const bool s2Full=(subNet132[1].reg==1u&&r.srvStatus==2u);
                if(st.ltePending&&!s2Full&&st.lastRejMs&&now>=st.lastRejMs&&now-st.lastRejMs>=kS2RejFbDelayMs136b){
                    st.ltePending=0u;st.rejPostLteStreak=0u;st.lastLteFbMs=now;++st.rejLteFbCnt;
                    r.lteOnly=1u;r.lteFbDone=1u;r.set33Slim=2u;++r.rounds;noteLteFb84(now);
                    if(sendS2Set33Stage136b(true,2u)){r.step=S2WaitSet33_134;r.stepMs=now;}
                    return;
                }
                const bool s2SimRdy=(tape.sec132.state==7u&&r.simAvail==1u);
                if(st.rejBouncePending&&r.lteOnly&&!s2Full&&s2SimRdy&&healRoom84(st)&&s2CoolOk136b(now)&&s2BounceSafe136b()){
                    st.rejBouncePending=0u;st.rejPostLteStreak=0u;st.rejStreak=0u;st.noSrvSinceMs=0u;
                    if(startS2Bounce134(now)){++st.healCount;++s84.healTotal;++st.rejBounceCnt;st.healActive=1u;return;}
                }
            }
            if(r.sawNrRej&&!r.lteFbDone&&r.nrRejMs&&now>=r.nrRejMs&&now-r.nrRejMs>=3000u){
                r.lteOnly=1u;r.lteFbDone=1u;r.set33Slim=s2StabEn136b?2u:0u;++r.rounds;noteLteFb84(now);
                if(s2StabEn136b){s2Stab136b.ltePending=0u;s2Stab136b.lastLteFbMs=now;++s2Stab136b.rejLteFbCnt;}
                if(sendS2Set33Stage136b(true,r.set33Slim)){r.step=S2WaitSet33_134;r.stepMs=now;}
                return;
            }
            if(!r.reg22Done&&r.doneMs&&now>=r.doneMs&&now-r.doneMs>=18000u&&(r.srvStatus==4u||subNet132[1].reg==0u)){
                r.reg22Done=1u;
                if(sendS2Reg22_134()){r.step=S2WaitReg22_134;r.stepMs=now;}
                return;
            }
            if(s2StabEn136b){
                auto &st=s2Stab136b;
                const bool s2SimRdy=(tape.sec132.state==7u&&r.simAvail==1u);
                if(s2SimRdy&&st.noSrvSinceMs&&now>=st.noSrvSinceMs&&now-st.noSrvSinceMs>=kS2NoSrvHealMs136b&&
                   healRoom84(st)&&s2CoolOk136b(now)&&s2BounceSafe136b()){
                    st.noSrvSinceMs=0u;st.rejBouncePending=0u;st.rejPostLteStreak=0u;
                    if(startS2Bounce134(now)){++st.healCount;++s84.healTotal;++st.healCnt;st.healActive=1u;return;}
                }
            }
            if(!r.lteFbDone&&r.doneMs&&now>=r.doneMs&&now-r.doneMs>=35000u){
                r.lteOnly=1u;r.lteFbDone=1u;r.set33Slim=s2StabEn136b?2u:0u;++r.rounds;noteLteFb84(now);
                if(s2StabEn136b){s2Stab136b.ltePending=0u;s2Stab136b.lastLteFbMs=now;}
                if(sendS2Set33Stage136b(true,r.set33Slim)){r.step=S2WaitSet33_134;r.stepMs=now;}
                return;
            }
        }
    }
    bool replyS2Roam134(uint16_t msg,const uint8_t *p,unsigned n){
        if(msg!=0x0003u&&msg!=0x0034u&&msg!=0x0033u&&msg!=0x0022u&&msg!=0x004fu)return false;
        const unsigned now=dMs(0)?dMs(0):1u;
        auto &r=s2Roam134;
        uint32_t l=0;const uint8_t *vr=cbq_tlv(p+7u,n-7u,2u,&l);
        const unsigned res=(vr&&l==4u)?cbq_rd16(vr):0xffffu,err=(vr&&l==4u)?cbq_rd16(vr+2u):0xffffu;
        r.lastRes=res;r.lastErr=err;
        if(msg==0x0003u){
            if(res==0u||err==0x1au){++r.ind03Ok;r.boundPort=nasPool128[1].port;}
            else{++r.ind03Err;r.boundPort=nasPool128[1].port;}
            if(r.step==S2WaitInd03_134)r.step=S2Idle134;
            return true;
        }
        if(msg==0x0034u){
            if(res==0u&&err==0u){++r.pref34Ok;observeS2Pref34_134(p,n);}
            else ++r.pref34Err;
            if(r.step==S2WaitPre34_134){
                if(s2StabEn136b&&r.lteOnly!=0u)r.set33Slim=2u;
                const bool ok33=s2StabEn136b?sendS2Set33Stage136b(r.lteOnly!=0u,r.set33Slim):sendS2Set33_134(r.lteOnly!=0u,r.set33Slim!=0u);
                if(ok33){r.step=S2WaitSet33_134;r.stepMs=now;}
                else{r.step=S2Done134;r.doneMs=now;}
            }else if(r.step==S2WaitPost34_134){
                r.step=S2Done134;r.doneMs=now;
            }
            return true;
        }
        if(msg==0x0033u){
            if(res==0u||err==0x1au){
                ++r.nas33Ok;
                if(s84.nrRestore&&!r.lteOnly){s84.nrRestore=0u;++s84.nrRestoreOk;}
                if(s2StabEn136b&&r.set33Slim>=2u)++s2Stab136b.set33MinOk;
                if(sendS2Nas134(0x0034u,nullptr,0u)){r.step=S2WaitPost34_134;r.stepMs=now;}
                else{r.step=S2Done134;r.doneMs=now;}
            }else{
                ++r.nas33Err;
                const uint8_t maxStg=s2StabEn136b?3u:1u;
                if(r.set33Slim<maxStg&&r.step==S2WaitSet33_134){
                    ++r.set33Slim;
                    const bool ok33=s2StabEn136b?sendS2Set33Stage136b(r.lteOnly!=0u,r.set33Slim):sendS2Set33_134(r.lteOnly!=0u,true);
                    if(ok33){r.step=S2WaitSet33_134;r.stepMs=now;return true;}
                }
                r.step=S2Done134;r.doneMs=now;
            }
            return true;
        }
        if(msg==0x0022u){
            if(res==0u||err==0x1au)++r.reg22Ok;else ++r.reg22Err;
            if(r.step==S2WaitReg22_134){r.step=S2Done134;r.doneMs=now;}
            return true;
        }
        if(msg==0x004fu){
            if(res==0u&&err==0u)observeS2Net134(0x4fu,p,n);
            if(r.step==S2WaitRefresh_134){r.step=S2Done134;r.doneMs=now;}
            return true;
        }
        return false;
    }

    unsigned wmsOpen128[CBQ_MAX_CLIENTS], wmsLive128, wmsPeak128, wmsDel128;
    unsigned wmsTx128, wmsRx128, wmsAck128, wmsAckOk128, wmsInj13_128, wmsErr128, wmsLastErr128;
    struct WmsNasTx128 { unsigned port; uint16_t txn, msg; uint8_t used, done, lte; };
    uint8_t wmsSmsWin128, wmsWinCsReady128, wmsHoldValid128, wmsHoldWait128, wmsHoldReplayed128, wmsNasSeq128;
    uint16_t wmsOrigMode128;
    unsigned wmsTxOk128, wmsWinCnt128, wmsWinRestores128, wmsReplay128, wmsNasOk128, wmsNasErr128;
    unsigned wmsWinStartMs128, wmsWinTouchMs128, wmsWinCsReadyMs128, wmsHoldSinceMs128;
    unsigned wmsWinTxOk0_128, wmsWinRx0_128, wmsWinAck0_128;
    WmsNasTx128 wmsNasTx128[16];
    Job wmsHoldJob128;

    enum ImssStage128 : uint8_t { ImssIdle128=0, ImssBind98_128=1, ImssSet8F_128=2, ImssDone128=3, ImssErr128=4, ImssTmo128=5 };
    struct ImssState128 {
        uint8_t stage, closed, fb2Tlv, bindHave, setHave;
        uint16_t txn;
        unsigned slot1, port, stepMs, doneMs, tmoCnt;
        unsigned bindRes, bindErr, setRes, setErr;
    } imss128;

    void wireWms128(unsigned port){
        if(!cbq_range85(port))return;
        unsigned &o=wmsOpen128[cbq_slot85(port)];
        if(o!=port){o=port;if(++wmsLive128>wmsPeak128)wmsPeak128=wmsLive128;}
    }
    void retireWms128(unsigned port){
        if(!cbq_range85(port))return;
        unsigned &o=wmsOpen128[cbq_slot85(port)];
        if(o!=port)return;
        o=0;if(wmsLive128)--wmsLive128;++wmsDel128;
    }
    static unsigned injectWmsTlv13_128(uint8_t *sdu,unsigned sduLen,unsigned room,bool &injected){
        injected=false;
        if(!sdu||sduLen<7u||sduLen>room||cbq_rd16(sdu+5)!=sduLen-7u||!shape90(sdu+7,sduLen-7u))return 0u;
        uint32_t l1=0,l13=0;
        const uint8_t *v1=cbq_tlv(sdu+7,sduLen-7u,0x01u,&l1);
        if(!v1||l1<1u)return 0u;
        if(v1[0]!=6u||cbq_tlv(sdu+7,sduLen-7u,0x13u,&l13))return sduLen;
        if(sduLen+4u>room||(sduLen-7u)+4u>0xffffu)return 0u;
        sdu[sduLen+0]=0x13u;sdu[sduLen+1]=0x01u;sdu[sduLen+2]=0x00u;sdu[sduLen+3]=0x00u;
        sduLen+=4u;
        cbq_wr16(sdu+5,sduLen-7u);
        injected=true;
        return sduLen;
    }
    unsigned nasVirtLive128()const{
        unsigned v=0;
        for(unsigned i=0;i<CBQ_MAX_CLIENTS;++i){
            const auto &c=b.client[i];
            if(c.used&&!c.private_service&&c.service==3u&&c.channel<CBQ_CHANNELS)++v;
        }
        return v;
    }
    unsigned nasRealLive128()const{return live105;}
    void noteNasVirtAlloc128(unsigned slot){
        if(slot<CBQ_MAX_CLIENTS){
            nasVirt128[slot]={cbq_port85(&b,slot),0u,0u};
            const unsigned cur=nasVirtLive128();
            if(cur>nasVirtPeak128)nasVirtPeak128=cur;
        }
    }
    uint8_t getNasVirtSub128(unsigned slot,unsigned vPort)const{
        if(slot>=CBQ_MAX_CLIENTS)return 0u;
        return (nasVirt128[slot].port==vPort&&nasVirt128[slot].sub==1u)?1u:0u;
    }
    bool isNasPoolPort128(unsigned dp,uint8_t *subOut=nullptr)const{
        if(!nasPoolEn128||!cbq_range85(dp))return false;
        for(uint8_t sub=0;sub<2u;++sub){
            const auto &np=nasPool128[sub];
            if(np.slot1&&np.port==dp){
                const unsigned ps=np.slot1-1u;
                if(ps<CBQ_MAX_CLIENTS&&b.client[ps].used&&b.client[ps].channel==CBQ_INTERNAL&&b.client[ps].service==3u&&cbq_port85(&b,ps)==dp){
                    if(subOut)*subOut=sub;
                    return true;
                }
            }
        }
        return false;
    }
    void replyNasUnavail128(const NasTxn128 &e){
        if(!e.used || e.internal || e.abandoned || stopped91 || e.ch>1u || e.vSlot>=CBQ_MAX_CLIENTS)return;
        const auto &c=b.client[e.vSlot];
        if(!c.used || c.channel!=e.ch || c.cid!=e.cid || c.service!=3u || cbq_port85(&b,e.vSlot)!=e.vPort)return;
        // A nested retirement must preserve the caller's pending out frame.
        const uint8_t req[]={0,(uint8_t)e.hostTxn,(uint8_t)(e.hostTxn>>8),(uint8_t)e.msg,(uint8_t)(e.msg>>8),0,0};
        uint8_t reply[20];
        emit(e.ch,cbq_private_answer(req,3u,e.cid,e.msg==3u?0u:0x4au,nullptr,0u,reply,sizeof reply),reply);
    }
    void reapNasTxn128(unsigned now){
        for(unsigned i=0;i<kNasTxnCap128;++i){
            auto &e=nasTxn128[i];
            if(e.used&&now-e.atMs>=kNasTxnTmoMs128){
                replyNasUnavail128(e);
                e={};
                ++nasTxnTimeout128;
            }
        }
    }
    bool nasMuxTxnInUse128(uint8_t sub,uint16_t muxTxn)const{
        for(unsigned i=0;i<kNasTxnCap128;++i)
            if(nasTxn128[i].used&&nasTxn128[i].sub==sub&&nasTxn128[i].muxTxn==muxTxn)return true;
        return false;
    }
    uint16_t allocNasMuxTxn128(uint8_t sub,bool internal,unsigned vSlot,unsigned vPort,uint8_t ch,uint8_t cid,uint16_t hostTxn,uint16_t msg){
        const unsigned now=dMs(0);
        reapNasTxn128(now);
        uint16_t muxTxn=0;
        if(internal){
            for(unsigned tries=0;tries<255u;++tries){
                const uint16_t cand=(uint16_t)(0xF001u+(nasNextBindTxn128++%255u));
                if(!nasMuxTxnInUse128(sub,cand)){muxTxn=cand;break;}
            }
            if(!muxTxn)muxTxn=0xF001u;
        }else{
            for(unsigned tries=0;tries<0xEFFFu;++tries){
                nasNextTxn128=(uint16_t)((nasNextTxn128%0xEFFFu)+1u);
                if(!nasMuxTxnInUse128(sub,nasNextTxn128)){muxTxn=nasNextTxn128;break;}
            }
            if(!muxTxn)muxTxn=1u;
        }
        NasTxn128 *freeE=nullptr,*oldest=&nasTxn128[0];
        for(unsigned i=0;i<kNasTxnCap128;++i){
            auto &e=nasTxn128[i];
            if(!e.used){freeE=&e;break;}
            if(e.seq<oldest->seq)oldest=&e;
        }
        if(!freeE&&oldest->used)replyNasUnavail128(*oldest);
        NasTxn128 *dst=freeE?freeE:oldest;
        *dst={1u,sub,(uint8_t)(internal?1u:0u),0u,ch,cid,(uint16_t)vSlot,hostTxn,muxTxn,msg,vPort,now,++nasTxnSeq128};
        if(!internal)++nasTxnRemap128;
        return muxTxn;
    }
    bool takeNasTxn128(uint8_t sub,uint16_t muxTxn,NasTxn128 &outE){
        for(unsigned i=0;i<kNasTxnCap128;++i){
            auto &e=nasTxn128[i];
            if(e.used&&e.sub==sub&&e.muxTxn==muxTxn){
                outE=e;e={};return true;
            }
        }
        return false;
    }
    void mapNasWire100_128(unsigned &lp,unsigned &tx)const{
        uint8_t sub=0;
        if(!isNasPoolPort128(lp,&sub))return;
        for(unsigned i=0;i<kNasTxnCap128;++i){
            const auto &e=nasTxn128[i];
            if(e.used&&!e.internal&&e.sub==sub&&e.muxTxn==(uint16_t)tx){
                lp=e.vPort;tx=e.hostTxn;return;
            }
        }
    }
    void onNasControl128(unsigned ch,unsigned msg,const cbq_result &r){
        if(msg==CBQ_CTL_SYNC){
            for(unsigned k=0;k<CBQ_MAX_CLIENTS;++k){
                if(nasVirt128[k].port&&b.client[k].channel==ch)nasVirt128[k]={};
            }
            for(unsigned i=0;i<kNasTxnCap128;++i){
                auto &e=nasTxn128[i];
                if(e.used&&!e.internal&&e.ch==ch)e.abandoned=1u;
            }
            if(wmsHoldValid128&&wmsHoldJob128.r.channel==ch)clearWmsHold128();
        }else if(msg==CBQ_CTL_RELEASE_CLIENT_ID&&r.local_port&&cbq_range85(r.local_port)){
            if(r.service==3u){
                const unsigned sk=cbq_slot85(r.local_port);
                nasVirt128[sk]={};
                for(unsigned i=0;i<kNasTxnCap128;++i){
                    auto &e=nasTxn128[i];
                    if(e.used&&!e.internal&&(e.vPort==r.local_port||(e.vSlot==sk&&e.ch==ch&&e.cid==r.cid)))e.abandoned=1u;
                }
            }else if(r.service==5u&&wmsHoldValid128&&wmsHoldJob128.r.local_port==r.local_port){
                clearWmsHold128();
            }
        }
    }
    void retireAllNasPools128(){
        for(uint8_t sub=0;sub<2u;++sub)releaseNasPool128(sub);
        for(unsigned i=0;i<kNasTxnCap128;++i){replyNasUnavail128(nasTxn128[i]);nasTxn128[i]={};}
        prune91();
    }
    void setNasPool128(bool en){
        const uint8_t next=en?1u:0u;
        if(nasPoolEn128==next)return;
        if(!next)retireAllNasPools128();
        nasPoolEn128=next;
    }
    unsigned ensureNasPool128(uint8_t sub,unsigned extraJobs=1u){
        if(!nasPoolEn128||sub>=2u||stopped91)return 0u;
        auto *srv=cbq_server_find(&b,3);
        if(!srv)return 0u;
        auto &np=nasPool128[sub];
        bool valid=false;
        if(np.slot1){
            const unsigned ps=np.slot1-1u;
            valid=ps<CBQ_MAX_CLIENTS&&b.client[ps].used&&b.client[ps].channel==CBQ_INTERNAL&&b.client[ps].service==3u&&cbq_port85(&b,ps)==np.port;
            if(!valid)np={};
        }
        const bool needBind=!valid||np.bindState==0u;
        if(count+(needBind?1u:0u)+extraJobs>256u)return 0u;
        if(!valid){
            const int ps=cbq_client_alloc(&b,CBQ_INTERNAL,3u);
            if(ps<0)return 0u;
            np={};
            np.slot1=(unsigned)ps+1u;
            np.port=cbq_port85(&b,(unsigned)ps);
            np.indRegMask[0]=(1u<<0x13u); // TLV 0x13 (req_serving_system -> IND 0x0024) defaults to ON
        }
        if(np.bindState==0u){
            const unsigned ps=np.slot1-1u;
            const uint16_t btxn=allocNasMuxTxn128(sub,true,ps,np.port,CBQ_INTERNAL,b.client[ps].cid,0u,0x0045u);
            auto &jb=jobs[(head+count++)%256];
            jb.r={CBQ_TO_MODEM,11u,srv->node,srv->port,np.port,CBQ_INTERNAL,3u,b.client[ps].cid};
            const uint8_t sdu45[11]={0x00,(uint8_t)btxn,(uint8_t)(btxn>>8),0x45,0x00,0x04,0x00,0x01,0x01,0x00,sub};
            memcpy(jb.sdu,sdu45,sizeof sdu45);
            np.bindState=1u;
            np.bindMuxTxn=btxn;
            ++np.txCnt;
        }
        return np.port;
    }
    void mergeNasIndReg128(uint8_t sub,uint8_t *sdu,unsigned sduLen){
        if(sub>=2u||!sdu||sduLen<=7u)return;
        auto &np=nasPool128[sub];
        for(unsigned pos=7u;pos+3u<=sduLen;){
            const unsigned t=sdu[pos],l=cbq_rd16(sdu+pos+1u);
            if(pos+3u+l>sduLen)break;
            if(t<0x80u&&l==1u){
                const unsigned wi=t>>5,bit=1u<<(t&31u);
                if(sdu[pos+3u]!=0u){np.indRegMask[wi]|=bit;if(s2RoamEn134)nasIndSavedMask134[sub][wi]|=bit;}
                else if(np.indRegMask[wi]&bit){sdu[pos+3u]=1u;++nasIndOrMerged128;}
            }
            pos+=3u+l;
        }
    }
    void closeImssPort128(){
        if(imss128.slot1){
            const unsigned s=imss128.slot1-1u;
            for(unsigned k=0;k<count;++k){
                auto &j=jobs[(head+k)%256];
                if(j.r.local_port==imss128.port&&j.r.service==0x12u)j.r.cid=0;
            }
            if(s<CBQ_MAX_CLIENTS&&b.client[s].used&&b.client[s].channel==CBQ_INTERNAL&&b.client[s].service==0x12u)
                cbq_client_free(&b,s);
            imss128.slot1=0;
            imss128.closed=1u;
        }
    }
    bool imssU125Ready128()const{
        return !u125.en||(reg101!=0u&&u125.rounds!=0u&&u125.setHave&&u125.setRes==0u&&u125.setErr==0u&&u125.stage==U125Idle);
    }
    bool imssDue128(unsigned)const{
        if(wmsEn128&&(wmsSmsWin128||wmsHoldWait128))return true;
        if(imss128.slot1!=0u&&(imss128.stage==ImssBind98_128||imss128.stage==ImssSet8F_128))return true;
        return imssEn128&&imss128.stage==ImssIdle128&&!stopped91&&ready109()&&imssU125Ready128()&&cbq_server_find(&b,0x12u)!=nullptr;
    }
    void clearWmsHold128(){
        wmsHoldValid128=wmsHoldWait128=wmsHoldReplayed128=0u;
        wmsHoldSinceMs128=0u;
        wipe89(&wmsHoldJob128,sizeof wmsHoldJob128);
    }
    void noteWmsOrigMode34_128(const uint8_t *p,unsigned n){
        if(!wmsEn128||wmsSmsWin128||n<7u||p[0]!=2u||!success89(p,n))return;
        uint32_t l=0;const uint8_t *v11=cbq_tlv(p+7u,n-7u,0x11u,&l);
        if(v11&&l==2u){
            const uint16_t mp=cbq_rd16(v11);
            if((mp&0x0040u)&&(mp&~0x0040u))wmsOrigMode128=mp;
        }
    }
    bool sendWmsNasMode128(bool lteSgs){
        if(!wmsEn128||stopped91)return false;
        const uint16_t origMp=wmsOrigMode128?wmsOrigMode128:0x005cu;
        const uint16_t lteMp=(origMp&~0x0040u)?(uint16_t)(origMp&~0x0040u):0x001cu;
        const uint16_t mp=lteSgs?lteMp:origMp;
        const uint8_t usage=lteSgs?1u:2u;
        const uint8_t tlvs33[16]={
            0x11u,0x02u,0x00u,(uint8_t)mp,(uint8_t)(mp>>8),
            0x17u,0x01u,0x00u,0x00u,
            0x21u,0x04u,0x00u,usage,0x00u,0x00u,0x00u
        };
        const uint16_t txn=(uint16_t)(0xF480u+(wmsNasSeq128++&0x7Fu));
        const unsigned pUsed=nasSendTlv125(nasPool128[0].port,0x33u,txn,tlvs33,sizeof tlvs33);
        if(!pUsed)return false;
        wmsNasTx128[(txn-0xF480u)&15u]={pUsed,txn,0x33u,1u,0u,(uint8_t)(lteSgs?1u:0u)};
        return true;
    }
    bool replyWmsNas128(unsigned dp,const uint8_t *p,unsigned n){
        if(n<7u||p[0]!=2u)return false;
        const unsigned txn=cbq_rd16(p+1u),m=cbq_rd16(p+3u);
        if(txn<0xF480u||txn>0xF4FFu)return false;
        auto &e=wmsNasTx128[(txn-0xF480u)&15u];
        if(!e.used||e.port!=dp||e.txn!=txn)return false;
        if(e.done||m!=e.msg)return true;
        e.done=1u;
        auto *a=note(3u,m,n+6u);if(a)++a->rx;
        if(success89(p,n))++wmsNasOk128;else ++wmsNasErr128;
        return true;
    }
    bool enterWmsSmsWin128(){
        if(!wmsEn128||stopped91)return false;
        const unsigned now=dMs(0)?dMs(0):1u;
        if(wmsSmsWin128){wmsWinTouchMs128=now;return true;}
        cancel125();
        if(!sendWmsNasMode128(true))return false;
        wmsSmsWin128=1u;
        wmsWinCsReady128=0u;
        wmsWinCsReadyMs128=0u;
        wmsWinStartMs128=now;
        wmsWinTouchMs128=now;
        wmsWinTxOk0_128=wmsTxOk128;
        wmsWinRx0_128=wmsRx128;
        wmsWinAck0_128=wmsAck128;
        ++wmsWinCnt128;
        return true;
    }
    void exitWmsSmsWin128(bool sendRestore=true){
        if(!wmsSmsWin128){clearWmsHold128();return;}
        wmsSmsWin128=0u;
        wmsWinCsReady128=0u;
        wmsWinCsReadyMs128=0u;
        clearWmsHold128();
        if(sendRestore&&!stopped91){
            if(sendWmsNasMode128(false))++wmsWinRestores128;
            u125.regActive=0u;
            u125.winCount=0u;
        }
    }
    void setWms128(bool en){
        const uint8_t next=en?1u:0u;
        if(wmsEn128==next)return;
        if(!next){
            if(wmsSmsWin128)exitWmsSmsWin128(true);
            else clearWmsHold128();
        }
        wmsEn128=next;
    }
    bool holdAndEscortWms0035_128(unsigned dp,const uint8_t *p,unsigned n){
        if(imsEn129||!wmsEn128||stopped91||n<7u||p[0]!=2u)return false;
        const uint16_t txn=cbq_rd16(p+1u),m=cbq_rd16(p+3u);
        if(!wmsHoldValid128||wmsHoldWait128||wmsHoldReplayed128)return false;
        if(wmsHoldJob128.r.local_port!=dp||cbq_rd16(wmsHoldJob128.sdu+1u)!=txn||cbq_rd16(wmsHoldJob128.sdu+3u)!=m)return false;
        if(!enterWmsSmsWin128())return false;
        wmsHoldWait128=1u;
        wmsHoldSinceMs128=dMs(0)?dMs(0):1u;
        return true;
    }
    void observeWmsNas24_128(const uint8_t *p,unsigned n){
        if(!wmsEn128||!wmsSmsWin128||n<7u||p[0]!=4u)return;
        uint32_t l=0;const uint8_t *v=cbq_tlv(p+7u,n-7u,1u,&l);
        if(!v||l<6u||v[4]==0u)return;
        if(v[0]==1u&&v[1]==1u&&!wmsWinCsReady128){
            wmsWinCsReady128=1u;
            wmsWinCsReadyMs128=dMs(0)?dMs(0):1u;
        }
    }
    bool replayWmsHold128(unsigned now){
        if(!wmsHoldValid128||!wmsHoldWait128||stopped91)return false;
        const unsigned lp=wmsHoldJob128.r.local_port;
        if(!cbq_range85(lp)){clearWmsHold128();return false;}
        const unsigned ks=cbq_slot85(lp);
        const auto &vc=b.client[ks];
        auto *srv=cbq_server_find(&b,5u);
        if(!srv||!vc.used||vc.release_pending||vc.service!=5u||vc.channel!=wmsHoldJob128.r.channel||vc.cid!=wmsHoldJob128.r.cid||cbq_port85(&b,ks)!=lp){
            clearWmsHold128();return false;
        }
        if(count>=256u)return false;
        wmsHoldJob128.r.node=srv->node;
        wmsHoldJob128.r.port=srv->port;
        jobs[(head+count++)%256]=wmsHoldJob128;
        wmsHoldWait128=0u;
        wmsHoldReplayed128=1u;
        wmsWinTouchMs128=now?now:1u;
        ++wmsReplay128;
        return true;
    }
    void workWmsWin128(){
        if(!wmsEn128||stopped91)return;
        const unsigned now=dMs(0);
        if(wmsHoldValid128&&wmsHoldWait128){
            const bool csReady=wmsWinCsReady128&&wmsWinCsReadyMs128&&now-wmsWinCsReadyMs128>=200u;
            const bool tmoReady=wmsHoldSinceMs128&&now-wmsHoldSinceMs128>=4500u;
            if(csReady||tmoReady)replayWmsHold128(now);
            return;
        }
        if(!wmsSmsWin128)return;
        const bool roundDone=(wmsTxOk128>wmsWinTxOk0_128)&&(wmsRx128>wmsWinRx0_128)&&(wmsAck128>wmsWinAck0_128);
        const bool moOnlyDone=(wmsTxOk128>wmsWinTxOk0_128)&&(now-wmsWinTouchMs128>=25000u);
        if((roundDone&&now-wmsWinTouchMs128>=10000u)||moOnlyDone||(now-wmsWinTouchMs128>=40000u)||(now-wmsWinStartMs128>=75000u)){
            exitWmsSmsWin128(true);
        }
    }
    bool sendImss8F_128(bool twoTlvOnly){
        if(!imss128.slot1||count>=256u)return false;
        const unsigned s=imss128.slot1-1u;
        auto *srv=cbq_server_find(&b,0x12u);
        if(!srv||s>=CBQ_MAX_CLIENTS||!b.client[s].used||cbq_port85(&b,s)!=imss128.port)return false;
        const uint16_t txn=twoTlvOnly?0x5103u:0x5102u;
        const unsigned sduLen=twoTlvOnly?15u:19u;
        auto &j=jobs[(head+count++)%256];
        j.r={CBQ_TO_MODEM,sduLen,srv->node,srv->port,imss128.port,CBQ_INTERNAL,0x12u,b.client[s].cid};
        const uint8_t sdu[19]={
            0x00,(uint8_t)txn,(uint8_t)(txn>>8),0x8f,0x00,(uint8_t)(sduLen-7u),0x00,
            0x10,0x01,0x00,0x01,  // TLV 0x10 VoLTE = 1 (ON)
            0x18,0x01,0x00,0x00,  // TLV 0x18 IMS_EN = 0 (quiesce modem ims_task)
            0x1a,0x01,0x00,0x00   // TLV 0x1A SMS_ON_IMS = 0 (3GPP NAS SMS)
        };
        memcpy(j.sdu,sdu,sduLen);
        imss128.txn=txn;
        imss128.stage=ImssSet8F_128;
        imss128.stepMs=dMs(0)?dMs(0):1u;
        return true;
    }
    void workImss128(){
        if(stopped91)return;
        const unsigned now=dMs(0);
        if(imss128.slot1&&(imss128.stage==ImssBind98_128||imss128.stage==ImssSet8F_128)){
            if(imss128.stepMs&&now-imss128.stepMs>=2000u){
                ++imss128.tmoCnt;
                imss128.stage=ImssTmo128;
                imss128.doneMs=now;
                closeImssPort128();
                prune91();
            }
            return;
        }
        if(!imssEn128||imss128.stage!=ImssIdle128||!ready109()||!imssU125Ready128()||count>=254u)return;
        auto *srv=cbq_server_find(&b,0x12u);
        if(!srv)return;
        const int i=cbq_client_alloc(&b,CBQ_INTERNAL,0x12u);
        if(i<0)return;
        imss128.slot1=(unsigned)i+1u;
        imss128.port=cbq_port85(&b,(unsigned)i);
        imss128.closed=0u;
        imss128.txn=0x5101u;
        imss128.stage=ImssBind98_128;
        imss128.stepMs=now?now:1u;
        auto &j=jobs[(head+count++)%256];
        j.r={CBQ_TO_MODEM,14u,srv->node,srv->port,imss128.port,CBQ_INTERNAL,0x12u,b.client[i].cid};
        const uint8_t sdu98[14]={
            0x00,0x01,0x51,0x98,0x00,0x07,0x00,
            0x01,0x04,0x00,0x00,0x00,0x00,0x00  // TLV 0x01 u32 sub_type = 0 (PRIMARY)
        };
        memcpy(j.sdu,sdu98,sizeof sdu98);
    }
    void replyImss128(const uint8_t *p,unsigned n){
        if(!imss128.slot1||n<7u||p[0]!=2u)return;
        const uint16_t txn=cbq_rd16(p+1u),m=cbq_rd16(p+3u);
        if(txn!=imss128.txn)return;
        uint32_t l=0;const uint8_t *vr=cbq_tlv(p+7u,n-7u,2u,&l);
        const unsigned res=vr&&l==4u?cbq_rd16(vr):0xffffu,err=vr&&l==4u?cbq_rd16(vr+2u):0xffffu;
        if(imss128.stage==ImssBind98_128&&m==0x0098u){
            imss128.bindHave=1u;imss128.bindRes=res;imss128.bindErr=err;
            if((res==0u||err==0x1au)&&sendImss8F_128(false))return;
            imss128.stage=ImssErr128;imss128.doneMs=dMs(0);closeImssPort128();return;
        }
        if(imss128.stage==ImssSet8F_128&&m==0x008fu){
            imss128.setHave=1u;imss128.setRes=res;imss128.setErr=err;
            if(res!=0u&&err==0x11u&&!imss128.fb2Tlv){
                imss128.fb2Tlv=1u;
                if(sendImss8F_128(true))return;
            }
            imss128.stage=(res==0u||err==0x1au)?ImssDone128:ImssErr128;
            imss128.doneMs=dMs(0);
            closeImssPort128();
        }
    }
    static uint32_t rd32_125(const uint8_t *p){
        return (uint32_t)p[0]|((uint32_t)p[1]<<8)|((uint32_t)p[2]<<16)|((uint32_t)p[3]<<24);
    }
    static bool validTlvs125(const uint8_t *tlvs,unsigned len){
        while(len){
            if(len<3)return false;
            const unsigned l=cbq_rd16(tlvs+1);
            if(3u+l>len)return false;
            tlvs+=3u+l;len-=3u+l;
        }
        return true;
    }
    bool isSlot2Port125(unsigned port)const{
        if(!cbq_range85(port))return false;
        uint8_t pSub=0;
        if(isNasPoolPort128(port,&pSub))return pSub==1u;
        const unsigned k=cbq_slot85(port);
        return (nasSubPort125[k]==port&&nasSub125[k]==1)||(nasVirt128[k].port==port&&nasVirt128[k].sub==1u);
    }
    bool isSlot1Port125(unsigned port)const{
        if(!cbq_range85(port))return false;
        const unsigned k=cbq_slot85(port);
        const auto &c=b.client[k];
        if(port!=cbq_port85(&b,k)||!c.used||c.private_service||c.release_pending||c.service!=3||c.channel>=CBQ_INTERNAL)
            return false;
        return !isSlot2Port125(port);
    }
    unsigned nasSendTlv125(unsigned prefPort,unsigned msg,unsigned txn,const uint8_t *tlvs,unsigned len){
        auto *srv=cbq_server_find(&b,3);
        if(!srv||stopped91||count>=256||len>sizeof jobs[0].sdu-7u||(len&&!tlvs))return 0;
        unsigned chosen=0;
        bool pooled=false;
        if(nasPoolEn128){
            uint8_t pSub=0;
            const bool prefIsPool0=isNasPoolPort128(prefPort,&pSub)&&pSub==0u;
            if(!prefIsPool0&&!nasPool128[0].slot1&&isSlot1Port125(prefPort)&&(online107(prefPort)||nasVirt128[cbq_slot85(prefPort)].port!=prefPort)){
                chosen=prefPort;
            }else{
                chosen=prefIsPool0?prefPort:ensureNasPool128(0u,1u);
                pooled=true;
            }
        }else if(isSlot1Port125(prefPort))chosen=prefPort;
        else{
            for(unsigned k=CBQ_MAX_CLIENTS;k--;){
                const unsigned cand=cbq_port85(&b,k);
                if(isSlot1Port125(cand)&&online107(cand)){chosen=cand;break;}
            }
            if(!chosen){
                for(unsigned i=nnas102;i--;){
                    const auto &e=nas102[i];
                    if(!e.ans||e.strip==2||e.err||!isSlot1Port125(e.lport)||!online107(e.lport))continue;
                    chosen=e.lport;break;
                }
            }
        }
        if(!chosen)return 0;
        const unsigned k=cbq_slot85(chosen);
        const auto &c=b.client[k];
        auto &j=jobs[(head+count++)%256];auto *q=j.sdu;
        j.r={CBQ_TO_MODEM,(uint32_t)(7u+len),srv->node,srv->port,chosen,(uint8_t)(pooled?CBQ_INTERNAL:c.channel),(uint8_t)3,c.cid};
        q[0]=0;cbq_wr16(q+1,txn);cbq_wr16(q+3,msg);cbq_wr16(q+5,len);
        if(len)memcpy(q+7,tlvs,len);
        return chosen;
    }
    unsigned nextTxn125(){return 0xF400u+(u125.seq++&0x7Fu);}
    void recordTx125(unsigned port,unsigned txn,unsigned msg){
        u125.tx[(txn-0xF400u)&31u]={port,(uint16_t)txn,(uint16_t)msg,1,0};
    }
    void cancel125(){
        u125.regActive=0;
        if(u125.stage!=U125Idle)u125.stage=U125Idle;
    }
    void parse34_125(const uint8_t *p,unsigned n,bool post){
        noteWmsOrigMode34_128(p,n);
        uint32_t l=0;
        const uint8_t *v1f=cbq_tlv(p+7,n-7,0x1f,&l);
        if(v1f){
            const uint32_t val=l==4?rd32_125(v1f):0xffffffffu;
            if(l!=4||val>0xffffu)++u125.bad;
            else if(post){u125.postUsageHave=1;u125.postUsage=(int)val;}
            else{u125.preUsageHave=1;u125.preUsage=(int)val;}
        }
        const uint8_t *v20=cbq_tlv(p+7,n-7,0x20,&l);
        if(v20){
            const uint32_t val=l==4?rd32_125(v20):0xffffffffu;
            if(l!=4||val>0xffffu)++u125.bad;
            else if(post){u125.postVoiceHave=1;u125.postVoice=(int)val;}
            else{u125.preVoiceHave=1;u125.preVoice=(int)val;}
        }
    }
    void observe125(unsigned dp,const uint8_t *p,unsigned n){
        if(!u125.en||(wmsEn128&&wmsSmsWin128))return;
        if(isSlot2Port125(dp))return;
        uint32_t l=0;const uint8_t *v=cbq_tlv(p+7,n-7,1,&l);
        if(!v||l<5||v[0]>4||v[4]>l-5){++u125.bad;return;}
        if(v[0]!=1u){u125.regActive=0;return;}
        if(u125.regActive&&!u125.lpmSeen)return;
        const unsigned now=dMs(0);
        if(!u125.winStartMs||now-u125.winStartMs>=60000u){u125.winStartMs=now?now:1u;u125.winCount=0;}
        if(u125.winCount>=4u){u125.regActive=1;++u125.rateSkip;++u125.skip;return;}
        if(u125.stage!=U125Idle){
            if(now-u125.stageMs<5000u){++u125.skip;return;}
            u125.stage=U125Idle;
        }
        const unsigned txn=nextTxn125();
        const unsigned pUsed=nasSendTlv125(dp,0x34u,txn,nullptr,0);
        if(!pUsed){++u125.skip;return;}
        u125.regActive=1;
        u125.lpmSeen=0;
        ++u125.winCount;
        ++u125.rounds;
        u125.port=pUsed;u125.txn=(uint16_t)txn;u125.stage=U125Pre34;u125.stageMs=now;
        u125.preUsageHave=u125.preVoiceHave=u125.setHave=u125.postUsageHave=u125.postVoiceHave=0;
        u125.preUsage=u125.preVoice=u125.postUsage=u125.postVoice=0;
        u125.setT=u125.setMs=u125.setRes=u125.setErr=0;
        recordTx125(pUsed,txn,0x34u);
    }
    bool reply125(unsigned dp,const uint8_t *p,unsigned n){
        if(n<7||p[0]!=2)return false;
        const unsigned txn=cbq_rd16(p+1),m=cbq_rd16(p+3);
        if(txn<0xF400u||txn>0xF47Fu)return false;
        auto &e=u125.tx[(txn-0xF400u)&31u];
        if(!e.used||e.port!=dp||e.txn!=txn)return false;
        if(e.done||u125.stage==U125Idle||u125.txn!=txn||u125.port!=dp){++u125.late;return true;}
        e.done=1;
        if(m!=e.msg){++u125.late;u125.stage=U125Idle;return true;}
        if(!validTlvs125(p+7,n-7)){++u125.bad;u125.stage=U125Idle;return true;}
        uint32_t l=0;const uint8_t *vr=cbq_tlv(p+7,n-7,2,&l);
        if(!vr||l!=4){++u125.bad;u125.stage=U125Idle;return true;}
        const unsigned res=cbq_rd16(vr),err=cbq_rd16(vr+2),now=dMs(0);
        auto *a=note(3,m,n+6);if(a)++a->rx;
        if(u125.stage==U125Pre34){
            if(!res&&!err){
                parse34_125(p,n,false);
                const uint8_t targetU=(imsEn129&&u125.targetUsage129==1u)?1u:2u;
                const uint8_t tlvs33[11]={0x17,1,0,0,0x21,4,0,targetU,0,0,0};
                const unsigned ntxn=nextTxn125();
                const unsigned pUsed=nasSendTlv125(u125.port,0x33u,ntxn,tlvs33,sizeof tlvs33);
                if(!pUsed){++u125.skip;u125.stage=U125Idle;return true;}
                u125.port=pUsed;u125.txn=(uint16_t)ntxn;u125.stage=U125Set33;u125.stageMs=now;u125.setT=now;
                recordTx125(pUsed,ntxn,0x33u);
            }else{++u125.bad;u125.stage=U125Idle;}
            return true;
        }
        if(u125.stage==U125Set33){
            u125.setHave=1;u125.setRes=res;u125.setErr=err;u125.setMs=now-u125.setT;
            if(!res&&!err){
                const unsigned ntxn=nextTxn125();
                const unsigned pUsed=nasSendTlv125(u125.port,0x34u,ntxn,nullptr,0);
                if(!pUsed){++u125.skip;u125.stage=U125Idle;return true;}
                u125.port=pUsed;u125.txn=(uint16_t)ntxn;u125.stage=U125Post34;u125.stageMs=now;
                recordTx125(pUsed,ntxn,0x34u);
            }else u125.stage=U125Idle;
            return true;
        }
        if(u125.stage==U125Post34){
            if(!res&&!err)parse34_125(p,n,true);else ++u125.bad;
            u125.stage=U125Idle;
            return true;
        }
        ++u125.late;u125.stage=U125Idle;return true;
    }
    bool triggerUsage129(uint8_t targetUsage){
        u125.targetUsage129=(targetUsage==1u)?1u:2u;
        if(stopped91||!u125.en)return false;
        u125.stage=U125Idle;
        u125.winCount=0;
        const unsigned now=dMs(0);
        const unsigned txn=nextTxn125();
        const unsigned pUsed=nasSendTlv125(nasPool128[0].port,0x34u,txn,nullptr,0);
        if(!pUsed){u125.regActive=0;return false;}
        u125.regActive=1;u125.lpmSeen=0;
        ++u125.winCount;++u125.rounds;
        u125.port=pUsed;u125.txn=(uint16_t)txn;u125.stage=U125Pre34;u125.stageMs=now;
        u125.preUsageHave=u125.preVoiceHave=u125.setHave=u125.postUsageHave=u125.postVoiceHave=0;
        u125.preUsage=u125.preVoice=u125.postUsage=u125.postVoice=0;
        u125.setT=u125.setMs=u125.setRes=u125.setErr=0;
        recordTx125(pUsed,txn,0x34u);
        return true;
    }
    bool triggerNasIms129(uint16_t msg,uint32_t val){
        if(stopped91||(msg!=0xe6u&&msg!=0x10bu))return false;
        const uint8_t tlv[7]={0x01u,0x04u,0x00u,(uint8_t)val,(uint8_t)(val>>8),(uint8_t)(val>>16),(uint8_t)(val>>24)};
        const uint16_t txn=(uint16_t)(0xF480u+(wmsNasSeq128++&0x7Fu));
        const unsigned pUsed=nasSendTlv125(nasPool128[0].port,msg,txn,tlv,sizeof tlv);
        if(!pUsed)return false;
        wmsNasTx128[(txn-0xF480u)&15u]={pUsed,txn,msg,1u,0u,0u};
        if(msg==0xe6u)++nasImsE6_129;else ++nasIms10B_129;
        return true;
    }
    // reset89: a request still queued on a borrowed port goes with the round (prune91 drops cid 0); a sent one stays matched.
    void cancel105(){
        for(unsigned k=0;k<count;k++){
            auto &j=jobs[(head+k)%256];const unsigned txn=cbq_rd16(j.sdu+1);
            if(j.r.service==3&&((txn>=0xF200u&&txn<0xF200u+nint105)||(txn>=0xF300u&&txn<0xF300u+requests106)||(txn>=0xF400u&&txn<=0xF47Fu)||(wmsEn128&&txn>=0xF480u&&txn<=0xF4FFu)))j.r.cid=0;
        }
        cancel125();
    }
    bool ctlDue105()const{return !ctlDone105&&!stopped91&&firstAns105&&dMs(0)-firstAns105>=500;}
    void control105(){
        // ctlDone105: 1 sent, 2 no usable port before 58 s.
        if(ctlDone105||stopped91)return;
        const unsigned now=dMs(0);
        if(now>=58000){ctlDone105=2;return;}
        if(!ctlDue105()||count>245)return;
        const unsigned port=nasSend105(0x34,0xF110u);if(!port)return;
        ctl105={now,0,0x34,port,0xF110u,0,0,0,0};ctlDone105=1;
    }
    bool reply105(unsigned dp,const uint8_t *p,unsigned n){
        const unsigned txn=cbq_rd16(p+1),m=cbq_rd16(p+3);
        if(p[0]!=2)return false;
        Ask105 *e=ctl105.port&&txn==ctl105.txn?&ctl105:txn>=0xF200u&&txn<0xF200u+nint105?&int105[txn-0xF200u]:nullptr;
        if(!e||e->port!=dp)return false;
        if(e->ans||m!=e->msg){++late105;return true;}
        e->ans=dMs(0)-e->t+1;
        uint32_t l=0;auto *v=cbq_tlv(p+7,n-7,2,&l);
        e->err=v&&l==4?cbq_rd16(v+2):0xffffu;
        serving106(*e,p,n);
        auto *a=note(3,m,n+6);if(a)++a->rx;
        if(e!=&ctl105&&success89(p,n))ok89|=m==36?8u:16u;
        return true;
    }
    // NAS ports handed to the modem and not yet retired with DEL_CLIENT: now, peak, and the 11th (concurrent / ever).
    struct Del105 {unsigned t,port,live;};
    Del105 del105[48];unsigned ndel105,delOver105;
    unsigned nasOpen105[CBQ_MAX_CLIENTS],live105,peak105,peakMs105,total105,live11Ms105,live11Port105,total11Ms105,total11Port105;
    void wire105(unsigned port,unsigned txn){
        const unsigned now=dMs(0);unsigned &o=nasOpen105[cbq_slot85(port)];
        if(o!=port){
            o=port;++total105;
            if(++live105>peak105){peak105=live105;peakMs105=now;}
            if(live105==11&&!live11Port105){live11Ms105=now;live11Port105=port;}
            if(total105==11){total11Ms105=now;total11Port105=port;}
        }
        if(ctl105.port==port&&ctl105.txn==txn)ctl105.wire=now;
        if(auto *e=find107(port,txn))if(!e->wire)e->wire=now;
        for(unsigned i=0;i<nint105;i++)if(int105[i].port==port&&int105[i].txn==txn)int105[i].wire=now;
        if(txn>=0xF300u&&txn<0xF300u+requests106&&probe106[txn-0xF300u].port==port)probe106[txn-0xF300u].wire=now;
    }
    void retire105(unsigned port){
        unsigned &o=nasOpen105[cbq_slot85(port)];
        if(o!=port)return;
        o=0;--live105;
        if(ndel105<48)del105[ndel105++]={dMs(0),port,live105};else ++delOver105;
    }
    // c106, diagnostics only. Every 20 s from 130 to 350 s one read-only pair 0x34 + 0x24 (no TLVs, txn 0xF300+2k / +1) on the
    // latest answered CC NAS port: no new modem client, the replies never reach CC. 0x24 also gives the registration state.
    static constexpr unsigned groups106=12, requests106=2*groups106;
    Ask105 probe106[requests106];unsigned n106,skip106,miss106,late106;
    bool due106()const{return !stopped91&&!live11Port105&&n106<groups106&&dMs(0)>=130000u+20000u*n106;}
    void work106(){
        if(!due106()||count>244)return;
        const unsigned now=dMs(0);
        while(n106<groups106&&now>=140000u+20000u*n106){++miss106;++n106;}
        if(!due106())return;
        for(unsigned i=0;i<2;i++){
            const unsigned k=2*n106+i,msg=i?0x24u:0x34u,port=nasSend105(msg,0xF300u+k);
            probe106[k]={now,0,msg,port,0xF300u+k,0,0,0,0};
            if(!port)++skip106;
        }
        ++n106;
    }
    static void serving106(Ask105 &e,const uint8_t *p,unsigned n){
        uint32_t l=0;auto *v=cbq_tlv(p+7,n-7,1,&l);
        if(e.err||e.msg!=0x24||!v||l<5||v[4]>l-5)return;
        e.srv=v[0]|(unsigned)v[1]<<8|(unsigned)v[2]<<16|(unsigned)v[3]<<24;
        for(unsigned j=0;j<v[4];j++)if(v[5+j]<16)e.radio|=1u<<v[5+j];
    }
    bool reply106(unsigned dp,const uint8_t *p,unsigned n){
        const unsigned txn=cbq_rd16(p+1),m=cbq_rd16(p+3);
        if(p[0]!=2||txn<0xF300u||txn>=0xF300u+requests106)return false;
        auto &e=probe106[txn-0xF300u];
        if(!e.port||e.port!=dp)return false;
        if(e.ans||m!=e.msg){++late106;return true;}
        e.ans=dMs(0)-e.t+1;
        uint32_t l=0;auto *v=cbq_tlv(p+7,n-7,2,&l);
        e.err=v&&l==4?cbq_rd16(v+2):0xffffu;serving106(e,p,n);
        return true;
    }
    // Change log: card present, GW ready, USIM app state, registration and radio as last seen by CC, once93 stage, reopen, halt.
    struct State106 {unsigned ms,card,gw,uim,reg,radio,stage,cycles,halt,live,sig;};
    State106 state106[48];unsigned nstate106,overState106;
    void note106(){
        const State106 s={dMs(0),card89,tape.gwReady90,tape.latest92.state,reg90,radio96,stage93,cycles96,stopped91,live105,signal90};
        if(nstate106){
            const auto &o=state106[nstate106-1];
            if(o.card==s.card&&o.gw==s.gw&&o.uim==s.uim&&o.reg==s.reg&&o.radio==s.radio&&o.stage==s.stage&&o.cycles==s.cycles&&o.halt==s.halt)return;
        }
        if(nstate106<48)state106[nstate106++]=s;else ++overState106;
    }
    // c107: after the first NAS 0x24 indication 0x4f is no longer always answered locally. It goes out when its port is online, or
    // when online + queued distinct NAS ports are below 10; otherwise the c106 local NOT_SUPPORTED stays. Nothing else is gated here.
    unsigned ports107()const{
        uint8_t seen[CBQ_MAX_CLIENTS]={};unsigned k=live105;
        for(unsigned i=0;i<count;i++){
            const auto &r=jobs[(head+i)%256].r;
            if(r.service!=3||!cbq_range85(r.local_port))continue;
            const unsigned slot=cbq_slot85(r.local_port);
            if(nasOpen105[slot]==r.local_port||seen[slot])continue;
            seen[slot]=1;++k;
        }
        return k;
    }
    bool online107(unsigned port)const{return cbq_range85(port)&&nasOpen105[cbq_slot85(port)]==port;}
    // how: 1 sent before the first 0x24 indication, 2 sent after it, 3 refused by the port rule, 4 refused by another gate.
    // val: LTE rssi/rsrq/rsrp/snr, NR rsrp/snr/rsrq; have: 1 LTE (0x14), 2 NR (0x17), 4 NR rsrq (0x18).
    struct Sig107 {unsigned t,port,txn,ports,how,wire,ans,err,have;int val[7];uint8_t nt,tl[8];uint16_t ln[8];};
    Sig107 sig107[32];unsigned nsig107,fwd107,pass107,cap107,gate107,sans107,serr107,smax107;
    void ask107(unsigned port,unsigned txn,unsigned how){
        const unsigned now=dMs(0);
        if(how==1||how==2)++fwd107;
        if(how==2)++pass107;
        if(how==3)++cap107;
        if(how==4)++gate107;
        if(how>2&&reg101){++blk101;blkLast101=now;}
        sig107[nsig107++%32]={now,port,txn,ports107(),how,0,0,0,0,{},0,{},{}};
    }
    Sig107 *find107(unsigned port,unsigned txn){
        for(unsigned k=0;k<32&&k<nsig107;k++){
            auto &e=sig107[(nsig107-1-k)%32];
            if((e.how==1||e.how==2)&&!e.ans&&e.port==port&&e.txn==txn)return &e;
        }
        return nullptr;
    }
    static int s16(const uint8_t *v){return (int16_t)cbq_rd16(v);}
    void answer107(unsigned port,const uint8_t *p,unsigned n){
        auto *e=find107(port,cbq_rd16(p+1));if(!e)return;
        e->ans=dMs(0)-e->t+1;++sans107;if(e->ans>smax107)smax107=e->ans;
        uint32_t l=0;auto *v=cbq_tlv(p+7,n-7,2,&l);
        e->err=v&&l==4?cbq_rd16(v+2):0xffffu;if(e->err)++serr107;
        for(unsigned i=7;i+3<=n&&e->nt<8;i+=3+cbq_rd16(p+i+1)){e->tl[e->nt]=p[i];e->ln[e->nt++]=cbq_rd16(p+i+1);}
        if((v=cbq_tlv(p+7,n-7,0x14,&l))&&l==6){e->have|=1;e->val[0]=(int8_t)v[0];e->val[1]=(int8_t)v[1];e->val[2]=s16(v+2);e->val[3]=s16(v+4);}
        if((v=cbq_tlv(p+7,n-7,0x17,&l))&&l==4){e->have|=2;e->val[4]=s16(v);e->val[5]=s16(v+2);}
        if((v=cbq_tlv(p+7,n-7,0x18,&l))&&l==2){e->have|=4;e->val[6]=s16(v);}
    }
    // Sent, port still online, no answer for more than 5 s: how many, and when the first of them was sent.
    unsigned old107(unsigned &first)const{
        unsigned k=0;first=0;
        for(unsigned i=0;i<32&&i<nsig107;i++){
            const auto &e=sig107[i];
            if(!e.wire||e.ans||!online107(e.port)||dMs(0)-e.wire<=5000)continue;
            ++k;if(!first||e.wire<first)first=e.wire;
        }
        return k;
    }
    // NAS indications 0x68/0x4e/0x24/0x51. Values only from the whitelist and only at the expected length; every other TLV leaves its
    // type and length. Never PLMN, cell, TAC, LAC, CSG or raw frames. Consecutive equal entries (two CC clients) are merged.
    // v = {type, count, bytes...}; of 0x4e 0x19/0x4d only offsets 0-7 and 16-18, and only when all validity flags look like flags.
    struct Ind107 {unsigned t,last,port,m,n,rep;uint8_t nt,nv,more,tl[32],v[64];uint16_t ln[32];};
    Ind107 ind107[64];unsigned nind107,merged107;
    static unsigned keep107(unsigned m,unsigned t,const uint8_t *v,unsigned l,uint8_t *o){
        unsigned k=0;
        switch(m<<8|t){
        case 0x6801:case 0x6802:case 0x6803:case 0x4e21:case 0x4e50:case 0x4e51:k=l==1?1:0;break;
        case 0x2401:k=l>=5&&v[4]<=8&&l==5u+v[4]?l:0;break;
        case 0x2422:k=l==5?5:0;break;
        case 0x2426:k=l==8?8:0;break;
        case 0x4e14:case 0x4e4c:k=l==3?3:0;break;
        case 0x4e28:k=l==4?4:0;break;
        case 0x5114:k=l==6?6:0;break;
        case 0x5117:k=l==4?4:0;break;
        case 0x5118:k=l==2?2:0;break;
        case 0x4e19:case 0x4e4d:
            if(l!=29||((v[0]|v[2]|v[4]|v[6]|v[8]|v[11]|v[16]|v[19]|v[26])&0xfe))return 0;
            memcpy(o,v,8);memcpy(o+8,v+16,3);return 11;
        default:return 0;
        }
        if(k>16u)return 0;
        if ((size_t)(k) > __builtin_dynamic_object_size(o, 1)) {return 0;} memcpy(o,v,k);return k;
    }
    void seen107(unsigned port,unsigned m,const uint8_t *p,unsigned n){
        if(m!=0x68&&m!=0x4e&&m!=0x24&&m!=0x51)return;
        Ind107 e={};e.t=e.last=dMs(0);e.port=port;e.m=m;e.n=n;e.rep=1;
        unsigned i=7;
        while(i+3<=n){
            const unsigned l=cbq_rd16(p+i+1);
            if(i+3+l>n)break;
            if(e.nt<32){e.tl[e.nt]=p[i];e.ln[e.nt++]=(uint16_t)l;}else if(e.more<127)++e.more;
            uint8_t o[16];const unsigned k=keep107(m,p[i],p+i+3,l,o);
            if(k&&e.nv+2+k<=sizeof e.v){e.v[e.nv++]=p[i];e.v[e.nv++]=(uint8_t)k;memcpy(e.v+e.nv,o,k);e.nv=(uint8_t)(e.nv+k);}
            i+=3+l;
        }
        if(i!=n)e.more|=128; // malformed tail
        if(nind107){
            auto &q=ind107[(nind107-1)%64];
            if(q.m==e.m&&q.n==e.n&&q.nt==e.nt&&q.nv==e.nv&&q.more==e.more&&!memcmp(q.tl,e.tl,sizeof e.tl)&&!memcmp(q.ln,e.ln,sizeof e.ln)&&!memcmp(q.v,e.v,sizeof e.v)){
                ++q.rep;++merged107;q.last=e.t;return;
            }
        }
        ind107[nind107++%64]=e;
    }
    // c104: NAS liveness 58-112 s. Read-only 0x34 (no TLVs) every 6 s on the latest CC NAS port that already had a
    // forwarded answer, private txn 0xF100+k: no new modem client, and the reply never reaches CC.
    struct Probe104 {unsigned t,port,txn,ans,err;};
    Probe104 probe104[10];unsigned nprobe104,ok104,skip104,late104;
    void work104(){
        const unsigned now=dMs(0);
        if(stopped91||nprobe104>=10||now<58000u+6000u*nprobe104||now>=116000u||count>245)return;
        auto &pr=probe104[nprobe104];pr={now,0,0xF100u+nprobe104,0,0};++nprobe104;
        pr.port=nasSend105(0x34,pr.txn);if(!pr.port)++skip104;
    }
    bool reply104(unsigned dp,const uint8_t *p,unsigned n){
        const unsigned txn=cbq_rd16(p+1);
        if(p[0]!=2||txn<0xF100u||txn>=0xF100u+10u)return false;
        for(unsigned i=0;i<nprobe104;i++){
            auto &e=probe104[i];
            if(e.port!=dp||e.txn!=txn)continue;
            if(e.ans){++late104;return true;}
            e.ans=dMs(0)-e.t+1;
            uint32_t l=0;auto *v=n>=7?cbq_tlv(p+7,n-7,2,&l):nullptr;
            e.err=v&&l==4?cbq_rd16(v+2):0xffffu;if(!e.err)++ok104;
            return true;
        }
        return false;
    }
    unsigned strip102f(uint8_t *q,unsigned len){
        unsigned w=7,r=7,cut=0;
        while(r+3<=len){
            const unsigned t=q[r],z=3u+cbq_rd16(q+r+1);
            if(r+z>len)break;
            if(t>=0x80||t==0x3f){++cut;if(t==0x3f)++strip3f103;}else{if(w!=r)memmove(q+w,q+r,z);w+=z;}
            r+=z;
        }
        if(cut){cbq_wr16(q+5,w-7);++strip102;stripTlv102+=cut;}
        return cut?w:len;
    }
    void note102(unsigned ch,const uint8_t *p,unsigned n,unsigned m,unsigned sent,unsigned lport){
        if(nnas102>=128){++over102;return;}
        auto &e=nas102[nnas102++];
        e={dMs(0),p[5],ch,cbq_rd16(p+7),lport,m,n,sent,0,n-6>sent?1u:0u,0,0,{}};
        for(unsigned i=13;i+3<=n&&e.ntl<sizeof e.tl;i+=3+cbq_rd16(p+i+1))e.tl[e.ntl++]=p[i];
    }
    void answer102(unsigned dp,const uint8_t *p,unsigned n){
        const unsigned txn=cbq_rd16(p+1);
        for(unsigned i=nnas102;i--;){
            auto &e=nas102[i];
            if(e.lport!=dp||e.txn!=txn)continue;
            if(e.ans){++late102;return;}
            e.ans=dMs(0)-e.t+1;++ans102;
            uint32_t l=0;auto *v=n>=7?cbq_tlv(p+7,n-7,2,&l):nullptr;
            e.err=v&&l==4?cbq_rd16(v+2):0xffffu;if(e.err)++err102;else if(!firstAns105)firstAns105=dMs(0);
            return;
        }
    }
    struct Drop100 {unsigned t,cls,dp,sn,sp,svc,m,f;};
    Drop100 dlog100[8];unsigned ndlog100;
    unsigned nasAdd100,nasDel100,nasNode100,nasPort100,nasMs100,nasN0,nasP0,nasSeen0;
    uint8_t cache34[400];unsigned cache34n,cache34ms,cache34hits,fb100,fbMiss100,late100;
    static int ind100(unsigned s,unsigned m){return s==11&&m==0x32?0:s==3&&m==0x4e?1:s==2&&m==1?2:-1;}
    void log100(unsigned ch,const uint8_t *p,const cbq_result &r,unsigned verdict){
        li100=0;
        const unsigned s=p[4];
        if(!s)return;
        const unsigned m=cbq_rd16(p+9),txn=cbq_rd16(p+7),now=dMs(0);
        unsigned ri=0;
        if(reopen100&&nring100<32){
            ring100[nring100]={now-reopen100,s,m,p[5],ch,txn,r.local_port,r.node,r.port,verdict,0};
            ri=++nring100;li100=ri;
        }
        if(verdict!=1)return;
        Pend100 *e=nullptr;
        for(auto &q:pend100)if(!q.state){e=&q;break;}
        if(!e)for(auto &q:pend100)if(q.state==3||q.state==6){e=&q;break;}
        if(!e){++pendOver100;return;}
        *e={now,s,m,p[5],ch,txn,r.local_port,ri,1};
    }
    Pend100 *find100(unsigned lport,unsigned txn){
        for(auto &q:pend100)if(q.state&&q.lport==lport&&q.txn==txn)return &q;
        return nullptr;
    }
    void wire100(const Job &j,bool ok){
        unsigned lp=j.r.local_port,tx=cbq_rd16(j.sdu+1);
        if(nasPoolEn128&&j.r.service==3u)mapNasWire100_128(lp,tx);
        auto *e=find100(lp,tx);
        if(!e||e->state!=1)return;
        if(e->ri)ring100[e->ri-1].verdict|=ok?1u<<24:1u<<25;
        if(!ok)e->state=0;
    }
    bool answered100Txn(unsigned dp,unsigned txn){
        auto *e=find100(dp,txn);
        if(!e)return false;
        const bool late=e->state==3;
        if(late)++late100;
        else if(e->ri&&!ring100[e->ri-1].ans)ring100[e->ri-1].ans=dMs(0)-e->t+1;
        e->state=0;
        return late;
    }
    bool answered100(unsigned dp,const uint8_t *p){
        auto *e=find100(dp,cbq_rd16(p+1));
        if(!e)return false;
        const bool late=e->state==3;
        if(late)++late100;
        else if(e->ri&&!ring100[e->ri-1].ans)ring100[e->ri-1].ans=dMs(0)-e->t+1;
        e->state=0;
        return late;
    }
    void raw100(unsigned dp,const uint8_t *p,unsigned n){
        if(!reopen100||n<5)return;
        ++rxRaw100;
        const unsigned s=cbq_range85(dp)?b.client[cbq_slot85(dp)].service:0u,m=cbq_rd16(p+3);
        const int k=p[0]==4?ind100(s,m):-1;
        if(k>=0)++indRaw100[k];
        if(s==3&&p[0]==2)++nasRaw100;
    }
    void ok100(unsigned s,unsigned m,const uint8_t *p){
        if(!reopen100)return;
        const int k=p[0]==4?ind100(s,m):-1;
        if(k>=0)++indOk100[k];
        if(s==3&&p[0]==2)++nasOk100;
    }
    // cls: 0 stopped, 1 slot/epoch mismatch, 2 unused client, 3 private, 4 node/port mismatch, 5 frame, 6 from_modem.
    void drop100(unsigned cls,unsigned dp,unsigned sn,unsigned sp,const uint8_t *p,unsigned n){
        ++drop100c[cls&7];
        dlog100[ndlog100++%8]={dMs(0),cls,dp,sn,sp,cbq_range85(dp)?b.client[cbq_slot85(dp)].service:0u,n>=5?(unsigned)cbq_rd16(p+3):0u,n?p[0]:0u};
    }
    void nas100(bool add,unsigned node,unsigned port){
        if(add)++nasAdd100;else{++nasDel100;if(nasPoolEn128)retireAllNasPools128();}
        nasNode100=node;nasPort100=port;nasMs100=dMs(0);
    }
    unsigned tick100(){
        const unsigned now=dMs(0);unsigned sent=0;
        if(nasPoolEn128)reapNasTxn128(now);
        for(auto &e:pend100){
            if(e.state!=1)continue;
            const unsigned i=cbq_slot85(e.lport);
            const auto &c=b.client[i];
            if(!cbq_range85(e.lport)||e.lport!=cbq_port85(&b,i)||!c.used||(unsigned)c.cid!=e.cid||(unsigned)c.channel!=e.ch||(unsigned)c.service!=e.s){
                e.state=6;++orphan100;continue;
            }
            if(e.s!=3||e.m!=0x34||now-e.t<5000||stopped91)continue;
            if(!cache34n||cache34n>sizeof cache34){e.state=4;++fbMiss100;continue;}
            const unsigned len=cbq_frame_header(out,cache34n,3,e.cid);
            memcpy(out+len,cache34,cache34n);cbq_wr16(out+len+1,e.txn);
            emit(e.ch,len+cache34n);
            e.state=3;++fb100;++sent;
            if(e.ri)ring100[e.ri-1].ans=0x80000000u|(now-e.t);
        }
        return sent;
    }
    Job waiting89;
#include "PdxObserve90.inc"
#include "PdxLifecycle91.inc"
#include "PdxNumberC4.inc"
#include "PdxSession93.inc"
    unsigned hold123,first4f123;  // 3gnet 0xC7 refused while not armed; CC's first DSD 0x4f
#include "PdxDial123.inc"
    static void wipe89(void *p,unsigned n){
        auto *v=(volatile uint8_t *)p;while(n--)*v++=0;
    }
    // c135: Slot 2 UI DDS takeover (DSD 0x004E), roaming DSD 0x0034, Slot 2 WDS/IMS/VOICE telemetry,
    // and 0-PII Slot 2 EF_IMSI HPLMN (5-digit MCC-MNC only) + EF_SPN identification.
    // Strictly gated by s2SvcEn135 (0 = byte-for-byte parity vs .before135).
    struct PortSub135 { unsigned port; uint8_t sub; };
    struct S2SimRead135 { unsigned port, txn, file; };
    struct UiDdsReq135 {
        uint8_t valid, started, ch, cid, target, swType;
        uint8_t sdu[7];
        unsigned port, atMs;
    } uiDds135 = {};
    struct S2Svc135 {
        unsigned ddsUiSwCnt, ddsUiSwOk, ddsUiSwErr;
        unsigned s2WdsBind, s2WdsStart, s2WdsUp, s2WdsApnLen;
        unsigned s2ImsAuth34, s2NasE4;
        unsigned s2Dsd34Tx, s2DataRoam;
        unsigned s2VoiceDial, s2VoiceRspRes, s2VoiceRspErr;
        unsigned s2VoiceInd2e, s2VoiceCallSt, s2VoiceMode, s2VoiceEndCause;
        unsigned s2ActInd;
        uint16_t s2HomeMcc, s2HomeMnc;
        char s2Spn[17];
    } s2Svc135 = {};
    PortSub135 dsdSub135[CBQ_MAX_CLIENTS] = {};
    PortSub135 voiceSub135[CBQ_MAX_CLIENTS] = {};
    S2SimRead135 s2SimReads135[8] = {};
    unsigned s2IdTrace135; // flags only: request, reply, valid EF, decoded, published
    // c135: RAM-only Slot 2 BCD identity for BSP 0xE2/0xB00C (TLVs 0x46/0x47); NEVER logged, wiped on switch/reset/disable.
    uint8_t ic2_135[10] = {}, im2_135[8] = {}, have2_135 = 0;
    char s2ApnOverride135[65] = {};
    uint8_t s2ApnOverrideLen135 = 0;

    uint8_t dsdSubForPort135(unsigned port)const{
        if(!cbq_range85(port))return 0u;
        const auto &e=dsdSub135[cbq_slot85(port)];
        return e.port==port?e.sub:0u;
    }
    uint8_t voiceSubForPort135(unsigned port)const{
        if(!cbq_range85(port))return 0u;
        const auto &e=voiceSub135[cbq_slot85(port)];
        return e.port==port?e.sub:0u;
    }
    void setS2Svc135(bool on){
        const uint8_t next=on?1u:0u;
        if(s2SvcEn135==next)return;
        s2SvcEn135=next;
        if(!next){
            if(uiDds135.valid)completeUiDds135(false,activeDds132);
            wipe89(muxAuth135,sizeof muxAuth135);
            wipe89(s2SimReads135,sizeof s2SimReads135);
            wipe89(ic2_135,sizeof ic2_135);
            wipe89(im2_135,sizeof im2_135);
            have2_135=0u;
        }
    }
    bool setS2ApnOverride135(const char *apn){
        if(!apn||!apn[0]||(apn[0]=='-'&&!apn[1])){
            wipe89(s2ApnOverride135,sizeof s2ApnOverride135);
            s2ApnOverrideLen135=0u;
            return true;
        }
        unsigned len=0;
        while(apn[len]&&len<64u){
            uint8_t c=(uint8_t)apn[len];
            if(c<=32u||c>=127u)return false;
            if(c>='A'&&c<='Z')c=(uint8_t)(c+32u);
            s2ApnOverride135[len]=(char)c;
            ++len;
        }
        if(apn[len]||!len)return false;
        s2ApnOverride135[len]=0;
        s2ApnOverrideLen135=(uint8_t)len;
        return true;
    }
    void clearS2SimId135(){
        s2Svc135.s2HomeMcc=0u;s2Svc135.s2HomeMnc=0u;
        wipe89(s2Svc135.s2Spn,sizeof s2Svc135.s2Spn);
        wipe89(s2SimReads135,sizeof s2SimReads135);
        wipe89(ic2_135,sizeof ic2_135);
        wipe89(im2_135,sizeof im2_135);
        have2_135=0u;
    }
    void completeUiDds135(bool ok,unsigned curDds){
        if(!uiDds135.valid)return;
        const UiDdsReq135 req=uiDds135;
        uiDds135={};
        if(ok&&(curDds==1u||curDds==2u))activeDds132=curDds;
        if(ok)++s2Svc135.ddsUiSwOk;else ++s2Svc135.ddsUiSwErr;
        if(!stopped91&&req.ch<2u&&cbq_range85(req.port)){
            const unsigned sl=cbq_slot85(req.port);
            const auto &c=b.client[sl];
            if(c.used&&!c.private_service&&c.service==42u&&c.channel==req.ch&&c.cid==req.cid&&cbq_port85(&b,sl)==req.port){
                const unsigned qerr=ok?0u:(unsigned)CBQ_ERR_NOT_SUPPORTED;
                emit(req.ch,cbq_private_answer(req.sdu,42u,req.cid,qerr,nullptr,0u,out,sizeof out));
            }
        }
    }
    void tickUiDds135(){
        if(!uiDds135.valid)return;
        const unsigned now=dMs(0);
        if(stopped91||now-uiDds135.atMs>=8000u)completeUiDds135(false,activeDds132);
    }
    bool handleUiDds4e135(unsigned ch,const cbq_result &r,const uint8_t *p,unsigned n){
        if(!s2SvcEn135||!dsdsEn132||stopped91||(restart94&&!notified94))return false;
        const uint8_t *t=p+13u;const unsigned z=n-13u;
        if(!shape90(t,z)||z>21u)return false;
        uint32_t l1=0,l10=0,l11=0;
        const uint8_t *v1=cbq_tlv(t,z,1u,&l1);
        if(!v1||l1!=4u)return false;
        const unsigned target=rd32_125(v1);
        if(target!=1u&&target!=2u)return false;
        unsigned swType=0u;
        for(unsigned pos=0;pos<z;){
            const unsigned tag=t[pos],zl=cbq_rd16(t+pos+1u);
            if(tag==1u){}
            else if(tag==0x10u){if(zl!=4u)return false;swType=rd32_125(t+pos+3u);if(swType>1u)return false;}
            else if(tag==0x11u){if(zl!=4u)return false;}
            else return false;
            pos+=3u+zl;
        }
        (void)l10;(void)l11;
        ++s2Svc135.ddsUiSwCnt;
        if(voiceBusy132()||ddsSwitching132||uiDds135.valid){
            ++s2Svc135.ddsUiSwErr;
            log100(ch,p,r,2);
            emit(ch,cbq_private_answer(p+6u,42u,r.cid,CBQ_ERR_NOT_SUPPORTED,nullptr,0u,out,sizeof out));
            return true;
        }
        if(target==2u&&(tape.states[1]!=1u||tape.latest92.secondary!=2u)){
            ++s2Svc135.ddsUiSwErr;
            log100(ch,p,r,2);
            emit(ch,cbq_private_answer(p+6u,42u,r.cid,CBQ_ERR_NOT_SUPPORTED,nullptr,0u,out,sizeof out));
            return true;
        }
        uiDds135={};
        uiDds135.valid=1u;uiDds135.started=0u;
        uiDds135.ch=(uint8_t)ch;uiDds135.cid=r.cid;
        uiDds135.target=(uint8_t)target;uiDds135.swType=(uint8_t)swType;
        memcpy(uiDds135.sdu,p+6u,7u);
        uiDds135.port=r.local_port;
        uiDds135.atMs=dMs(0)?dMs(0):1u;
        log100(ch,p,r,2);
        return true;
    }
    void observeVoiceS2_135(unsigned port,unsigned m,const uint8_t *p,unsigned n,bool fromHost){
        if(!s2SvcEn135||!p||n<7u)return;
        if(voiceSubForPort135(port)!=2u)return;
        if(fromHost){
            if(m==0x20u){++s2Svc135.s2VoiceDial;s2Svc135.s2VoiceRspRes=0xffffu;s2Svc135.s2VoiceRspErr=0xffffu;}
            return;
        }
        if(p[0]==2u&&m==0x20u){
            uint32_t l=0;const uint8_t *vr=cbq_tlv(p+7u,n-7u,2u,&l);
            if(vr&&l==4u){s2Svc135.s2VoiceRspRes=cbq_rd16(vr);s2Svc135.s2VoiceRspErr=cbq_rd16(vr+2u);}
            const uint8_t *v14=cbq_tlv(p+7u,n-7u,0x14u,&l);
            if(v14&&l==2u)s2Svc135.s2VoiceEndCause=cbq_rd16(v14);
            return;
        }
        if(p[0]==4u&&m==0x2eu){
            ++s2Svc135.s2VoiceInd2e;
            uint32_t l=0;const uint8_t *v1=cbq_tlv(p+7u,n-7u,1u,&l);
            if(v1&&l>=1u&&v1[0]>=1u){
                const unsigned nc=v1[0];
                const unsigned stride=(l==1u+nc*7u)?7u:8u;
                for(unsigned k=0;k<nc&&1u+k*stride+5u<=l;++k){
                    const uint8_t *it=v1+1u+k*stride;
                    s2Svc135.s2VoiceCallSt=it[1];
                    s2Svc135.s2VoiceMode=it[4];
                }
            }
            const uint8_t *v2a=cbq_tlv(p+7u,n-7u,0x2au,&l);
            if(v2a&&l>=4u&&v2a[0]>=1u){
                s2Svc135.s2VoiceEndCause=cbq_rd16(v2a+2u);
            }
        }
    }
    // Cumulative host-side diagnostics. Never store identifiers or raw TLVs.
    // Session buckets: secondary GW (2), slot 2 non-provisioning (7), other.
    struct EfC3 { unsigned seen[3],attrs[3],admit[2],blocked[2],slotDeny[2]; } efC3;
    unsigned observeEfC3(unsigned svc,unsigned msg,const uint8_t *p,unsigned n){
        if(svc!=11u||(msg!=0x20u&&msg!=0x24u)||!s2SvcEn135||!dsdsEn132)return 2u;
        uint32_t len=0;
        const auto *f=cbq_tlv(p,n,2,&len);
        if(!f||len<2u||cbq_rd16(f)!=0x2fe2u)return 2u;
        const auto *sess=cbq_tlv(p,n,1,&len);
        const unsigned bucket=!sess||len!=2u||sess[1]?2u:sess[0]==2u?0u:sess[0]==7u?1u:2u;
        if(msg==0x24u){++efC3.attrs[bucket];return 2u;}
        ++efC3.seen[bucket];
        return bucket;
    }
    void trackS2Sim135(unsigned port,const uint8_t *q,unsigned n){
        if(!s2SvcEn135||!dsdsEn132||!q||n<7u)return;
        uint32_t ls=0;const uint8_t *sess=cbq_tlv(q+7u,n-7u,1u,&ls);
        if(!sess||ls<1u)return;
        const uint8_t st=sess[0];
        if(st!=2u&&st!=7u)return;
        uint32_t lf=0;const uint8_t *f=cbq_tlv(q+7u,n-7u,2u,&lf);
        if(!f||lf<5u)return;
        const unsigned fid=cbq_rd16(f);
        // ef90 allows MF ICCID on both secondary sessions. Never treat
        // elementary files from the primary GW as belonging to slot 2.
        if(fid!=0x2fe2u&&(st!=2u||(fid!=0x6f07u&&fid!=0x6f46u)))return;
        if(fid==0x2fe2u)s2IdTrace135|=1u;
        for(auto &e:s2SimReads135)if(!e.port){e={port,cbq_rd16(q+1u),fid};return;}
        s2SimReads135[0]={port,cbq_rd16(q+1u),fid};
    }
    void answerS2Sim135(unsigned dp,const uint8_t *p,unsigned n){
        if(!s2SvcEn135||!p||n<7u)return;
        for(auto &e:s2SimReads135){
            if(e.port!=dp||e.txn!=cbq_rd16(p+1u))continue;
            const unsigned fid=e.file;e={};
            if(fid==0x2fe2u)s2IdTrace135|=2u;
            if(!success89(p,n)||!shape90(p+7u,n-7u))return;
            uint32_t ls=0;const uint8_t *sw=cbq_tlv(p+7u,n-7u,0x10u,&ls);
            if(sw&&(ls!=2u||sw[0]!=0x90u||sw[1]!=0u))return;
            uint32_t lv=0;const uint8_t *v=cbq_tlv(p+7u,n-7u,0x11u,&lv);
            if(!v||lv<2u||cbq_rd16(v)!=lv-2u)return;
            const uint8_t *d=v+2u;const unsigned dl=lv-2u;
            if(fid==0x2fe2u){
                uint8_t tmp[10]={};
                s2IdTrace135|=4u;
                if(decode89(0x2fe2u,d,dl,tmp)){
                    s2IdTrace135|=8u;
                    const bool changed=!(have2_135&1u)||memcmp(tmp,ic2_135,10u)!=0;
                    memcpy(ic2_135,tmp,10u);have2_135|=1u;
                    if(changed)indicate89();
                }
                wipe89(tmp,sizeof tmp);
            }else if(fid==0x6f07u&&dl>=4u){
                // 0-PII telemetry: decode ONLY 5-digit HPLMN (MCC + 2-digit MNC) for logs.
                const unsigned d1=(d[1]>>4)&0xfu,d2=d[2]&0xfu,d3=(d[2]>>4)&0xfu,d4=d[3]&0xfu,d5=(d[3]>>4)&0xfu;
                if(d1<=9u&&d2<=9u&&d3<=9u&&d4<=9u&&d5<=9u){
                    s2Svc135.s2HomeMcc=(uint16_t)(d1*100u+d2*10u+d3);
                    s2Svc135.s2HomeMnc=(uint16_t)(d4*10u+d5);
                }
                // RAM-only Slot 2 IMSI BCD for BSP 0xB00C TLV 0x47 (never logged, wiped on switch/reset/disable).
                uint8_t tmp[10]={};
                if(decode89(0x6f07u,d,dl,tmp)){
                    const bool changed=!(have2_135&2u)||memcmp(tmp,im2_135,8u)!=0;
                    memcpy(im2_135,tmp,8u);have2_135|=2u;
                    if(changed)indicate89();
                }
                wipe89(tmp,sizeof tmp);
            }else if(fid==0x6f46u&&dl>=2u){
                unsigned w=0u;
                for(unsigned i=1u;i<dl&&w<16u;++i){
                    const uint8_t ch=d[i];
                    if(ch==0xffu||ch==0u)break;
                    if(ch==' ')s2Svc135.s2Spn[w++]='_';
                    else if(ch>32u&&ch<127u)s2Svc135.s2Spn[w++]=(char)ch;
                }
                while(w&&s2Svc135.s2Spn[w-1u]=='_')--w;
                s2Svc135.s2Spn[w]=0;
            }
            return;
        }
    }
    unsigned s2ImsUp135()const{
        const unsigned mc=activeMuxCnt129();
        for(unsigned m=1u;m<mc;++m){
            for(unsigned f=0u;f<2u;++f){
                const auto &d=slotMux129(m,f);
                if(d.sub132==2u&&d.state==Live123)return 1u;
            }
        }
        return 0u;
    }
    unsigned s2WdsV4Up135()const{
        const auto &d=slotMux129(0u,0u);
        return (d.sub132==2u&&d.state==Live123&&d.ip!=0u)?1u:0u;
    }
    unsigned s2WdsV6Up135()const{
        const auto &d=slotMux129(0u,1u);
        return (d.sub132==2u&&d.state==Live123&&d.ip6Valid!=0u)?1u:0u;
    }
    void setDsds132(bool en){
        const uint8_t next=en?1u:0u;
        if(dsdsEn132==next)return;
        dsdsEn132=next;
        if(!next){
            if(s2RoamEn134){s2Roam134.bounceBusy=0u;s2Roam134.step=S2Idle134;}
            finishSec132(13);
            retireNasPoolSub132(1u);
            if(nas4b132.ackMask==0x03u||nas4b132.wantMask==0x03u){
                nas4b132.wantMask=0x01u;
                nas4b132.retries=0u;
            }
            activeDds132=1u;
            ddsSwitching132=0u;
        }else{
            if(tape.seen92&&tape.latest92.secondary==2u){
                nas4b132.wantMask=0x03u;
                nas4b132.retries=0u;
            }
            if(!sec132.commit&&sec132.stage==5&&sec132.reason!=10u){
                sec132.arm=0;sec132.stage=0;sec132.tried=0;
            }
        }
    }
    bool dsdsDue132(unsigned now,bool fatal=false)const{
        if(sec132Due(now,fatal))return true;
        if(nas4b132.inFlight)return true;
        if(dsdsEn132&&modeSeen89&&mode89==0u&&tape.seen92&&tape.latest92.secondary==2u&&tape.states[1]==1u&&
           nas4b132.ackMask!=0x03u&&nas4b132.retries<3u&&(!nasPoolEn128||(nasPool128[0].slot1&&nasPool128[0].bindState==2u)))return true;
        if(modeSeen89&&mode89==0u&&nas4b132.wantMask==0x01u&&nas4b132.ackMask!=0x01u&&nas4b132.retries<3u)return true;
        if(s2RoamDue134(now))return true;
        if(s2StabEn136b&&(s2Stab136b.s1Step!=0u||s1GuardReadyNow136b(now)))return true;
        return false;
    }
    void lpaFreeClient133(){
        if(lpa133.uimSlot1&&lpa133.uimSlot1-1u<CBQ_MAX_CLIENTS&&
           b.client[lpa133.uimSlot1-1u].used&&b.client[lpa133.uimSlot1-1u].channel==CBQ_INTERNAL){
            cbq_client_free(&b,lpa133.uimSlot1-1u);
        }
        lpa133.uimSlot1=0u;
    }
    void setLpa133(bool en){
        const uint8_t next=en?1u:0u;
        if(lpaEn133==next)return;
        lpaEn133=next;
        if(!next){
            lpa133.session=Lpa133::SessNone;
            lpa133.rebindPending=0u;
            lpa133.donePending=0u;
            lpa133.activeSlot1=0u;
            lpa133.waitMsg=0u;
            for(unsigned i=0;i<Lpa133::kJobs;++i)lpa133.jobs[i].state=Lpa133::JobFree;
            lpa133.chOpen=0u;lpa133.chId=0u;lpa133.step=Lpa133::StepIdle;lpa133.openRetries=0u;
            lpaFreeClient133();
            sec132.rebind133=0u;
        }
    }
    bool lpaDue133(unsigned now)const{
        (void)now;
        if(!lpaEn133||stopped91)return false;
        if(lpa133.step!=Lpa133::StepIdle||lpa133.donePending||lpa133.activeSlot1||
           lpa133.session||lpa133.chOpen||lpa133.rebindPending)return true;
        for(unsigned i=0;i<Lpa133::kJobs;++i)if(lpa133.jobs[i].state!=Lpa133::JobFree)return true;
        return false;
    }
    void onLpaControl133(unsigned ch,unsigned msg,const cbq_result &r){
        if(!lpaEn133)return;
        if(msg==CBQ_CTL_SYNC)lpa133.onClientGone(ch,0u,true);
        else if(msg==CBQ_CTL_RELEASE_CLIENT_ID&&r.service==Lpa133::kSvcVinyl)lpa133.onClientGone(ch,r.cid,false);
    }
    bool lpaSendUim133(unsigned mode,unsigned now){
        auto *srv=cbq_server_find(&b,11u);
        if(!srv||count>=255u)return false;
        if(!lpa133.uimSlot1||lpa133.uimSlot1-1u>=CBQ_MAX_CLIENTS||
           !b.client[lpa133.uimSlot1-1u].used||b.client[lpa133.uimSlot1-1u].channel!=CBQ_INTERNAL||
           b.client[lpa133.uimSlot1-1u].service!=11u){
            lpa133.uimSlot1=0u;
            const int sl=cbq_client_alloc(&b,CBQ_INTERNAL,11u);
            if(sl<0)return false;
            lpa133.uimSlot1=(unsigned)sl+1u;
        }
        const unsigned ci=lpa133.uimSlot1-1u;
        auto &j=jobs[(head+count)%256u];
        unsigned sduLen=0u;
        if(mode==0u)sduLen=lpa133.buildOpenSdu(j.sdu,sizeof j.sdu,now);
        else if(mode==1u)sduLen=lpa133.buildApduSdu(j.sdu,sizeof j.sdu,now);
        else if(mode==2u)sduLen=lpa133.buildCloseSdu(j.sdu,sizeof j.sdu,now);
        else if(mode==3u)sduLen=lpa133.buildPoll2fSdu(j.sdu,sizeof j.sdu,now);
        if(!sduLen)return false;
        j.r={CBQ_TO_MODEM,sduLen,srv->node,srv->port,cbq_port85(&b,ci),CBQ_INTERNAL,11u,b.client[ci].cid};
        ++count;
        return true;
    }
    // Keep the chunk TLVs out of the queue-draining loop's frame.
    __attribute__((noinline)) unsigned buildLpaChunk133(uint8_t *ch){
        return lpa133.buildOutput(ch,out,sizeof out);
    }
    bool flushLpa133(){
        if(!lpaEn133)return false;
        bool sent=false;
        while(lpa133.donePending&&lpa133.step==Lpa133::StepIdle){
            const uint8_t ch=lpa133.done.channel;
            if(ch>=2u){lpa133.donePending=0u;break;}
            if(rx[ch].count>=1000u)break;
            uint8_t outCh=0u;
            const unsigned flen=buildLpaChunk133(&outCh);
            if(!flen)break;
            emit(outCh,flen);
            wipe89(out,flen);
            sent=true;
        }
        return sent;
    }
    __attribute__((noinline)) void continueUim133(unsigned now){
        if(!lpaSendUim133(1u,now)){
            lpaFinish133(1u,Lpa133::ReasonNoClient,0u,now);
            flushLpa133();
        }
    }
    void lpaFinish133(uint8_t status,uint8_t reason,uint32_t detail,unsigned now){
        if(lpa133.activeSlot1){
            const int ai=lpa133.activeJob();
            const Lpa133::Job j=lpa133.jobs[ai];
            lpa133.jobs[ai].state=Lpa133::JobFree;
            lpa133.activeSlot1=0u;
            const bool alive=(cbq_client_find(&b,j.channel,Lpa133::kSvcVinyl,j.cid)>=0);
            lpa133.done=j;
            lpa133.doneStatus=status;
            lpa133.doneSw1=lpa133.sw1;
            lpa133.doneSw2=lpa133.sw2;
            lpa133.donePending=alive?1u:0u;
            lpa133.doneChunk=0u;
            lpa133.doneLen=status?0u:lpa133.respLen;
            lpa133.lastCmd=j.cmd;
            lpa133.lastSw=((uint32_t)lpa133.sw1<<8)|lpa133.sw2;
            lpa133.lastReason=reason;
            if(status){lpa133.lastErr=detail;++lpa133.uimErrCnt;}
            else{lpa133.lastErr=0u;++tape.served;}
            lpa133.noteCache(j,status);
            if(!status&&Lpa133::isWriteCmd(j.cmd)){
                lpa133.invalidateCache();
                if(j.cmd==Lpa133::kCmdEnable||j.cmd==Lpa133::kCmdDisable||
                   j.cmd==Lpa133::kCmdDelete||j.cmd==Lpa133::kCmdMemoryReset){
                    const uint32_t er=Lpa133::parseEs10cResult(j.cmd,lpa133.respBuf,lpa133.respLen);
                    if(er==0u){
                        lpa133.lastMutateMs=now?now:1u;
                        lpa133.rebindPending=1u;
                        lpa133.rebindCmd=j.cmd;
                        lpa133.rebindRetries=0u;
                        lpa133.rebindSawTransition=0u;
                        lpa133.rebindPollDone=0u;
                        lpa133.rebindAtMs=now?now:1u;
                        lpa133.rebindDeadline=now+20000u;
                    }
                }
            }
        }
        lpa133.waitMsg=0u;
        lpa133.bf2dRetried=0u;
        const uint8_t cmd=lpa133.done.cmd;
        const bool installing=Lpa133::isInstallCmd(cmd);
        const bool query=(cmd!=Lpa133::kCmdInternalEid&&cmd!=Lpa133::kCmdGetSession&&
                          cmd!=Lpa133::kCmdClearSession&&
                          Lpa133::cacheableDer(lpa133.inBuf+lpa133.done.off,lpa133.done.len));
        const bool clientOk=(cbq_client_find(&b,lpa133.done.channel,Lpa133::kSvcVinyl,lpa133.done.cid)>=0);
        if(!status&&clientOk&&lpa133.chOpen&&!Lpa133::isTerminalCmd(cmd)&&
           (lpa133.session||installing||cmd==Lpa133::kCmdLoadBpp||query)){
            if(!lpa133.session){
                lpa133.sessCh=lpa133.done.channel;
                lpa133.sessCid=lpa133.done.cid;
                lpa133.sessSlot=lpa133.done.slot;
            }
            // LoadBpp also enters SessBatch. A subsequent query must not relabel it.
            batchReadOnly84=query&&!installing&&!Lpa133::isWriteCmd(cmd)&&
                (!lpa133.session||(lpa133.session==Lpa133::SessBatch&&batchReadOnly84));
            if(installing)lpa133.session=Lpa133::SessInstall;
            else if(cmd==Lpa133::kCmdLoadBpp||lpa133.session!=Lpa133::SessInstall){
                if(cmd==Lpa133::kCmdLoadBpp||lpa133.session!=Lpa133::SessBatch)
                    lpa133.sessLimit=now+Lpa133::kSessionBatchLimitMs;
                lpa133.session=Lpa133::SessBatch;
            }
            lpa133.sessDeadline=now+(lpa133.session==Lpa133::SessInstall?Lpa133::kSessionInstallMs:Lpa133::kSessionBatchIdleMs);
            if(lpa133.session==Lpa133::SessBatch&&(int32_t)(lpa133.sessDeadline-lpa133.sessLimit)>0)
                lpa133.sessDeadline=lpa133.sessLimit;
            lpa133.step=Lpa133::StepIdle;
            return;
        }
        lpa133.session=Lpa133::SessNone;
        if(lpa133.chOpen){
            if(!lpaSendUim133(2u,now)){
                lpa133.chOpen=0u;lpa133.chId=0u;lpa133.step=Lpa133::StepIdle;lpaFreeClient133();
            }
        }else{
            lpa133.step=Lpa133::StepIdle;
            lpaFreeClient133();
        }
    }
    void lpaBegin133(unsigned now){
        const int ai=lpa133.activeJob();
        if(ai<0)return;
        Lpa133::Job &j=lpa133.jobs[ai];
        if(j.slot!=Lpa133::kEuiccSlot||!tape.ready){
            lpaFinish133(1u,Lpa133::ReasonInactive,j.slot,now);return;
        }
        j.deadline=now+Lpa133::kSessionInstallMs;
        lpa133.respLen=lpa133.segIdx=lpa133.fragPos=lpa133.block=lpa133.getRespRounds=0u;
        lpa133.getMore=lpa133.retry6c=lpa133.sw1=lpa133.sw2=lpa133.bf2dRetried=lpa133.openRetries=0u;lpa133.bf2dLen=0u;
        if(j.cmd==Lpa133::kCmdGetSession||j.cmd==Lpa133::kCmdClearSession){
            lpaFinish133(0u,Lpa133::ReasonOk,0u,now);return;
        }
        if(j.cmd==Lpa133::kCmdEnable||j.cmd==Lpa133::kCmdDisable){
            if(Lpa133::patchRefreshFlag(lpa133.inBuf+j.off,j.len)==0u)++lpa133.refreshPatched;
        }
        if(lpa133.takeCache(j)){lpaFinish133(0u,Lpa133::ReasonOk,0u,now);return;}
        if(j.cmd==Lpa133::kCmdInternalEid){
            lpa133.seg[0]={0u,6u};lpa133.segCount=1u;
        }else{
            lpa133.segCount=Lpa133::splitSegments(lpa133.inBuf+j.off,j.len,lpa133.seg,Lpa133::kSegments);
        }
        if(!lpa133.segCount){lpaFinish133(1u,Lpa133::ReasonSegments,0u,now);return;}
        for(uint32_t k=0;k<lpa133.segCount;++k){
            if(lpa133.seg[k].len>256u*Lpa133::kApduData){lpaFinish133(1u,Lpa133::ReasonSegments,k,now);return;}
        }
        if(lpa133.session&&lpa133.chOpen&&lpa133.sessionOwner(j)){
            if(!lpaSendUim133(1u,now))lpaFinish133(1u,Lpa133::ReasonNoClient,0u,now);
            return;
        }
        if(!lpaSendUim133(0u,now))lpaFinish133(1u,Lpa133::ReasonNoClient,0u,now);
    }
    void onSlot2Status133(bool fromInd){
        const unsigned now=dMs(0);
        if(lpa133.hadActivity&&reopened123()&&card89){
            if(lpa133.prevS1Up&&(tape.states[0]!=1u||stopped91)){++lpa133.slot1Drops;lpa133.prevS1Up=0u;}
            else if(tape.states[0]==1u&&!stopped91&&subNet132[0].reg==1u)lpa133.prevS1Up=1u;
        }
        const uint32_t curHash=Lpa133::aidHash(tape.secUsim132,tape.secAidLen132);
        const bool aidChanged=(lpa133.prevS2Valid&&curHash!=lpa133.prevS2AidHash);
        if(lpa133.prevS2Valid){
            const bool changed=(tape.states[1]!=lpa133.prevS2State)||
                               (tape.latest92.secondary!=lpa133.prevS2Sec)||
                               (tape.apps[1]!=lpa133.prevS2Apps)||aidChanged;
            if(changed){
                ++lpa133.slot2Refresh;
                if(s2SvcEn135)clearS2SimId135();
                if(lpa133.rebindPending)lpa133.rebindSawTransition=1u;
            }
        }
        lpa133.prevS2Valid=1u;
        lpa133.prevS2State=(uint8_t)tape.states[1];
        lpa133.prevS2Sec=(uint8_t)tape.latest92.secondary;
        lpa133.prevS2Apps=(uint8_t)tape.apps[1];
        lpa133.prevS2Elig=(uint8_t)tape.sec132.eligible;
        lpa133.prevS2AidHash=curHash;
        if(!lpaEn133||!dsdsEn132||stopped91)return;
        if(tape.states[1]==1u&&tape.apps[1]==0u&&tape.latest92.secondary==1u){
            if(sec132.stage>=1u&&sec132.stage<=4u)finishSec132(14);
            if(lpa133.rebindPending||nas4b132.ackMask==0x03u||nasPool128[1].slot1){
                retireNasPoolSub132(1u);
                if(nas4b132.ackMask==0x03u||nas4b132.wantMask==0x03u){nas4b132.wantMask=0x01u;nas4b132.retries=0u;}
                if(lpa133.rebindPending&&lpa133.rebindCmd==Lpa133::kCmdDisable)lpa133.rebindPending=0u;
            }
            return;
        }
        if(tape.states[1]==1u&&tape.latest92.secondary==1u&&tape.sec132.eligible&&
           tape.secAidLen132>=7u&&tape.secAidLen132<=16u){
            if(sec132.stage==5u&&(lpa133.rebindPending||(fromInd&&lpa133.hadActivity))){
                const bool coolOk=(!lpa133.rebindLastTryMs||(now>=lpa133.rebindLastTryMs&&now-lpa133.rebindLastTryMs>=1500u));
                if(coolOk&&lpa133.rebindRetries<3u){
                    ++lpa133.rebindRetries;
                    lpa133.rebindLastTryMs=now?now:1u;
                    sec132.arm=0u;sec132.stage=0u;sec132.commit=0u;sec132.tried=0u;sec132.reason=0u;
                    sec132.rebind133=1u;sec132.rebindAtMs=now?now:1u;
                }
            }
            return;
        }
        if(tape.states[1]==1u&&tape.latest92.secondary==2u){
            if(lpa133.rebindPending&&(lpa133.rebindSawTransition||aidChanged)){
                lpa133.rebindPending=0u;
                if(nas4b132.wantMask!=0x03u){nas4b132.wantMask=0x03u;nas4b132.retries=0u;}
                if(s2StabEn136b&&s2RoamEn134)onS2ProfileChanged134();
            }else if(s2StabEn136b&&s2RoamEn134&&aidChanged&&s2Roam134.rounds>0u){
                onS2ProfileChanged134();
            }
        }
    }
    void replyLpa133(const uint8_t *p,unsigned n){
        if(!lpaEn133||!Lpa133::sduOk(p,n)||p[0]!=CBQ_QMI_RESPONSE||!lpa133.waitMsg||
           cbq_rd16(p+1u)!=lpa133.waitTxn||cbq_rd16(p+3u)!=lpa133.waitMsg)return;
        const unsigned now=dMs(0);
        const uint32_t qerr=Lpa133::qmiErr(p,n);
        const uint8_t st=lpa133.step;
        lpa133.waitMsg=0u;
        if(st==Lpa133::StepPoll2f){
            lpa133.step=Lpa133::StepIdle;
            if(!lpa133.chOpen)lpaFreeClient133();
            if(!qerr&&shape90(p+7u,n-7u)){
                uint32_t l19=0u;auto *v19=cbq_tlv(p+7u,n-7u,19u,&l19);
                if(v19&&tape.extended82(v19,l19))onSlot2Status133(false);
            }
            return;
        }
        if(st==Lpa133::StepClose){
            // Close is cleanup after settled APDU; UICC REFRESH may have already closed the channel.
            lpa133.chOpen=0u;lpa133.chId=0u;lpa133.step=Lpa133::StepIdle;lpa133.openRetries=0u;
            lpaFreeClient133();
            flushLpa133();
            return;
        }
        if(qerr){
            const bool inRefresh=(lpa133.rebindPending!=0u)||(tape.states[1]!=1u)||
                (lpa133.lastMutateMs&&now>=lpa133.lastMutateMs&&now-lpa133.lastMutateMs<5000u);
            const bool retryable=(qerr==Lpa133::kErrInternal||qerr==Lpa133::kErrDeviceInUse||
                qerr==10u||qerr==14u||qerr==71u);
            if(st==Lpa133::StepOpen&&inRefresh&&retryable&&lpa133.openRetries<25u){
                ++lpa133.openRetries;++lpa133.openRetryCnt;
                lpa133.step=Lpa133::StepOpenWait;lpa133.stepDeadline=now+150u;
                lpaFreeClient133();
                return;
            }
            lpaFinish133(1u,Lpa133::ReasonQmi,qerr,now);flushLpa133();return;
        }
        if(st==Lpa133::StepOpen){
            uint32_t lch=0u,lsw=0u;
            const uint8_t *chv=cbq_tlv(p+7u,n-7u,0x10u,&lch);
            const uint8_t *swv=cbq_tlv(p+7u,n-7u,0x11u,&lsw);
            if(!chv||lch!=1u||!chv[0]||chv[0]>19u){
                lpaFinish133(1u,Lpa133::ReasonQmi,0u,now);flushLpa133();return;
            }
            lpa133.chId=chv[0];lpa133.chOpen=1u;
            if(swv&&lsw==2u&&(swv[0]!=0x90u||swv[1]!=0u)){
                lpa133.sw1=swv[0];lpa133.sw2=swv[1];
                lpaFinish133(1u,Lpa133::ReasonSw,((uint32_t)swv[0]<<8)|swv[1],now);flushLpa133();return;
            }
            continueUim133(now);
            return;
        }
        if(st==Lpa133::StepApdu){
            uint32_t la=0u;
            const uint8_t *av=cbq_tlv(p+7u,n-7u,0x10u,&la);
            if(!av||la<4u||cbq_rd16(av)+2u!=la||cbq_rd16(av)<2u){
                lpaFinish133(1u,Lpa133::ReasonQmi,0u,now);flushLpa133();return;
            }
            const uint32_t bytes=cbq_rd16(av)-2u;
            lpa133.sw1=av[2u+bytes];lpa133.sw2=av[3u+bytes];
            if(lpa133.respLen>Lpa133::kRespCap || bytes>Lpa133::kRespCap-lpa133.respLen){
                lpaFinish133(1u,Lpa133::ReasonRoom,bytes,now);flushLpa133();return;
            }
            if(bytes){memcpy(lpa133.respBuf+lpa133.respLen,av+2u,bytes);lpa133.respLen+=bytes;}
            if(lpa133.sw1==0x61u){
                if(++lpa133.getRespRounds>Lpa133::kMaxGetRespRounds){
                    lpaFinish133(1u,Lpa133::ReasonRoom,0x6100u|lpa133.sw2,now);flushLpa133();return;
                }
                lpa133.getMore=1u;lpa133.retry6c=0u;
                continueUim133(now);
                return;
            }
            if(lpa133.sw1==0x6cu&&lpa133.getMore&&lpa133.retry6c<2u){
                ++lpa133.retry6c;
                continueUim133(now);
                return;
            }
            const int ai=lpa133.activeJob();
            if(ai>=0&&lpa133.sw1==0x6au&&lpa133.sw2==0x80u&&!lpa133.bf2dRetried&&
               lpa133.jobs[ai].cmd!=Lpa133::kCmdInternalEid){
                const uint32_t slen=Lpa133::sanitizeBf2d(lpa133.inBuf+lpa133.jobs[ai].off,lpa133.jobs[ai].len,
                                                         lpa133.bf2dBuf,sizeof lpa133.bf2dBuf);
                if(slen>0u){
                    lpa133.bf2dRetried=1u;lpa133.bf2dLen=slen;++lpa133.bf2dFixCnt;
                    lpa133.seg[0]={0u,slen};lpa133.segCount=1u;
                    lpa133.segIdx=lpa133.fragPos=lpa133.block=lpa133.respLen=lpa133.getRespRounds=0u;
                    lpa133.getMore=lpa133.retry6c=lpa133.sw1=lpa133.sw2=0u;
                    continueUim133(now);
                    return;
                }
            }
            if(lpa133.sw1!=0x90u||lpa133.sw2!=0u){
                lpaFinish133(1u,Lpa133::ReasonSw,((uint32_t)lpa133.sw1<<8)|lpa133.sw2,now);flushLpa133();return;
            }
            lpa133.getMore=0u;lpa133.retry6c=0u;
            if(lpa133.fragPos<lpa133.seg[lpa133.segIdx].len){
                continueUim133(now);
                return;
            }
            if(ai>=0&&lpa133.jobs[ai].cmd==Lpa133::kCmdLoadBpp&&lpa133.respLen>=3u&&
               lpa133.respBuf[0]==0xbfu&&lpa133.respBuf[1]==0x37u){
                lpaFinish133(0u,Lpa133::ReasonOk,0u,now);flushLpa133();return;
            }
            if(++lpa133.segIdx<lpa133.segCount){
                lpa133.fragPos=lpa133.block=lpa133.respLen=lpa133.getRespRounds=0u;
                continueUim133(now);
                return;
            }
            if(ai>=0&&lpa133.jobs[ai].cmd==Lpa133::kCmdInternalEid){
                uint32_t tag=0u,len=0u;
                uint32_t h=Lpa133::derItem(lpa133.respBuf,lpa133.respLen,&tag,&len);
                const uint32_t at=(h&&tag==0xbf3eu)?h:0u;
                h=Lpa133::derItem(lpa133.respBuf+at,lpa133.respLen-at,&tag,&len);
                if(!h||tag!=0x5au||len!=16u||!Lpa133::isBcd16(lpa133.respBuf+at+h)){
                    lpaFinish133(1u,Lpa133::ReasonSw,0u,now);flushLpa133();return;
                }
                lpa133.seedEid(lpa133.respBuf+at+h);
            }
            lpaFinish133(0u,Lpa133::ReasonOk,0u,now);
            flushLpa133();
        }
    }
    void workLpa133(){
        if(!lpaEn133||stopped91)return;
        const unsigned now=dMs(0);
        if(!lpa133.eidValid&&tape.len[0]==21u)lpa133.seedEid(tape.der[0]+5u);
        if(lpa133.activeSlot1&&(int32_t)(now-lpa133.jobs[lpa133.activeJob()].deadline)>=0){
            lpaFinish133(1u,Lpa133::ReasonTimeout,0u,now);return;
        }
        for(unsigned i=0;i<Lpa133::kJobs;++i){
            if(lpa133.jobs[i].state==Lpa133::JobRecv&&(int32_t)(now-lpa133.jobs[i].deadline)>=0)
                lpa133.jobs[i].state=Lpa133::JobFree;
        }
        if(lpa133.step!=Lpa133::StepIdle&&(int32_t)(now-lpa133.stepDeadline)>=0){
            lpa133.waitMsg=0u;
            if(lpa133.step==Lpa133::StepOpenWait){
                if(!lpa133.activeSlot1){
                    lpa133.step=Lpa133::StepIdle;
                }else if(isdrExtBusy133||!cbq_server_find(&b,11u)||count>=240u){
                    lpa133.stepDeadline=now+100u;return;
                }else if(!lpaSendUim133(0u,now)){
                    lpaFinish133(1u,Lpa133::ReasonNoClient,0u,now);flushLpa133();
                }
                return;
            }else if(lpa133.step==Lpa133::StepClose){
                lpa133.chOpen=0u;lpa133.chId=0u;lpa133.step=Lpa133::StepIdle;lpaFreeClient133();
            }else if(lpa133.step==Lpa133::StepPoll2f){
                lpa133.step=Lpa133::StepIdle;if(!lpa133.chOpen)lpaFreeClient133();
            }else if(lpa133.activeSlot1){
                lpaFinish133(1u,Lpa133::ReasonTimeout,0u,now);
            }else{
                lpa133.step=Lpa133::StepIdle;if(!lpa133.chOpen)lpaFreeClient133();
            }
        }
        if(lpa133.step!=Lpa133::StepIdle)return;
        if(lpa133.session&&!lpa133.activeSlot1&&
           ((int32_t)(now-lpa133.sessDeadline)>=0||
            (lpa133.session==Lpa133::SessBatch&&lpa133.hasOtherReadyJob()))){
            lpa133.session=Lpa133::SessNone;
            if(lpa133.chOpen){
                if(!lpaSendUim133(2u,now)){lpa133.chOpen=0u;lpa133.chId=0u;lpaFreeClient133();}
                return;
            }
        }
        if(!lpa133.session&&lpa133.chOpen&&!lpa133.activeSlot1){
            if(!lpaSendUim133(2u,now)){lpa133.chOpen=0u;lpa133.chId=0u;lpaFreeClient133();}
            return;
        }
        flushLpa133();
        if(lpa133.donePending)return;
        int next=-1;
        for(unsigned i=0;i<Lpa133::kJobs;++i){
            if(lpa133.jobs[i].state==Lpa133::JobReady&&
               (!lpa133.session||lpa133.sessionOwner(lpa133.jobs[i]))&&
               (next<0||(int32_t)(lpa133.jobs[i].seq-lpa133.jobs[next].seq)<0))
                next=(int)i;
        }
        if(next>=0){
            const Lpa133::Job &nj=lpa133.jobs[next];
            const bool localOnly=(nj.cmd==Lpa133::kCmdGetSession||nj.cmd==Lpa133::kCmdClearSession||
                (!lpa133.rebindPending&&nj.cmd!=Lpa133::kCmdInternalEid&&
                 Lpa133::cacheableDer(lpa133.inBuf+nj.off,nj.len)&&
                 lpa133.findCache(nj.cmd,lpa133.inBuf+nj.off,nj.len)>=0));
            if(!localOnly){
                if(!lpa133.chOpen&&isdrExtBusy133)return;
                if(!cbq_server_find(&b,11u)||count>=240u)return;
            }
            lpa133.activeSlot1=(uint8_t)(next+1);
            lpaBegin133(now);
            flushLpa133();
            return;
        }
        if(lpa133.rebindPending){
            if((int32_t)(now-lpa133.rebindDeadline)>=0){
                lpa133.rebindPending=0u;
            }else if(!lpa133.rebindSawTransition&&!lpa133.chOpen&&!isdrExtBusy133&&
                     cbq_server_find(&b,11u)&&count<240u){
                if((lpa133.rebindPollDone==0u&&now-lpa133.rebindAtMs>=2500u)||
                   (lpa133.rebindPollDone==1u&&now-lpa133.rebindAtMs>=6000u)){
                    ++lpa133.rebindPollDone;
                    lpaSendUim133(3u,now);
                }
            }
        }
    }
    void reset89(){
        for(auto &w:numWaitC4)if(w.port){w={};++numLostC4;}
        finish93(13);
        finishSec132(13);
        if(lpaEn133){
            lpa133.session=Lpa133::SessNone;
            lpa133.activeSlot1=0u;lpa133.donePending=0u;lpa133.waitMsg=0u;
            lpa133.chOpen=0u;lpa133.chId=0u;lpa133.step=Lpa133::StepIdle;lpa133.openRetries=0u;
            for(unsigned li=0;li<Lpa133::kJobs;++li)lpa133.jobs[li].state=Lpa133::JobFree;
            lpaFreeClient133();
        }
        if(!sec132.commit&&sec132.stage==5){sec132.arm=0;sec132.stage=0;sec132.tried=0;}
        closeImssPort128();
        wmsSmsWin128=wmsWinCsReady128=0u;wmsWinCsReadyMs128=0u;clearWmsHold128();
        if(verifySlot90&&b.client[verifySlot90-1].used&&b.client[verifySlot90-1].channel==CBQ_INTERNAL)
            cbq_client_free(&b,verifySlot90-1);
        verifySlot90=verifyAt90=verify90=0;
        __atomic_store_n(&pdpBlocked127,0u,__ATOMIC_RELEASE);
        if(held89){wipe89(&waiting89,sizeof waiting89);++heldCancel91;}
        tape.aidLen90=tape.gwPhysical90=tape.gwReady90=0;wipe89(tape.usim90,sizeof tape.usim90);
        tape.secAidLen132=tape.gwSecPhysical132=tape.gwSecReady132=0;wipe89(tape.secUsim132,sizeof tape.secUsim132);
        wipe89(ic89,sizeof ic89);wipe89(im89,sizeof im89);wipe89(reads89,sizeof reads89);
        if(s2SvcEn135){
            if(uiDds135.valid)completeUiDds135(false,activeDds132);
            clearS2SimId135();
            wipe89(dsdSub135,sizeof dsdSub135);
            wipe89(voiceSub135,sizeof voiceSub135);
        }
        deferredInitial89=0;
        clearAuto84();batchReadOnly84=0u;
        for(auto &h:hold124)if(h.r.len&&h.early124){
            wipe89(&h,sizeof h);--re124.holdNow;++re124.holdGone;
        }
        have89=active89=card89=stamp89=issued89=held89=retry90=0;
        for(auto &j:slot89){
            if(j && b.client[j-1].used && b.client[j-1].channel==CBQ_INTERNAL)cbq_client_free(&b,j-1);
            j=0;
        }
        if(s2RoamEn134){if(s2Roam134.bounceBusy){s2Roam134.bounceBusy=0u;s2Roam134.bounceDone=0u;if(dsdsEn132&&tape.seen92&&tape.latest92.secondary==2u){nas4b132.wantMask=0x03u;nas4b132.retries=0u;}}s2Roam134.step=S2Idle134;s2Roam134.boundPort=0u;s2Roam134.needInit=1u;}
        if(s2StabEn136b){auto &st=s2Stab136b;st.rejStreak=0u;st.rejPostLteStreak=0u;st.ltePending=0u;st.rejBouncePending=0u;st.healCount=0u;st.healActive=0u;st.noSrvSinceMs=0u;st.fullSinceMs=0u;st.lastBounceMs=0u;st.s1Step=0u;st.s1GuardUsed=0u;st.s1NoSrvSinceMs=0u;st.s1FullSinceMs=0u;st.s1LastGuardMs=0u;}
        cancel105();prune91();
    }
    void indicate89(){
        deferredInitial89=0;
        if(!active89||cbq_client_find(&b,channel89,226,cid89)<0)return;
        // Physical card, eUICC and a successful current-boot status are mandatory.
        bool up=card89 && tape.ready && cellPhysical;
        uint8_t t[128]={1,1,0,(uint8_t)(up?0:1),0x15,1,0,1};
        unsigned n=8;
        if(up){
            const uint8_t prov135=(s2SvcEn135&&dsdsEn132)?3u:2u;
            const uint8_t state[]={0x4f,1,0,2,0x50,1,0,prov135,0x51,1,0,prov135,0x53,1,0,1,
                0x56,1,0,1,0x57,1,0,1,0x58,1,0,0,0x59,1,0,1};
            memcpy(t+n,state,sizeof state);n+=sizeof state;
            if(have89&1){t[n]=0x42;t[n+1]=10;memcpy(t+n+3,ic89,10);n+=13;}
            if(have89&2){t[n]=0x43;t[n+1]=8;memcpy(t+n+3,im89,8);n+=11;}
            if(s2SvcEn135&&dsdsEn132){
                const uint8_t stype[]={0x63,1,0,0,0x64,1,0,0};
                memcpy(t+n,stype,sizeof stype);n+=sizeof stype;
                if(have2_135&1u){s2IdTrace135|=16u;t[n]=0x46;t[n+1]=10;memcpy(t+n+3,ic2_135,10);n+=13;}
                if(have2_135&2u){t[n]=0x47;t[n+1]=8;memcpy(t+n+3,im2_135,8);n+=11;}
                ++s2Svc135.s2ActInd;
            }
        }
        unsigned len=cbq_private_indication(0xb00c,226,cid89,t,n,out,sizeof out);
        emit(channel89,len);if(up)++act89;
        wipe89(t,sizeof t);wipe89(out,len);
    }
    static bool decode89(unsigned file,const uint8_t *p,unsigned n,uint8_t *dst){
        if(file==0x2fe2){
            if(n!=10)return false;
            for(unsigned i=0;i<10;i++){
                unsigned a=p[i]&15,h=p[i]>>4;
                if(a>9||(h>9 && !(i==9&&h==15)))return false;
                dst[i]=(uint8_t)((a<<4)|h);
            }
            return true;
        }
        if(file!=0x6f07||n!=9||p[0]!=8||(p[1]&15)!=9)return false;
        for(unsigned i=0;i<8;i++){
            unsigned a=p[i+1]>>4,h=i==7?15:(p[i+2]&15);
            if(a>9||(i!=7&&h>9))return false;
            dst[i]=(uint8_t)((a<<4)|h);
        }
        return true;
    }
    void track89(unsigned port,const uint8_t *q,unsigned n){
        uint32_t ls=0;auto *sess=cbq_tlv(q+7,n-7,1,&ls);
        if(dsdsEn132&&sess&&ls>=1u&&(sess[0]==2u||sess[0]==7u))return;
        uint32_t l=0;auto *f=cbq_tlv(q+7,n-7,2,&l);if(!f||l<5)return;
        if(cbq_rd16(f)!=0x2fe2&&cbq_rd16(f)!=0x6f07)return;
        for(auto &e:reads89)if(!e.port){e={port,cbq_rd16(q+1),cbq_rd16(f)};return;}
    }
    static bool success89(const uint8_t *p,unsigned n){
        uint32_t l=0;auto *r=cbq_tlv(p+7,n-7,2,&l);
        return r&&l==4&&!cbq_rd16(r)&&!cbq_rd16(r+2);
    }
    void answer89(unsigned dp,const uint8_t *p,unsigned n,bool internal){
        for(auto &e:reads89){
            if(e.port!=dp||e.txn!=cbq_rd16(p+1))continue;
            unsigned file=e.file;e={};
            uint32_t z=0;auto *w=cbq_tlv(p+7,n-7,16,&z);
            unsigned cls=!w?0:z!=2?1:(w[0]==0x90&&w[1]==0)?2:w[0]==0x91?3:w[0]==0x6a?4:w[0]==0x69?5:w[0]==0x98?6:7;
            if(file==0x6f07)first91(firstEF91);
            ef90log[en90++%32]={dMs(0),file,(unsigned)internal,val90(p,n,2,4),val90(p,n,2,4,2),cls,tape.gwReady90};
            if(!card89||!success89(p,n)||!shape90(p+7,n-7))return;
            uint32_t l=0;auto *sw=cbq_tlv(p+7,n-7,0x10,&l);
            if(sw&&(l!=2||sw[0]!=0x90||sw[1]))return;
            auto *v=cbq_tlv(p+7,n-7,0x11,&l);
            if(!v||l<2||cbq_rd16(v)!=l-2)return;
            uint8_t tmp[10]={};
            if(decode89(file,v+2,l-2,tmp)){
                unsigned bit=file==0x2fe2?1:2,len=bit==1?10:8;
                auto *dest=bit==1?ic89:im89;
                bool changed=!(have89&bit)||memcmp(tmp,dest,len);
                memcpy(dest,tmp,len);have89|=bit;if(!internal)cc89|=bit;
                if(changed)indicate89();
            }
            wipe89(tmp,sizeof tmp);return;
        }
    }
    // Five one-shot, read-only transactions: UIM/DMS on private ports, NAS on a borrowed CC port (c105). Never inject their replies into CC.
    void work89(){
        if(stopped91)return;
        decay96Tick(dMs(0));
        work93();
        workSec132();
        workNas4b132();
        workS2Roam134();
        workS1Guard136b();
        verifyMode90();
        workImss128();
        workWmsWin128();
        workLpa133();
        if(deferredInitial89 && ((!__atomic_load_n(&bootUimPending,__ATOMIC_ACQUIRE) &&
           !tape.ready) || dMs(0)-deferredInitial89>=16000u))indicate89();
        // Retry only the physical GW read once following readiness, never rebind PRI_GW.
        bool again=issued89&&card89&&!(have89&2)&&!slot89[1]&&tape.gwReady90&&(tape.gwPhysical90||tape.aidLen90)&&
            !retry90&&dMs(0)-stamp89>=6500;
        if(!held89 && (!stamp89||(issued89&&!again)))return;
        unsigned now=dMs(0);
        // CC can ask before the boot worker has started its slot/ISD-R probe.
        // The first extended status is the only one CC requests while in LPM.
        // Do not consume it with an unpopulated slot 2. Keep the old fallback
        // for manual boot and terminal probe failure, and bound a stuck worker.
        const bool probing=__atomic_load_n(&bootUimPending,__ATOMIC_ACQUIRE)!=0;
        const unsigned age=now-held89;
        if(held89 && (tape.ready||(!probing&&age>=8000u)||age>=16000u) && count<256){
            delay89=now-held89;held89=0;
            jobs[(head+count++)%256]=waiting89;wipe89(&waiting89,sizeof waiting89);
        }
        if(!stamp89||(issued89&&!again)||now-stamp89<1800||count>245||!card89||!cellPhysical)return;
        issued89=1;if(again)retry90=1;
        const uint8_t ic[]={1,2,0,6,0,2,5,0,0xe2,0x2f,2,0,0x3f,3,4,0,0,0,10,0};
        uint8_t im[]={1,2,0,0,0,2,7,0,7,0x6f,4,0,0x3f,0xff,0x7f,3,4,0,0,0,9,0};
        if(again&&!tape.aidLen90&&(ok89&2)==0){im[13]=0x20;im[14]=0x7f;}
        const unsigned sv[]={11,11,2,3,3},msg[]={32,32,37,36,77};
        for(unsigned k=0;k<5;k++){
            unsigned bit=1u<<k,s=sv[k],m=msg[k];
            if((again&&k!=1)||(k==1&&!tape.gwPhysical90&&!tape.aidLen90))continue;
            if((k<2&&(have89&bit))||(mask89&bit))continue;
            const uint8_t *a=k?im:ic;unsigned l=k==0?sizeof ic:k==1?sizeof im:0;
            auto *srv=cbq_server_find(&b,s);
            if(!srv||!policy90(s,m,a,l))continue;
            if(s==3){ask105(m);continue;}
            // Internal only: reuse the validated physical USIM AID, never a host
            // selector. Nonprovisioning slot 1 does not rewrite the GW index.
            unsigned az=(k==1&&(again||!tape.gwPhysical90))?tape.aidLen90:0;
            if(az>sizeof tape.usim90)continue;
            int i=cbq_client_alloc(&b,CBQ_INTERNAL,s);if(i<0)continue;
            slot89[k]=(unsigned)i+1;
            auto &j=jobs[(head+count++)%256];auto *q=j.sdu;
            j.r={CBQ_TO_MODEM,l+7,srv->node,srv->port,cbq_port85(&b,i),CBQ_INTERNAL,(uint8_t)s,b.client[i].cid};
            q[0]=0;cbq_wr16(q+1,k+1);cbq_wr16(q+3,m);cbq_wr16(q+5,l);if(l)memcpy(q+7,a,l);
            if(az){
                q[8]=2+az;q[10]=4;q[11]=az;memcpy(q+12,tape.usim90,az);
                memcpy(q+12+az,im+5,sizeof im-5);l+=az;cbq_wr16(q+5,l);j.r.len=l+7;
            }
            if(k==1)first91(firstStage91);
            if(k<2)track89(j.r.local_port,q,l+7);
        }
    }
    // c109: initial, empty CTL Sync on each QMUX lane. lk73 protects both
    // the QRTR registry and pending frames. Never wait on the GLINK worker.
    struct Gate109 { unsigned at,ready,timeout; bool pending; uint8_t frame[12]; } gate109[2];
    bool ready109() const {
        return cbq_server_find(&b,2)&&cbq_server_find(&b,3)&&
               cbq_server_find(&b,11)&&cbq_server_find(&b,12);
    }
    // Only the early, already-queued CTL sync can race UIM's initial
    // 0x32. Until ISD-R publishes the current eUICC capability, Tape77
    // would deliver this indication without TLV 0x21. Use the existing
    // CTL deadline. No change to service discovery, late opens or resets.
    bool syncReady109(const Gate109 &g) const {
        if(!ready109())return false;
        return !g.pending || tape.ready || firstReset91 || cycles96 ||
            !__atomic_load_n(&bootUimPending,__ATOMIC_ACQUIRE);
    }
    void submit109(unsigned ch,const uint8_t *p,unsigned n){
        if(ch<2 && !sync91[ch] && !stopped91 && n==12 && p[0]==CBQ_IF_TYPE &&
           cbq_rd16(p+1)==11 && !p[3] && !p[4] && !p[6] &&
           cbq_rd16(p+8)==CBQ_CTL_SYNC && !cbq_rd16(p+10)){
            auto &g=gate109[ch];
            if(!g.pending)g.at=dMs(0);
            if(!syncReady109(g)){
                // A retry replaces the transaction but never extends the deadline.
                memcpy(g.frame,p,sizeof g.frame);g.pending=true;return;
            }
            g.pending=false;g.ready=dMs(0);
        }
        host(ch,p,n);
    }
    bool flush109(){
        bool sent=false;
        for(unsigned ch=0;ch<2;++ch){
            auto &g=gate109[ch];
            if(!g.pending)continue;
            const unsigned now=dMs(0);
            if(syncReady109(g))g.ready=now;
            else if(now-g.at>=2500)g.timeout=1;
            else continue;
            g.pending=false;
            host(ch,g.frame,sizeof g.frame);
            sent=true;
        }
        return sent;
    }
    void host(unsigned ch,const uint8_t *p,unsigned n){
        if(ch>1||n<12||(p[4]&&n<13)||n>65536||n!=(p[4]?13u:12u)+cbq_rd16(p+(p[4]?11:10))){bad++;return;}
        // nm-r86: a real MFSE server, should the modem ever announce one, always wins over the local answer.
        b.allow_ms52=(uint8_t)((imsEn129?1u:0u)|(pdxFix84(0x800u)&&!cbq_server_find(&b,0x2cu)?2u:0u));
        auto r=cbq_from_host(&b,ch,p,n,out,sizeof out);
        unsigned s=p[4],m=cbq_rd16(p+(s?9:8));
        const unsigned efBucket=s==11u?observeEfC3(s,m,p+13,n-13):2u;
        if(efBucket<2u&&r.kind!=CBQ_TO_MODEM)++efC3.blocked[efBucket];
        if(s==11u&&r.kind!=CBQ_TO_MODEM)requestNumC4(0,p+6,n-6,false,false,false);
        if(s)note123(s,m);
        if(s==42&&m==0x4f)first91(first4f123);
        if(!reopen100&&abort91[0]){reopen100=dMs(0);if(auto *v=cbq_server_find(&b,3)){nasN0=v->node;nasP0=v->port;nasSeen0=1;}}
        if(!s&&reopen100&&(m==0x22||m==0x23)){++ctl100[ch][m-0x22];if(m==0x22&&r.local_port&&r.service==3)++nasCid100;}
        auto *a=note(s,m,n);if(a)a->hits++;
        if(!s&&m==34&&n==16&&p[15]==229){
            ++ask82[ch];
            if(r.kind==CBQ_TO_HOST && r.local_port && r.service==229)++got82[ch];
            else if(r.kind==CBQ_TO_HOST && r.len==19 && (err82=cbq_rd16(out+17))==CBQ_ERR_CLIENT_IDS_EXHAUSTED)++exhaust82;
            else ++invalid82;
        }
        if(s==229)++req82[ch];
        if(s==226&&m==0xa000){first91(firstPush92);++pushReq92;}
        if(s==226&&m==0xe00d)first91(firstConfig92);
        if(s==11&&m==0x2e&&field90(p+13,n-13,1,4))eventBits92|=p[16]&15;
        if(s==2&&m==46&&field90(p+13,n-13,1,1)&&p[16]==4){first91(resetRequest92);lastResetReq132=dMs(0);}
        if(!s&&m==34&&n==16&&!r.local_port)miss[p[15]]++;
        if(!s&&m==CBQ_CTL_GET_CLIENT_ID&&r.kind==CBQ_TO_HOST&&r.local_port&&r.service==3u&&cbq_range85(r.local_port))
            noteNasVirtAlloc128(cbq_slot85(r.local_port));
        if(!s&&r.kind==CBQ_TO_HOST){gone123();control91(ch,m,r);}  // c123: keep a dialled port before anything retires it
        if(r.kind==CBQ_TO_HOST){emit(ch,r.len);return;}
        if(r.kind==CBQ_DROP){bad++;log100(ch,p,r,0);return;}
        if(s==3&&m==0x45&&r.kind==CBQ_TO_MODEM&&shape90(p+13,n-13)&&cbq_range85(r.local_port)){
            uint32_t l=0;auto *v=cbq_tlv(p+13,n-13,1,&l);
            const uint32_t reqSub=(v&&l==1u)?v[0]:(v&&l==4u?rd32_125(v):0xffu);
            if(v&&l==1u){const unsigned sk=cbq_slot85(r.local_port);nasSubPort125[sk]=r.local_port;nasSub125[sk]=v[0]==1?1u:0u;}
            if(nasPoolEn128&&!stopped91&&(!restart94||notified94)&&v&&(l==1u||l==4u)&&n-13u==3u+l&&reqSub<=1u){
                const unsigned sk=cbq_slot85(r.local_port);
                nasVirt128[sk]={r.local_port,(uint8_t)reqSub,1u};
                nasSubPort125[sk]=r.local_port;nasSub125[sk]=(uint8_t)reqSub;
                ++nasBindLocal128;
                log100(ch,p,r,2);
                ackPrivate76(ch,p+6,s,r.cid);
                return;
            }
        }
        const bool apn=s==1&&m==0xc8&&r.kind==CBQ_TO_MODEM;
        const bool sig=s==3&&m==0x4f&&r.kind==CBQ_TO_MODEM,full107=!nasPoolEn128&&sig&&reg101&&!online107(r.local_port)&&ports107()>=10;
        const unsigned maxJobLen=((voice130&&s==9&&m==0x20)||(wmsEn128&&s==5u)||(imsEn129&&s==4u))?(unsigned)(sizeof jobs[0].sdu-16u):(dsdsEn132&&s==11u&&m==0x26u?336u:263u);
        const bool capOk=nasPoolEn128&&s==3u?(count<255u):(count<256u);
        bool permit=!apn&&!stopped91&&(!restart94||notified94)&&r.kind==CBQ_TO_MODEM&&s&&!full107&&scope91(s,m,p+13,n-13,wmsEn128!=0,imsEn129!=0,voice130!=0,dsdsEn132!=0,s2RoamEn134!=0,s2SvcEn135!=0)&&policy90(s,m,p+13,n-13,wmsEn128!=0,imsEn129!=0,voice130!=0,dsdsEn132!=0,s2SvcEn135!=0)&&r.len<=maxJobLen&&capOk;
        if(!permit&&!apn&&!stopped91&&(!restart94||notified94)&&r.kind==CBQ_TO_MODEM&&s&&!full107&&r.len<=maxJobLen&&capOk&&
           pdxFeat85Mask()&&feat85Permit(s,m,p+13,n-13,wmsEn128!=0)){
            permit=true;
            if(s==3u&&m==0x33u&&gF85[8]){s84.autoLte=0u;s84.nrRestore=0u;++gF85[9];} // user chose no-NR: never fight it
        }
        if(s==9&&voice130&&r.kind==CBQ_TO_MODEM){
            const unsigned vm=mask86();
            if(vm&&permit&&m==0x20){
                uint32_t len=0;
                const uint8_t *ct=cbq_tlv(p+13,n-13,0x10,&len);
                if(ct&&(len!=1||*ct==9||*ct==11))permit=false;
            }
            if(vm&&((m==0x31&&(vm&1))||(!permit&&m!=0x20))){
                permit=!apn&&!stopped91&&(!restart94||notified94)&&!full107&&r.len<=maxJobLen&&capOk&&
                       voice86(vm,m,p+13,n-13);
            }
        }
        if(permit&&s2SvcEn135&&s==42u&&m==0x34u){
            uint32_t l10=0,l11=0;
            const uint8_t *v10=cbq_tlv(p+13,n-13,0x10u,&l10);
            const uint8_t *v11=cbq_tlv(p+13,n-13,0x11u,&l11);
            const bool isS2Dsd=(dsdSubForPort135(r.local_port)==2u);
            if(!isS2Dsd&&!v11){
                permit=false; // Keep Slot 1 non-roaming DSD 0x34 on exact c127 local-ack path.
            }else{
                if(v10&&l10==1u){if(!v10[0]){++dsdDataOff127;ccDataOff127=1;}else{++dsdDataOn127;ccDataOff127=0;}}
                if(v11&&l11==1u)s2Svc135.s2DataRoam=v11[0];
                ++s2Svc135.s2Dsd34Tx;
            }
        }
        if(dsdsEn132&&s==11u&&(m>=0x25u&&m<=0x28u)&&r.kind==CBQ_TO_MODEM){
            if(permit)++uimPinPass132;else ++uimPinDeny132;
        }
        if(permit&&s==9&&!roomVoice130(r.local_port))permit=false;
        if(permit&&nasPoolEn128&&s==3u){
            const unsigned vSlot=cbq_slot85(r.local_port);
            const uint8_t vSub=getNasVirtSub128(vSlot,r.local_port);
            const auto &np=nasPool128[vSub];
            const bool poolValid=np.slot1&&np.slot1-1u<CBQ_MAX_CLIENTS&&b.client[np.slot1-1u].used&&cbq_port85(&b,np.slot1-1u)==np.port&&np.bindState!=0u;
            if(!poolValid&&count+2u>256u)permit=false;
        }
        if(sig&&!(permit&&nasPoolEn128))ask107(r.local_port,cbq_rd16(p+7),permit?(reg101?2:1):full107?3:4);
        if(efBucket<2u&&r.kind==CBQ_TO_MODEM&&!permit)++efC3.blocked[efBucket];
        const bool beforeSlotC4=permit;
        if(permit&&s==11&&(m==32||m==33||m==36)){
            uint32_t l=0;auto *sess=cbq_tlv(p+13,n-13,1,&l);
            if(!dsdsEn132){
                permit=cellPhysical&&sess&&(*sess==6||(card89&&tape.gwPhysical90));
            }else{
                permit=cellPhysical&&sess&&(
                    *sess==6||
                    (*sess==7&&tape.states[1]==1)||
                    (*sess==0&&card89&&tape.gwPhysical90)||
                    (*sess==2&&card89&&tape.states[1]==1&&(tape.latest92.secondary==2u||tape.gwSecPhysical132))
                );
                if(permit&&(*sess==2||*sess==7))++secEfOk132;
                if(efBucket<2u){
                    if(permit)++efC3.admit[efBucket];else ++efC3.slotDeny[efBucket];
                }
            }
        }
        if(permit&&s==11&&m==0x34u){
            if(!dsdsEn132){
                permit=imsEn129&&cellPhysical&&card89&&tape.gwPhysical90;
            }else{
                uint32_t l=0;auto *sess=cbq_tlv(p+13,n-13,1,&l);
                const bool s1Ok=card89&&tape.gwPhysical90;
                const bool s2Ok=sess&&(*sess==2||*sess==5)&&card89&&tape.states[1]==1&&(tape.latest92.secondary==2u||tape.gwSecPhysical132);
                permit=imsEn129&&cellPhysical&&(s1Ok||s2Ok);
            }
        }
        if(s==11u&&r.kind==CBQ_TO_MODEM)requestNumC4(r.local_port,p+6,n-6,true,beforeSlotC4,permit);
        if(s==2&&m==46)logRF90(permit?1:2,p+6,n-6);
        if(a&&s&&s<0xe0&&shape90(p+13,n-13)){
            for(unsigned i=13;i<n;i+=3+cbq_rd16(p+i+1)){
                unsigned t=p[i];
                if(t<128)a->types[t/32]|=1u<<(t%32);
                else {a->high=t;a->hiLen=cbq_rd16(p+i+1);}
            }
        }
        if(s==9&&r.kind==CBQ_TO_MODEM&&(m==0x29||m==0x2a||(m>=0x30&&m<=0x3c))){
            if(permit)++gPass86;else ++gReject86;
        }
        if(!permit&&r.kind==CBQ_TO_MODEM&&s&&s<0xe0u)deny85(s,m,p+13,n-13);
        if(permit){
            if(s==11&&m==47&&!tape.ready&&!held89){
                if(r.len>sizeof waiting89.sdu){++bad;return;}
                waiting89.r=r;memcpy(waiting89.sdu,p+6,r.len);held89=dMs(0);log100(ch,p,r,3);return;
            }
            if(s==11&&m==32){track89(r.local_port,p+6,r.len);if(s2SvcEn135)trackS2Sim135(r.local_port,p+6,r.len);}
            if(s==11&&m==0x34u){
                ++uimAuth129;
                if(s2SvcEn135){
                    uint32_t ls=0;const uint8_t *sess=cbq_tlv(p+13,n-13,1u,&ls);
                    if(sess&&ls>=1u&&(sess[0]==2u||sess[0]==5u))++s2Svc135.s2ImsAuth34;
                }
            }
            if(s2SvcEn135&&s==42u&&m==0x27u&&field90(p+13,n-13,1,4)&&cbq_range85(r.local_port)){
                dsdSub135[cbq_slot85(r.local_port)]={r.local_port,p[16]};
            }
            if(s2SvcEn135&&voice130&&s==9u&&m==0x44u&&field90(p+13,n-13,1,1)&&cbq_range85(r.local_port)){
                voiceSub135[cbq_slot85(r.local_port)]={r.local_port,(uint8_t)(p[16]?2u:1u)};
            }
            if(s==2&&m==37)mask89|=4;
            if(s==3&&m==36)mask89|=8;
            if(s==3&&m==77)mask89|=16;
            if(s==3&&m==79)mask89|=32;
            if(nasPoolEn128&&s==3u){
                uint8_t sduTmp[263];
                unsigned sduLen=clean90(sduTmp,p+6,r.len,sizeof sduTmp);
                if(sduLen){
                    if(m==3u)sduLen=strip102f(sduTmp,sduLen);
                    if(m==3u&&sduLen==7u&&n>13u){
                        note102(ch,p,n,m,sduLen,r.local_port);
                        ++local103;if(nnas102&&nas102[nnas102-1].lport==r.local_port){nas102[nnas102-1].strip=2;nas102[nnas102-1].ans=1;}
                        log100(ch,p,r,2);
                        ackPrivate76(ch,p+6,s,r.cid);return;
                    }
                    const unsigned vSlot=cbq_slot85(r.local_port);
                    const uint8_t vSub=getNasVirtSub128(vSlot,r.local_port);
                    if(imsEn129&&m==0x73u&&vSub<2u)nasSeen73_129[vSub]=1u;
                    if(vSub==1u&&!nasPool128[1].slot1&&(!dsdsEn132||!tape.seen92||tape.latest92.secondary!=2u)){
                        if(m==3u)mergeNasIndReg128(1u,sduTmp,sduLen);
                        log100(ch,p,r,2);
                        emit(ch,cbq_private_answer(p+6,s,r.cid,m==3u?0u:0x4au,nullptr,0,out,sizeof out));
                        wipe89(sduTmp,sizeof sduTmp);
                        return;
                    }
                    const unsigned poolPort=ensureNasPool128(vSub,1u);
                    if(poolPort){
                        if(m==3u)mergeNasIndReg128(vSub,sduTmp,sduLen);
                        if(sduLen>sizeof jobs[0].sdu){++bad;return;}
                        const uint16_t hostTxn=cbq_rd16(p+7);
                        const uint16_t muxTxn=allocNasMuxTxn128(vSub,false,vSlot,r.local_port,(uint8_t)ch,r.cid,hostTxn,(uint16_t)m);
                        cbq_wr16(sduTmp+1u,muxTxn);
                        const unsigned poolSlot=cbq_slot85(poolPort);
                        auto &j=jobs[(head+count)%256];
                        j.r={CBQ_TO_MODEM,sduLen,r.node,r.port,poolPort,CBQ_INTERNAL,3u,b.client[poolSlot].cid};
                        memcpy(j.sdu,sduTmp,sduLen);
                        note102(ch,p,n,m,sduLen,poolPort);
                        if(nnas102)nas102[nnas102-1].txn=muxTxn;
                        if(sig)ask107(poolPort,muxTxn,reg101?2:1);
                        ++nasPool128[vSub].txCnt;
                        ++count;log100(ch,p,r,1);
                        wipe89(sduTmp,sizeof sduTmp);
                        return;
                    }
                }
            }else{
                auto &j=jobs[(head+count)%256];j.r=r;
                if(clean90(j.sdu,p+6,r.len,sizeof j.sdu)){
                    if(voice130&&s==9&&m==0x20){
                        j.r.len=stripDial130(j.sdu,r.len);
                        if(!j.r.len){wipe89(j.sdu,sizeof j.sdu);goto deny_host128;}
                        if(j.r.len!=r.len)++voice20Strip;
                    }
                    if(imsEn129&&s==4u){
                        j.r.len=stripVendor80_129(j.sdu,j.r.len);
                        if(m==0x2bu){
                            bool rew=false;
                            const unsigned qLen=rewriteQos2B_129(j.sdu,j.r.len,sizeof j.sdu,rew);
                            if(!qLen){wipe89(j.sdu,sizeof j.sdu);goto deny_host128;}
                            j.r.len=qLen;
                            if(rew)++qos2bRewrite129;
                        }
                    }
                    if(imsEn129&&s==3u&&m==0x73u)nasSeen73_129[isSlot2Port125(r.local_port)?1u:0u]=1u;
                    if(wmsEn128&&s==5u&&(m==0x20u||m==0x59u)){
                        bool inj=false;
                        const unsigned wLen=injectWmsTlv13_128(j.sdu,j.r.len,sizeof j.sdu,inj);
                        if(!wLen){wipe89(j.sdu,sizeof j.sdu);goto deny_host128;}
                        j.r.len=wLen;
                        if(inj)++wmsInj13_128;
                    }
                    if(wmsEn128&&s==5u){
                        if(m==0x20u||m==0x59u){
                            ++wmsTx128;
                            if(!wmsHoldWait128){wmsHoldJob128=j;wmsHoldValid128=1u;wmsHoldReplayed128=0u;}
                            if(wmsSmsWin128)wmsWinTouchMs128=dMs(0)?dMs(0):1u;
                        }else if(m==0x37u){
                            ++wmsAck128;
                            if(wmsSmsWin128)wmsWinTouchMs128=dMs(0)?dMs(0):1u;
                        }
                    }
                    if(s==3&&m==3)j.r.len=strip102f(j.sdu,j.r.len);
                    if(s==3)note102(ch,p,n,m,j.r.len,r.local_port);
                    if(s==3&&m==3&&j.r.len==7&&n>13){
                        ++local103;if(nnas102&&nas102[nnas102-1].lport==r.local_port){nas102[nnas102-1].strip=2;nas102[nnas102-1].ans=1;}
                        if(li100)ring100[li100-1].verdict=2;
                        ackPrivate76(ch,p+6,s,r.cid);return;
                    }
                    ++count;log100(ch,p,r,1);
                    if(voice130&&s==9u){observeVoice132(m,p+6,r.len,true);if(s2SvcEn135)observeVoiceS2_135(r.local_port,m,p+6,r.len,true);}
                    if(s==2&&m==0x2e&&field90(p+13,n-13,1,1)&&p[16]<=1){
                        if(p[16]==1u&&wmsEn128)exitWmsSmsWin128(false);
                        onDmsOpMode127(p[16]);
                    }
                    return;
                }
            }
        }
deny_host128:
        // nm-r86: iOS runs a remote-FS sync every 7200 s with a 9 s watchdog; without an MFSE client the request is never
        // sent and ABM hard-resets the baseband. rmtfs lives in RAM and there is nothing to copy to the host, so report
        // 0x1f ("Nothing to sync" in QMIRFSCommandDriver): the module logs it, re-arms its timer and stays up.
        if(s==0x2cu&&r.kind==CBQ_PRIVATE&&(m==0x0020u||m==0x0800u)&&!stopped91&&(!restart94||notified94)&&shape90(p+13,n-13)){
            static const uint8_t none86[7]={0x11u,4u,0u,0x1fu,0u,0u,0u};
            const bool sync=m==0x0020u;
            if(sync){++mfseSync86;mfseMs86=dMs(0);}else ++mfseReg86;
            log100(ch,p,r,2);
            emit(ch,cbq_private_answer(p+6,s,r.cid,0,sync?none86:nullptr,sync?sizeof none86:0,out,sizeof out));
            return;
        }
        if(s==3u&&m==0x33u&&r.kind==CBQ_TO_MODEM)++s2Roam134.nas33Deny;
        if(voice130&&!stopped91&&(!restart94||notified94)&&
           ((r.kind==CBQ_TO_MODEM&&((s==9&&m==0x64)||(s==3&&m==0x5562)))||
            (r.kind==CBQ_PRIVATE&&s==0xe1&&(m==0x38||m==0x33||m==0x34||m==0x3a||m==0x3b||m==0x23||m==0x2f)))&&
           shape90(p+13,n-13)){
            if(s==9)++voice64Ok;else if(s==3)++nas5562Ok;else ++audioE1Ok;
            log100(ch,p,r,2);
            ackPrivate76(ch,p+6,s,r.cid);
            return;
        }
        if(dsdsEn132&&s==11u&&m==0x006eu&&r.kind==CBQ_TO_MODEM&&!stopped91&&(!restart94||notified94)&&
           (tape.latest92.secondary==2u||reopened123())&&shape90(p+13,n-13)){
            // c132 D1-1: Acknowledge UIM 0x006E once Slot 2 GW_SECONDARY is ready (or post-reopen) without remapping Slot 1.
            bool ok6e=(n>13u&&n-13u<=24u);
            unsigned mapEnc=0u;
            for(unsigned pos=13u;ok6e&&pos<n;){
                const unsigned t=p[pos],zl=cbq_rd16(p+pos+1);
                if(t>=0x10u&&t<=0x14u&&zl==1u&&p[pos+3u]<=2u){
                    mapEnc|=((unsigned)p[pos+3u])<<((t-0x10u)*4u);
                }else if(t==0x01u&&zl==2u&&p[pos+4u]<=2u){
                    mapEnc|=((unsigned)p[pos+4u])<<20u;
                }else ok6e=false;
                pos+=3u+zl;
            }
            if(ok6e){
                ++uim6eSeen132;uim6eLastMap132=mapEnc;
                log100(ch,p,r,2);
                ackPrivate76(ch,p+6,s,r.cid);
                return;
            }
        }
        if(s==1&&r.kind==CBQ_TO_MODEM&&host123(ch,p,n,m,r))return;
        if(imsEn129&&!stopped91&&(!restart94||notified94)){
            if(s==1u&&r.kind==CBQ_TO_MODEM&&shape90(p+13,n-13)){
                if(m==0x555bu||m==0x5566u||m==0x5568u||m==0x5569u||m==0x5570u){
                    log100(ch,p,r,2);
                    ackPrivate76(ch,p+6,s,r.cid);
                    return;
                }
            }
            if(s==3u&&r.kind==CBQ_TO_MODEM&&shape90(p+13,n-13)){
                if(m==0x1007u){
                    static const uint8_t kUacOk[7]={0x11,0x04,0x00,0x01,0x00,0x00,0x00};
                    ++nasUac1007_129;
                    log100(ch,p,r,2);
                    emit(ch,cbq_private_answer(p+6,s,r.cid,0,kUacOk,sizeof kUacOk,out,sizeof out));
                    return;
                }
                if(voice130&&m==0x00a1u){
                    log100(ch,p,r,2);
                    ackPrivate76(ch,p+6,s,r.cid);
                    uint32_t l01=0,l10=0,l11=0;
                    const uint8_t *v01=cbq_tlv(p+13,n-13,0x01u,&l01);
                    if(v01&&l01==4u&&v01[0]==0u&&v01[1]==0u&&v01[2]==0u&&v01[3]==0u){
                        uint8_t ind[29]={
                            0x01u,0x04u,0x00u,0x01u,0x00u,0x00u,0x00u,
                            0x02u,0x08u,0x00u,0x01u,0x00u,0x00u,0x00u,0x00u,0x00u,0x00u,0x00u,
                            0x03u,0x01u,0x00u,0x08u,
                            0x04u,0x04u,0x00u,0x00u,0x00u,0x00u,0x00u
                        };
                        const uint8_t *v10=cbq_tlv(p+13,n-13,0x10u,&l10);
                        if(v10&&l10==8u)memcpy(ind+10,v10,8u);
                        const uint8_t *v11=cbq_tlv(p+13,n-13,0x11u,&l11);
                        if(v11&&l11==1u)ind[21]=v11[0];
                        const unsigned ilen=cbq_private_indication(0x00e4u,3u,r.cid,ind,sizeof ind,out,sizeof out);
                        if(ilen){
                            emit(ch,ilen);wipe89(out,ilen);++nasE4Ind;
                            if(s2SvcEn135&&cbq_range85(r.local_port)&&getNasVirtSub128(cbq_slot85(r.local_port),r.local_port)==1u)++s2Svc135.s2NasE4;
                        }
                    }
                    return;
                }
                if(m==0x0072u||m==0x0087u||m==0x00a1u||m==0x00e2u||m==0x00e6u||m==0x010bu||
                   m==0x1008u||m==0x555bu||m==0x5562u||m==0x556au||(m>=0x5576u&&m<=0x5578u)){
                    if(m==0x00e6u)++nasImsE6_129;
                    else if(m==0x010bu)++nasIms10B_129;
                    log100(ch,p,r,2);
                    ackPrivate76(ch,p+6,s,r.cid);
                    return;
                }
            }
            if(r.kind==CBQ_PRIVATE&&shape90(p+13,n-13)){
                if(s==0xe6u&&m==0x0001u){
                    ++mavimsOk129;
                    log100(ch,p,r,2);
                    ackPrivate76(ch,p+6,s,r.cid);
                    return;
                }
                // c129b: Local QMI MS (0x52) stack init/uninit emulation so libIPTelephony QMIRTPCommandDriver
                // clears MediaInitTimer (5000 ms) cleanly without touching rootfs or baseband voice calls.
                if(s==0x52u){
                    if(m==0x003eu||m==0x0049u){
                        ++ms52Ok129;
                        log100(ch,p,r,2);
                        ackPrivate76(ch,p+6,s,r.cid);
                        return;
                    }
                    if(m==0x003fu||m==0x0040u||m==0x004fu){
                        ++ms52Ok129;
                        log100(ch,p,r,2);
                        ackPrivate76(ch,p+6,s,r.cid);
                        uint8_t indTlv[14]={0x01u,0x04u,0x00u,0x00u,0x00u,0x00u,0x00u};
                        unsigned indLen=7u;
                        if(m==0x004fu){
                            uint32_t l10=0;const uint8_t *v10=cbq_tlv(p+13,n-13,0x10u,&l10);
                            if(v10&&l10==4u){
                                indTlv[7]=0x10u;indTlv[8]=0x04u;indTlv[9]=0x00u;
                                memcpy(indTlv+10,v10,4u);indLen=14u;
                            }
                        }
                        const unsigned ilen=cbq_private_indication(m,s,r.cid,indTlv,indLen,out,sizeof out);
                        if(ilen){emit(ch,ilen);wipe89(out,ilen);++ms52Ind129;}
                        return;
                    }
                }
            }
        }
        log100(ch,p,r,2);
        unsigned err=CBQ_ERR_NOT_SUPPORTED,t=0;
        uint8_t next[]={0x40,2,0,0,0},done[]={1,2,0,0,0,16,1,0,1};
        bool last=false;
        if(lpaEn133&&s==229u&&r.kind==CBQ_PRIVATE&&!stopped91&&(!restart94||notified94)){
            if(!lpa133.eidValid&&tape.len[0]==21u)lpa133.seedEid(tape.der[0]+5u);
            const unsigned lr=lpa133.onHost(ch,r.cid,p+CBQ_HDR,r.len,out,sizeof out,dMs(0),tape.ready!=0u);
            if(lr==Lpa133::kDeferred)return;
            if(lr>0u){
                const unsigned prev=drop[ch];
                emit(ch,lr);
                wipe89(out,lr);
                if(drop[ch]==prev&&m==0x1004u)++ok82[0];
                return;
            }
            if(s2StabEn136b&&m==Lpa133::kVinylCmd){
                uint32_t cl=0u;const uint8_t *cv=cbq_tlv(p+CBQ_HDR+7u,r.len>=7u?r.len-7u:0u,0x02u,&cl);
                s2Stab136b.lastVinylDenySub=(cv&&cl>=1u)?cv[0]:0xffu;
                s2Stab136b.lastVinylDenyLen=(uint8_t)(cl>255u?255u:cl);
                ++s2Stab136b.vinylDeny0x1000Cnt;
            }
            ++tape.rejected;
        }else if(!lpaEn133&&s==229&&ch==0){
            int idx=tape.request(p,n);
            if(idx>=0){unsigned prev=drop[ch];answer77(p,ch,(unsigned)idx);if(drop[ch]==prev)++ok82[idx];return;}
            ++tape.rejected;
        }
        if((s==1||s==3)&&m==0x555b&&n==17&&shape90(p+13,4))err=0;
        if(s==42&&m==0x4e&&r.kind==CBQ_TO_MODEM&&handleUiDds4e135(ch,r,p,n))return;
        if(s==42&&m==0x34&&r.kind==CBQ_TO_MODEM&&shape90(p+13,n-13)){
            uint32_t l=0;const uint8_t *v=cbq_tlv(p+13,n-13,0x10,&l);
            if(v&&l==1){if(!v[0]){++dsdDataOff127;ccDataOff127=1;}else{++dsdDataOn127;ccDataOff127=0;}}
            err=0;
        }
        if(apn){err=0;++apn99;}
        if(s==1&&(m==0xc7||m==0x29||m==0xc4||m==0x20)){
            ++wds113[m==0xc7?0:m==0x29?1:m==0xc4?2:3];
            if(m==0xc7){last113[1]=dMs(0);if(!first113[1])first113[1]=last113[1];modify113(p,n);}
            const bool net=m==0xc7&&r.kind==CBQ_TO_MODEM&&(imsEn129?c7Valid129(p,n,r.local_port):net114(p,n));
            const int offer=net?offer124(r,p,n):0;  // c123: only while armed; c124: 2 = answered later
            const bool pass=offer==1;
            if(m==0xc7&&!net)unpass123(r.local_port);
            event114(m,p[5],pass);
            if(m!=0xc7)request114(p,n,m);
            else if(!net)++no114;
            else if(offer==2)return;
            else if(!pass)++hold123;
            else{
                ++ok114;ok114t[1]=dMs(0);if(!ok114t[0])ok114t[0]=ok114t[1];
                ackPrivate76(ch,p+6,s,r.cid);return;
            }
        }
        if(s==1&&m==0x27&&r.kind==CBQ_TO_MODEM){
            if(create113(p,n)){
                const uint8_t id[]={1,2,0,0,1};
                ++prof113;last113[0]=dMs(0);if(!first113[0])first113[0]=last113[0];
                emit(ch,cbq_private_answer(p+6,s,r.cid,0,id,sizeof id,out,sizeof out));return;
            }
            ++bad113;
        }
        if(s==0xe2&&m==0xe00d)++segDone90;
        if(s==0xe2){
            if(m==0xb001){
                const uint8_t chip[]={1,8,0,0xe1,0x20,0x17,0,0xde,0xc0,0,0};
                emit(ch,cbq_private_answer(p+6,s,r.cid,0,chip,sizeof chip,out,sizeof out));return;
            }
            if(m==0xe00d||m==0xb00c)err=0;
            if(m==0xa000){
                uint32_t l=0;auto *v=cbq_tlv(p+13,n-13,1,&l);
                err=CBQ_ERR_MALFORMED_MESSAGE;
                if(v&&l>=6&&cbq_rd16(v+2)<cbq_rd16(v+4)){
                    unsigned seg=cbq_rd16(v+2)+1;
                    cbq_wr16(next+3,seg);t=5;err=0;
                    last=seg==cbq_rd16(v+4);done[3]=v[0];
                    if(seg==1)ft99[nft99++%8]=v[0]|(unsigned)cbq_rd16(v+4)<<8;
                    if(!stopped91&&seg==1&&cycles96>=1u&&notified94){begin96();if(!notified94)first91(firstPush92);}
                    ++segments89;if(last)++transfers89;
                }
            }
        }
        if(err&&a)a->deny++;
        if(li100)ring100[li100-1].verdict=2|err<<8;
        emit(ch,cbq_private_answer(p+6,s,r.cid,err,next,t,out,sizeof out));
        if(s==226&&m==0xb00c){
            if(active89 && (cid89!=r.cid||channel89!=ch))close91(3);
            active89=1;channel89=ch;cid89=r.cid;
            // Ack subscription immediately. Unknown at boot is not absence.
            // The validated status publishes the first indication directly.
            if(!card89 && !tape.ready && __atomic_load_n(&bootUimPending,__ATOMIC_ACQUIRE)){
                if(!deferredInitial89)deferredInitial89=dMs(0);
            }else indicate89();
        }
        if(last)emit(ch,cbq_private_indication(0xa001,s,r.cid,done,sizeof done,out,sizeof out));
    }
    struct Pbm108 {unsigned port,txn,msg,t,rx,err,ms;};
    Pbm108 pb108[32];
    unsigned tx108,ind108,lost108,clients108,peak108;
    void wire108(unsigned port,const uint8_t *p){
        unsigned k=tx108++%32;
        if(tx108>32&&!pb108[k].rx)++lost108;
        pb108[k]={port,cbq_rd16(p+1),cbq_rd16(p+3),(unsigned)dMs(0),0,0,0};
        unsigned live=0;
        for(unsigned i=0;i<CBQ_MAX_CLIENTS;i++)
            if(b.client[i].used&&b.client[i].service==12)++live;
        clients108=live;if(live>peak108)peak108=live;
    }
    void reply108(unsigned port,const uint8_t *p,unsigned n){
        if(p[0]==4){++ind108;return;}
        for(unsigned i=0;i<32&&i<tx108;i++){
            auto &e=pb108[(tx108-1-i)%32];
            if(!e.rx&&e.port==port&&e.txn==cbq_rd16(p+1)&&e.msg==cbq_rd16(p+3)){
                e.rx=1;e.err=val90(p,n,2,4,2);e.ms=(unsigned)dMs(0)-e.t;return;
            }
        }
    }
    void remoteNasPool128(uint8_t sub,unsigned dp,const uint8_t *p,unsigned n){
        const unsigned m=cbq_rd16(p+3u);
        if(reply104(dp,p,n)||reply105(dp,p,n)||reply106(dp,p,n)||reply125(dp,p,n)||replyWmsNas128(dp,p,n))return;
        auto &np=nasPool128[sub];
        if(p[0]==2u){
            ++np.rxRspCnt;
            NasTxn128 ent={};
            if(!takeNasTxn128(sub,cbq_rd16(p+1u),ent)){++nasTxnMiss128;return;}
            if(ent.internal){
                if(ent.msg==0x004bu){replyNas4b132(p,n);return;}
                if(sub==1u&&s2RoamEn134&&replyS2Roam134(ent.msg,p,n))return;
                if(sub==0u&&s2StabEn136b&&replyS1Guard136b(ent.msg,p,n))return;
                if(success89(p,n)){np.bindState=2u;++nasPoolBindOk128;}
                else{if(np.bindState!=2u)np.bindState=0u;++nasPoolBindErr128;}
                return;
            }
            answer102(dp,p,n);
            if(m==0x4fu)answer107(dp,p,n);
            if(ent.abandoned||ent.vSlot>=CBQ_MAX_CLIENTS){++nasTxnAbandoned128;return;}
            const auto &vc=b.client[ent.vSlot];
            if(!vc.used||vc.private_service||vc.service!=3u||vc.channel!=ent.ch||vc.cid!=ent.cid||cbq_port85(&b,ent.vSlot)!=ent.vPort){
                ++nasTxnAbandoned128;return;
            }
            auto *a=note(3u,m,n+6u);
            if(a){a->rx++;a->err=val90(p,n,2,4,2);if(success89(p,n))++a->passed;}
            if(m==0x34u){
                if(sub==0u)noteWmsOrigMode34_128(p,n);
                else if(sub==1u&&s2RoamEn134)observeS2Pref34_134(p,n);
                uint32_t l=0;auto *v=cbq_tlv(p+7u,n-7u,2u,&l);
                if(v&&l==4u&&!cbq_rd16(v)&&!cbq_rd16(v+2u))++nas34ok;else ++nas34fail;
                if(v&&l==4u&&!cbq_rd16(v)&&!cbq_rd16(v+2u)&&n+6u==376u&&sub==0u){
                    memcpy(cache34,p,n);cache34n=n;cache34ms=dMs(0);++cache34hits;
                }
            }
            ok100(3u,m,p);
            if(answered100Txn(ent.vPort,ent.hostTxn))return;
            if(sub==0u){
                outcome90(3u,m,p,n);
                if(reg90==2u)first91(firstReg91);
                if(signal90)first91(firstSignal91);
            }
            if(n>sizeof out-CBQ_HDR){++bad;return;}
            observeSubNet132(sub,m,p,n);
            if(sub==1u&&s2RoamEn134)observeS2Net134(m,p,n);
            const uint8_t proSm=(m==0x24u||m==0x4du)?observeNasSysMode129(sub,m,p,n):0u;
            unsigned outLen=CBQ_HDR+n;
            cbq_frame_header(out,n,3u,ent.cid);
            memcpy(out+CBQ_HDR,p,n);
            cbq_wr16(out+CBQ_HDR+1u,ent.hostTxn);
            if(imsEn129&&m==0x73u){
                nasSeen73_129[sub]=1u;
                const bool hasPref=success89(p,n)&&patchNasImsPref129(sub,out+CBQ_HDR,n,0x10u);
                if(!hasPref){
                    const uint8_t effSm=effNasSysMode129(sub);
                    if(effSm==0x08u||effSm==0x0cu){
                        const uint8_t pref[12]={0x10u,9u,0u,effSm,0x03u,0,0,0,0,0,0,0};
                        outLen=cbq_private_answer(out+CBQ_HDR,3u,ent.cid,0u,pref,sizeof pref,out,sizeof out);
                        nasSentSm73_129[sub]=effSm;
                        ++nasImsPrefPatch129;
                    }
                }
            }
            if(outLen){emit(ent.ch,outLen);wipe89(out,outLen);}
            if(proSm)emitProactiveNas74_129(sub,proSm);
            return;
        }
        if(p[0]==4u){
            ++np.rxIndCnt;
            seen107(dp,m,p,n);
            observeSubNet132(sub,m,p,n);
            if(sub==1u&&s2RoamEn134)observeS2Net134(m,p,n);
            const uint8_t proSm=(m==0x24u||m==0x4eu)?observeNasSysMode129(sub,m,p,n):0u;
            if(sub==0u){
                if(m==0x24u){if(!reg101)reg101=dMs(0);observeWmsNas24_128(p,n);observe125(dp,p,n);}
                outcome90(3u,m,p,n);
                if(reg90==2u)first91(firstReg91);
                if(signal90)first91(firstSignal91);
            }
            ok100(3u,m,p);
            auto *a=note(3u,m,n+6u);if(a)a->rx++;
            if(n>sizeof out-CBQ_HDR){++bad;return;}
            unsigned delivered=0;
            for(unsigned k=0;k<CBQ_MAX_CLIENTS;++k){
                const auto &vc=b.client[k];
                if(!vc.used||vc.private_service||vc.service!=3u||vc.channel>=CBQ_CHANNELS)continue;
                const unsigned vPort=cbq_port85(&b,k);
                if(getNasVirtSub128(k,vPort)!=sub)continue;
                cbq_frame_header(out,n,3u,vc.cid);
                memcpy(out+CBQ_HDR,p,n);
                if(imsEn129&&m==0x74u)patchNasImsPref129(sub,out+CBQ_HDR,n,0x01u);
                emit(vc.channel,CBQ_HDR+n);
                ++delivered;
                ++np.fanoutCnt;
            }
            if(delivered)wipe89(out,CBQ_HDR+n);
            else ++nasIndNoSub128;
            if(delivered&&proSm)emitProactiveNas74_129(sub,proSm);
        }
    }
    void remote(unsigned dp,unsigned sn,unsigned sp,const uint8_t *p,unsigned n){
        unsigned i=cbq_slot85(dp);
        raw100(dp,p,n);
        if(!cbq_range85(dp)||dp!=cbq_port85(&b,i)||!b.client[i].used||b.client[i].private_service||stopped91){
            drop100(stopped91?0:(!cbq_range85(dp)||dp!=cbq_port85(&b,i))?1:!b.client[i].used?2:3,dp,sn,sp,p,n);++stale85;return;
        }
        if(i>=CBQ_MAX_CLIENTS||n<7||n>8192||n!=7u+cbq_rd16(p+5)||(p[0]!=2&&p[0]!=4)){bad++;drop100(5,dp,sn,sp,p,n);return;}
        auto *srv=cbq_server_find(&b,b.client[i].service);
        if(!srv||srv->node!=sn||srv->port!=sp){bad++;drop100(4,dp,sn,sp,p,n);return;}
        unsigned m=cbq_rd16(p+3),s=b.client[i].service;
        if(s==11u&&p[0]==2u)replyNumC4(dp,p,n);
        uint8_t poolSub128=0;
        if(s==3u&&isNasPoolPort128(dp,&poolSub128)){remoteNasPool128(poolSub128,dp,p,n);return;}
        if(s==42&&(m==0x38||m==0x4f||m==0x50))reply115(p,n,m);
        if(s==1&&remote123(dp,p,n))return;
        if(b.client[i].used && b.client[i].channel==CBQ_INTERNAL){
            if(p[0]!=2)return;
            if(imss128.slot1==i+1&&s==0x12u){replyImss128(p,n);return;}
            if(slot93==i+1&&s==11){reply93(p,n);return;}
            if(sec132.slot==i+1&&s==11){replySec132(p,n);return;}
            if(lpa133.uimSlot1==i+1&&s==11){replyLpa133(p,n);return;}
            if(verifySlot90==i+1&&m==45&&s==2&&cbq_rd16(p+1)==6){
                logRF90(6,p,n);checked94(p,n);cbq_client_free(&b,i);verifySlot90=verifyAt90=0;return;
            }
            for(unsigned k=0;k<3;k++)if(slot89[k]==i+1 && cbq_rd16(p+1)==k+1){
                const unsigned ids[]={32,32,37};
                if(m!=ids[k])return;
                auto *a=note(s,m,n+6);if(a)++a->rx;
                if(success89(p,n))ok89|=1u<<k;
                if(k<2)answer89(dp,p,n,true);
                cbq_client_free(&b,i);slot89[k]=0;return;
            }
            return;
        }
        if(s==3&&(reply104(dp,p,n)||reply105(dp,p,n)||reply106(dp,p,n)||reply125(dp,p,n)||replyWmsNas128(dp,p,n)||replyNas4bNonPool132(dp,p,n)))return;
        if(s==3&&p[0]==4)seen107(dp,m,p,n);
        auto r=cbq_from_modem(&b,dp,sn,p,n,out,sizeof out);
        if(r.kind!=CBQ_TO_HOST||r.channel>=2){bad++;drop100(6,dp,sn,sp,p,n);return;}
        auto *a=note(r.service,cbq_rd16(p+3),n+6);if(a)a->rx++;
        if(r.service==3 && cbq_rd16(p+3)==0x34 && p[0]==2){
            if(!isSlot2Port125(dp))noteWmsOrigMode34_128(p,n);
            uint32_t l=0;auto *v=cbq_tlv(p+7,n-7,2,&l);
            if(v&&l==4&&!cbq_rd16(v)&&!cbq_rd16(v+2))++nas34ok;else ++nas34fail;
            if(v&&l==4&&!cbq_rd16(v)&&!cbq_rd16(v+2)&&n+6==376){memcpy(cache34,p,n);cache34n=n;cache34ms=dMs(0);++cache34hits;}
        }
        uint8_t proSm129=0u;
        const bool isSub2_132=(s==3&&isSlot2Port125(dp));
        if(s==3)observeSubNet132(isSub2_132?1u:0u,m,p,n);
        if(voice130&&s==9u){observeVoice132(m,p,n,false);if(s2SvcEn135)observeVoiceS2_135(dp,m,p,n,false);}
        if(s==3&&((p[0]==4&&(m==0x24||m==0x4e))||(p[0]==2&&(m==0x24||m==0x4d)))){
            proSm129=observeNasSysMode129(isSub2_132?1u:0u,m,p,n);
        }
        if(s==3&&p[0]==4&&m==0x24&&!isSub2_132){
            if(!reg101)reg101=dMs(0);
            observeWmsNas24_128(p,n);
            observe125(dp,p,n);
        }
        if(imsEn129&&s==3u){
            const uint8_t dSub=isSlot2Port125(dp)?1u:0u;
            if(p[0]==4u&&m==0x74u)patchNasImsPref129(dSub,out+CBQ_HDR,n,0x01u);
            else if(p[0]==2u&&m==0x73u){
                nasSeen73_129[dSub]=1u;
                const bool hasPref=success89(p,n)&&patchNasImsPref129(dSub,out+CBQ_HDR,n,0x10u);
                if(!hasPref){
                    const uint8_t effSm=effNasSysMode129(dSub);
                    if(effSm==0x08u||effSm==0x0cu){
                        const uint8_t pref[12]={0x10u,9u,0u,effSm,0x03u,0,0,0,0,0,0,0};
                        r.len=cbq_private_answer(out+CBQ_HDR,3u,r.cid,0u,pref,sizeof pref,out,sizeof out);
                        nasSentSm73_129[dSub]=effSm;
                        ++nasImsPrefPatch129;
                    }
                }
            }
        }
        if(s==3&&p[0]==2)answer102(dp,p,n);
        if(s==3&&p[0]==2&&m==0x4f)answer107(dp,p,n);
        if(s==12)reply108(dp,p,n);
        if(wmsEn128&&s==5u){
            if(p[0]==4u&&m==0x01u){
                uint32_t wl=0;
                if(cbq_tlv(p+7u,n-7u,0x11u,&wl)||cbq_tlv(p+7u,n-7u,0x10u,&wl)){
                    ++wmsRx128;
                    if(wmsSmsWin128)wmsWinTouchMs128=dMs(0)?dMs(0):1u;
                }
            }else if(p[0]==2u){
                if(!success89(p,n)){
                    const unsigned werr=val90(p,n,2,4,2);
                    if((m==0x20u||m==0x59u)&&werr==0x0035u&&holdAndEscortWms0035_128(dp,p,n)){wipe89(out,r.len);return;}
                    if(m==0x20u||m==0x59u)clearWmsHold128();
                    ++wmsErr128;wmsLastErr128=werr;
                }else{
                    if(m==0x20u||m==0x59u){
                        clearWmsHold128();
                        ++wmsTxOk128;
                        if(wmsSmsWin128)wmsWinTouchMs128=dMs(0)?dMs(0):1u;
                    }else if(m==0x37u){
                        ++wmsAckOk128;
                        if(wmsSmsWin128)wmsWinTouchMs128=dMs(0)?dMs(0):1u;
                    }
                }
            }
        }
        ok100(s,m,p);
        if(p[0]==2&&answered100(dp,p))return;
        if(a&&p[0]==2){a->err=val90(p,n,2,4,2);if(success89(p,n))++a->passed;}
        if(s==2&&p[0]==2&&(m==45||m==46))logRF90(m==45?3:4,p,n);
        if(s==2&&p[0]==4&&m==1){
            logRF90(5,p,n);
            const unsigned dm=val90(p,n,0x14,1);
            if(dm==0&&lpmActive127)onDmsOpMode127(0);
        }
        if(!isSub2_132){
            outcome90(s,m,p,n);
            if(s==2&&m==0x54&&p[0]==2){
                if(success89(p,n))first91(firstBind91);else first91(firstDenied91);
            }
            if(pass90&4)first91(firstID91);
            if(reg90==2)first91(firstReg91);
            if(signal90)first91(firstSignal91);
        }
        unsigned before=tape.caps,prev=drop[r.channel],ext=tape.extOK;
        unsigned total=tape.card(out,r.len,sizeof out);
        emit(r.channel,total);
        if(tape.caps!=before && prev==drop[r.channel])++cardSent82;
        wipe89(out,total);
        if(s==3u&&proSm129)emitProactiveNas74_129(isSlot2Port125(dp)?1u:0u,proSm129);
        if(s==1){flushSyn22_127();flushDadReplay127();}
        if(s==11&&m==32&&p[0]==2){answer89(dp,p,n,false);if(s2SvcEn135)answerS2Sim135(dp,p,n);}
        bool ind=s==11&&m==50&&p[0]==4;
        if(ind){
            ++ind90;
            if(stage93>=2&&stage93<=4&&!commit93)finish93(14);
            if(sec132.stage>=2&&sec132.stage<=3&&!sec132.commit&&tape.states[1]!=1)finishSec132(14);
        }
        if(ind||(s==11&&m==47&&p[0]==2)){
            if(tape.extOK==ext){
                // Legacy card status has four two-byte indices before the counted array.
                uint32_t l=0;auto *v=cbq_tlv(p+7,n-7,16,&l);
                if(ind&&v&&l>=15&&v[8]&&(v[9]==0||v[9]==2)){++absent90;close91(4);}
                return;
            }
            if(tape.states[0]==0||tape.states[0]>=2){
                if(lpa133.hadActivity&&lpa133.prevS1Up){++lpa133.slot1Drops;lpa133.prevS1Up=0u;}
                ++absent90;close91(4);return;
            }
            onSlot2Status133(ind);
            first91(firstCard91);
            if(tape.gwReady90){++ready90;first91(firstReady91);}
            // A live eUICC may have no enabled USIM. Its application must
            // not gate the physical USIM, or CC waits for card89 in low power.
            // Only accept a parsed, unlocked primary in this case. Slot 2 still
            // has its own AID, PIN and application checks in canArmSec132.
            const bool primaryOnly=!tape.apps[1] && tape.latest92.eligible &&
                tape.latest92.secondary==1 && tape.gwCount==2 && tape.aidLen90>=7;
            if(cellPhysical&&tape.states[1]==1&&tape.apps[0]&&(tape.apps[1]||primaryOnly)&&tape.ready&&!card89){
                card89=1;stamp89=dMs(0);indicate89();
            }
        }
    }
};
