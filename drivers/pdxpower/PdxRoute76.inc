#include "PdxBridge76.h"


static unsigned early76,drainMask76;
static void server76(bool add,const uint8_t *p){
    if(!lk73)return;
    IOLockLock(lk73);
    unsigned s=g32(p+4),node=g32(p+12),port=g32(p+16);
    if(add&&s==11&&!__atomic_load_n(&ev79.uim,__ATOMIC_RELAXED))__atomic_store_n(&ev79.uim,dMs(0),__ATOMIC_RELAXED);
    if(!add)ev79.revoked++;
    if(!add && s==11)br76.close91(8);
    if(s==3)br76.nas100(add,node,port);
    if(add){if(cbq_server_new(&br76.b,s,g32(p+8),node,port))br76.servers++;}
    else cbq_server_del(&br76.b,s,node,port);
    IOLockUnlock(lk73);
}
static void receive76(unsigned dp,unsigned sn,unsigned sp,const uint8_t *p,unsigned n){
    if(!lk73)return;
    IOLockLock(lk73);
    if(cbq_range85(dp)&&dp==cbq_port85(&br76.b,cbq_slot85(dp)))ev79.note(0,br76.b.client[cbq_slot85(dp)].service,dp,p,n);
    br76.lastRx91=dMs(0);
    if(n>=7&&cbq_range85(dp)){
        const unsigned i=cbq_slot85(dp);
        const auto &c=br76.b.client[i];
        if(c.used&&c.service==3&&dp==cbq_port85(&br76.b,i)){
            Ga5Trace::put(ga5.nasLast,br76.lastRx91);
            Ga5Trace::put(ga5.nasMsg,g16(p+3));
            Ga5Trace::put(ga5.nasIn,Ga5Trace::get(ga5.nasIn)+1);
            if(g16(p+3)==0x24){
                if(p[0]==4)Ga5Trace::first(ga5.nasInd);
                if(p[0]==2)Ga5Trace::first(ga5.nasReply);
            }
        }
    }
    br76.remote(dp,sn,sp,p,n);
    br76.note106();
    drainMask76=3;
    IOLockUnlock(lk73);
}
// Worker only. A packet held below the SDU queue while waiting for a
// GLINK intent can outlive its CTL client. Revalidate before handing it off.
static bool wire91(unsigned port){
    if(!lk73)return false;
    IOLockLock(lk73);
    auto &x=br76;
    const unsigned i=cbq_slot85(port);
    bool ok=!x.stopped91&&!native_modem_ipa[IFatalMs]&&x.b.client[i].used&&
        !x.b.client[i].private_service&&port==cbq_port85(&x.b,i);
    if(!ok)++x.wireStale91;
    IOLockUnlock(lk73);
    return ok;
}
static int commitOnce93(unsigned port,TxSlot &s){
    if(!lk73)return QcomGlinkArgument;
    IOLockLock(lk73);
    auto &x=br76;
    int rc=QcomGlinkArgument;
    unsigned i=cbq_slot85(port);
    const bool isSec132=x.dsdsEn132&&x.sec132.slot==i+1u&&x.sec132.stage==3u;
    if(!isSec132){
        if(!native_modem_ipa[IFatalMs]&&x.wire93(port,56)&&x.b.client[i].used&&
           x.b.client[i].channel==CBQ_INTERNAL&&x.b.client[i].service==11&&
           x.payload93(s.data+32,s.len-32,g32(s.data+20))){
            // Stamp before the only handoff. Even a credit miss cannot replay this request.
            x.commit93=dMs(0);
            rc=qcom_glink_send(&gGlinkM,gIpc,s.data,s.len);
            if(rc!=QcomGlinkOk){x.finish93(15);rc=QcomGlinkArgument;}
        }else x.finish93(16);
    }else{
        if(!native_modem_ipa[IFatalMs]&&x.wireSec132(port,56)&&x.b.client[i].used&&
           x.b.client[i].channel==CBQ_INTERNAL&&x.b.client[i].service==11&&
           x.payloadSec132(s.data+32,s.len-32,g32(s.data+20))){
            x.sec132.commit=dMs(0);
            rc=qcom_glink_send(&gGlinkM,gIpc,s.data,s.len);
            if(rc!=QcomGlinkOk){x.finishSec132(15);rc=QcomGlinkArgument;}
        }else x.finishSec132(16);
    }
    IOLockUnlock(lk73);
    return rc;
}
// The same message number has different meanings in UIM and DSD.
static inline int dispatch38_115(unsigned port,TxSlot &s){
    if(!lk73||!cbq_range85(port))return QcomGlinkArgument;
    IOLockLock(lk73);
    auto &x=br76;
    const unsigned i=cbq_slot85(port);
    const auto &c=x.b.client[i];
    if(c.service!=42){
        IOLockUnlock(lk73);
        return commitOnce93(port,s);
    }
    const auto *v=cbq_server_find(&x.b,42);
    const auto *p=s.data;
    int rc=QcomGlinkArgument;
    if(!native_modem_ipa[IFatalMs]&&!x.stopped91&&c.used&&!c.private_service&&c.channel<2&&
       port==cbq_port85(&x.b,i)&&v&&s.len==44&&g32(p+4)==QData&&g32(p+12)==port&&
       g32(p+20)==11&&g32(p+24)==v->node&&g32(p+28)==v->port&&
       p[32]==0&&cbq_rd16(p+35)==0x38&&cbq_rd16(p+37)==4&&reg115(p+39,4)){
        rc=qcom_glink_send(&gGlinkM,gIpc,s.data,s.len);
        if(rc==QcomGlinkOk)++x.dsd115.tx;
    }
    IOLockUnlock(lk73);
    return rc;
}
static constexpr unsigned kStallStop91=30000u;
static void progress91(unsigned code){
    if(!lk73)return;
    IOLockLock(lk73);
    auto &x=br76;unsigned now=dMs(0);
    if(code==1||code==2){
        if(!x.stallStart91)x.stallStart91=now;
        if(code==1)x.first91(x.firstNoCredit91);
        ++x.stalled91;
        if(now-x.stallStart91>=kStallStop91)x.stop91(20);   // the queue is kept until then
    }else{
        if(x.stallStart91&&now-x.stallStart91>x.stallMs91)x.stallMs91=now-x.stallStart91;
        x.stallStart91=0;
        if(!code){++x.wireCount91;x.lastWire91=now;}
    }
    IOLockUnlock(lk73);
}
static bool release91(Bridge76 &x,bool prioOnly=false){
    unsigned port=0;uint8_t svc=0;
    for(;;){
        port=cbq_next_release_prio(&x.b,prioOnly?1:0,&svc,x.imsEn129!=0,x.voice130!=0);if(!port)return false;
        unsigned &sent=x.sent94[cbq_slot85(port)];
        if(sent==port){sent=0;break;}
        ++x.localOnly94;
    }
    // Like qrtr_port_remove + qrtr_node_enqueue, use the retired source
    // port and the node on this edge. BCAST is not a wire destination.
    // Node 0 is valid (MPSS on SM8550). Only a missing record is rejected.
    const unsigned slot=cbq_slot85(port);
    const unsigned valid=x.destValid97[slot],node=x.destination97[slot];
    x.destValid97[slot]=0;x.destination97[slot]=0;
    if(!valid||node==kBcastNode||node==kLocalNode||node==kCtrlPort){
        ++x.rejected97;x.stop91(21);return false;
    }
    uint8_t b[20]={};p32(b,QDelClient);p32(b+4,kLocalNode);p32(b+8,port);
    qrtrSend(QDelClient,port,node,kCtrlPort,b,sizeof b);++x.del;x.lastDel97=dMs(0);
    x.retire105(port);
    x.retireWds127(port);
    x.retireWms128(port);
    x.retireQos129(port);
    if(svc==9)x.retireVoice130(port);
    (void)svc;
    return true;
}
static constexpr unsigned limit97=4,limitPrio127=8;
static void drainRelease135(Bridge76 &x){
    if(x.stallStart91)return;
    const unsigned rejected=x.rejected97;
    unsigned n=0;
    while(gTxCount<limitPrio127&&n<5u&&release91(x,true))++n;
    if(!n&&gTxCount<limit97&&x.rejected97==rejected)release91(x,false);
}
static void pump76(){
    if(!lk73)return;
    IOLockLock(lk73);
    auto &x=br76;
    if(!x.stopped91&&!native_modem_ipa[IFatalMs]&&x.flush109())drainMask76=3;
    if(x.stopped91 && !native_modem_ipa[IFatalMs] && x.stopped91!=9u && x.stopped91!=21u){
        x.reclaimLocal135();
        if(gIpcUp)drainRelease135(x);
    }
    if(!gIpcUp){IOLockUnlock(lk73);return;}
    if(native_modem_ipa[IFatalMs])x.stop91(9);
    if(x.stopped91){x.note106();IOLockUnlock(lk73);return;}
    x.work89();
    x.work104();
    x.control105();
    x.work106();
    x.note106();
    if(x.tick100())drainMask76=3;
    if(x.flushLpa133())drainMask76=3;
    if(x.count>x.high91)x.high91=x.count;
    // c127: prioritize WDS (1) / WMS (5) DEL_CLIENT release (up to 2 per pass while gTxCount < 8)
    // to prevent hitting the narrow 10-client MPSS WDS pool during rapid toggle / dual-stack cycles.
    if(x.count&&gTxCount>=limit97)x.first91(x.firstBacklog91);
    if(!x.stopped91)drainRelease135(x);
    if(gTxCount>=limit97||x.stallStart91)++x.throttle97;
    while(!x.stopped91&&!x.stallStart91&&gTxCount<limit97&&x.count){
        auto &j=x.jobs[x.head];auto &r=j.r;
        auto &c=x.b.client[cbq_slot85(r.local_port)];
        auto *srv=cbq_server_find(&x.b,r.service);
        if(r.local_port==cbq_port85(&x.b,cbq_slot85(r.local_port))&&c.used&&c.cid==r.cid&&c.channel==r.channel&&c.service==r.service&&srv&&srv->node==r.node&&srv->port==r.port){
            x.sent94[cbq_slot85(r.local_port)]=r.local_port;
            x.destValid97[cbq_slot85(r.local_port)]=1;
            x.destination97[cbq_slot85(r.local_port)]=r.node;
            if(r.service==12)x.wire108(r.local_port,j.sdu);
            if(r.service==3)x.wire105(r.local_port,cbq_rd16(j.sdu+1));
            if(r.service==1)x.wireWds127(r.local_port);
            if(r.service==9)x.wireVoice130(r.local_port);
            if(r.service==4)x.wireQos129(r.local_port);
            if(r.service==5)x.wireWms128(r.local_port);
            ev79.note(1,r.service,r.local_port,j.sdu,r.len);
            qrtrSend(QData,r.local_port,r.node,r.port,j.sdu,r.len);
            auto *a=x.note(r.service,cbq_rd16(j.sdu+3),r.len+6);if(a)a->tx++;
            x.wire100(j,true);
        }else{x.bad++;x.wire100(j,false);}
        x.wipe89(j.sdu,sizeof j.sdu);
        x.head=(x.head+1)%256;--x.count;
    }
    if(gTxCount>x.peak97)x.peak97=gTxCount;
    sample79();
    IOLockUnlock(lk73);
}

