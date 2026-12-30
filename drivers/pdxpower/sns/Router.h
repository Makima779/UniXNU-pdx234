#pragma once
#include "sensors/PdxSnsCore.h"
namespace pdx { namespace see {
using namespace sns;
constexpr uint32_t Ctrl=0xfffffffeu, All=0xffffffffu, Local=1, Node=5, ClientPort=0x5301;
constexpr unsigned Intent=4096, TxMax=256;
inline void put(uint8_t *p,uint32_t v) {
    for(unsigned i=0;i<4;i++) p[i]=(uint8_t)(v>>(8*i));
}
// One producer, one consumer. The consumer owns front() through pop().
template<unsigned N,unsigned Capacity> struct Queue {
    struct Packet { uint32_t epoch, size; uint64_t deadline; uint8_t bytes[Capacity]; };
    Packet slots[N]{};
    uint32_t head=0,tail=0;
    bool push(uint32_t epoch,const uint8_t *p,unsigned n,uint64_t deadline=0) {
        if(!n || n>Capacity || tail-__atomic_load_n(&head,__ATOMIC_ACQUIRE)>=N) return false;
        Packet &m=slots[tail%N];
        m.epoch=epoch; m.size=n; m.deadline=deadline;
        __builtin_memcpy(m.bytes,p,n);
        __atomic_store_n(&tail,tail+1,__ATOMIC_RELEASE);
        return true;
    }
    Packet *front() {
        return head==__atomic_load_n(&tail,__ATOMIC_ACQUIRE)?nullptr:&slots[head%N];
    }
    void pop() { __atomic_store_n(&head,head+1,__ATOMIC_RELEASE); }
    bool pending() const { return tail!=__atomic_load_n(&head,__ATOMIC_ACQUIRE); }
};
struct Frame {
    uint32_t type,source,dest,size;
    bool confirm;
    const uint8_t *payload;
    bool parse(const uint8_t *b,uint32_t len) {
        uint32_t sn,dn,h;
        if(len>=32 && rd32(b)==1) {
            h=32; type=rd32(b+4); sn=rd32(b+8); source=rd32(b+12);
            if(rd32(b+16)>1) return false;
            confirm=rd32(b+16)!=0; size=rd32(b+20); dn=rd32(b+24); dest=rd32(b+28);
        } else if(len>=16 && b[0]==3 && !(b[2]&~1u)) {
            h=16u+b[3]; type=b[1]; confirm=b[2]!=0; size=rd32(b+4);
            sn=rd16(b+8); source=rd16(b+10); dn=rd16(b+12); dest=rd16(b+14);
            if(source==65535) source=Ctrl;
            if(dest==65535) dest=Ctrl;
            if(dn==65535) dn=All;
        } else return false;
        if(len>Intent || h>len || size>len-h || !size || sn!=Node ||
           (len-h!=size && len-h!=((size+3)&~3u))) return false;
        payload=b+h;
        if(type==1) return dn==Local && dest==ClientPort && source && source<Ctrl;
        return (dn==Local || dn==All) && dest==Ctrl && source==Ctrl &&
               size>=4 && rd32(payload)==type;
    }
};
// Values are signed micro-SI (m/s2, rad/s), near 0/1, or millilux.
struct Reading { int32_t xyz[3]; };
inline bool convert(const Sample &s,const AxisMap &map,Reading &out) {
    out={};
    if(s.type==Type::Proximity) {
        if(s.count) return false;
        out.xyz[0]=s.near?1:0; return true;
    }
    const bool lux=s.type==Type::AmbientLight;
    if(!lux && s.type!=Type::Accel && s.type!=Type::Gyro) return false;
    uint32_t raw[3]={};
    if(lux) {
        if(!s.count || ((s.data[0]>>31) && (s.data[0]<<1))) return false;
        raw[0]=s.data[0];
    } else {
        if(s.count!=3 || !map.valid() || map.det()!=1) return false;
        map.apply(s.data,raw);
    }
    for(unsigned i=0;i<(lux?1u:3u);i++) {
        int64_t v;
        if(!f32Scaled(raw[i],lux?1000u:1000000u,v) || v>INT32_MAX || v<INT32_MIN) return false;
        out.xyz[i]=(int32_t)v;
    }
    return true;
}
struct Snapshot {
    uint32_t mode,epoch,server,instance,announcements,invalid,rxLost,txLost,qmiDrops,restarts,throttled;
    uint32_t count[kTypes],state[kTypes];
    Reading latest[kTypes];
    uint32_t hidOK,hidFail;
};
using Publish=int (*)(uint32_t,const int32_t *);
struct Router {
    Client client;
    Queue<4,TxMax> tx;
    Snapshot diag{};
    Publish publish=nullptr;
    AxisMap axes[2]={{{0,1,2},{false,false,false}},{{0,1,2},{false,false,false}}};
    uint64_t now=0,last[kTypes]{},ticks[kTypes]{},watch[kTypes]{},retry[kTypes]{};
    uint32_t hz=50,mask=15;
    unsigned hellos=0;
    uint64_t nextHello=0;
    bool resume=false;
    void service(uint32_t port,uint32_t instance=0) {
        client.serviceDown();
        diag.server=port; diag.instance=instance; resume=false;
        for(unsigned i=0;i<kTypes;i++) {
            last[i]=ticks[i]=watch[i]=retry[i]=0;
            diag.latest[i]={};
        }
        if(port && diag.mode>=2) client.serviceUp();
    }
    void link(uint32_t epoch) {
        diag.epoch=epoch; service(0); hellos=0; nextHello=0;
        for(unsigned i=0;i<kTypes;i++) {
            client.want((Type)i,diag.mode>=2 && (mask&(1u<<i)));
            if(i<2) client.configure((Type)i,{hz,0,false});
        }
    }
    static void sink(void *ctx,const Sample &s) {
        Router &r=*static_cast<Router *>(ctx);
        unsigned i=(unsigned)s.type;
        Reading v{};
        if(i>=kTypes || !convert(s,r.axes[i==1],v) || (s.ticks && s.ticks<=r.ticks[i])) {
            r.diag.invalid++; return;
        }
        r.ticks[i]=s.ticks;
        r.watch[i]=r.now;
        // On-change events must never lose a final near/far or illuminance edge.
        if(i<2 && r.last[i] && r.now-r.last[i]<(999+r.hz)/r.hz) { r.diag.throttled++; return; }
        r.last[i]=r.now; r.diag.latest[i]=v; r.diag.count[i]++;
        if(r.diag.mode==3 && i<2 && r.publish) {
            if(r.publish(i,v.xyz)==0) r.diag.hidOK++; else r.diag.hidFail++;
        }
    }
    void receive(const uint8_t *b,unsigned len) {
        Frame f{};
        if(!(diag.epoch&1) || !f.parse(b,len)) { diag.invalid++; return; }
        const uint8_t *p=f.payload;
        if(f.type==1) {
            if(diag.mode<2 || !diag.server || f.source!=diag.server) { diag.invalid++; return; }
            if(f.confirm) resume=true;
            client.onMessage(p,f.size,sink,this);
        } else if(f.type==3) { service(0); hellos=0; nextHello=now+3000; }
        else if(f.type==4 || f.type==5) {
            if(f.size!=20 || rd32(p+4)!=kService) return;
            const uint32_t port=rd32(p+16),inst=rd32(p+8);
            if(rd32(p+12)!=Node || !port || port>=Ctrl) { diag.invalid++; return; }
            if(f.type==4) {
                diag.announcements++;
                if(port!=diag.server || inst!=diag.instance) service(port,inst);
            } else if(port==diag.server && inst==diag.instance) service(0);
        }
    }
    void step() {
        if(!(diag.epoch&1)) return;
        for(unsigned i=0;i<kTypes;i++) {
            const Type t=(Type)i;
            const auto st=client.state(t);
            diag.state[i]=(uint32_t)st;
            if(st==Client::Slot::Streaming && i<2) {
                if(!watch[i]) watch[i]=now;
                if(now-watch[i]>=3000) {
                    client.configure(t,{hz,0,false}); watch[i]=now;
                    ticks[i]=0; diag.restarts++;
                }
            } else if(st==Client::Slot::Failed || st==Client::Slot::Absent) {
                if(!retry[i]) retry[i]=now+30000;
                if(now>=retry[i]) { client.retry(t); retry[i]=0; diag.restarts++; }
            } else retry[i]=0;
        }
        diag.qmiDrops=client.dropped();
        if(tx.pending()) return;
        uint8_t b[TxMax]={};
        unsigned size=20;
        uint32_t type=1,src=ClientPort,dn=Node,dst=diag.server;
        if(!diag.server && hellos<3 && now>=nextHello) {
            type=2; src=dst=Ctrl; dn=All; put(b+32,type); ++hellos; nextHello=now+3000;
        } else if(resume) {
            type=7; put(b+32,type); put(b+36,Local); put(b+40,ClientPort); resume=false;
        } else {
            if(diag.mode<2 || !diag.server) return;
            size=(unsigned)client.poll(now,b+32,kMaxRequest);
            if(!size) return;
        }
        put(b,1); put(b+4,type); put(b+8,Local); put(b+12,src);
        put(b+20,size); put(b+24,dn); put(b+28,dst);
        if(!tx.push(diag.epoch,b,32+((size+3)&~3u),now+1000)) diag.txLost++;
    }
};
}} // pdx::see
