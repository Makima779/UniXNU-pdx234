#pragma once
#include "PdxWire.h"

// Exclusive frame owner. Register numbers and all non-position data are private.
// Never interpret the BU position status bits or an AK register echo as Hall data.
static inline bool wireBuPacket(unsigned reg,unsigned value,unsigned n){
    if(n==4){
        if(reg==0x6080)return value==0xc800b4e1||value==0xc800b0e1;
        if(reg==0x6084)return value<=1;
        unsigned dac=(value>>16)&1023;
        return reg==0x6180&&(value&0xfc00ffff)==0x40000000&&dac>=175&&dac<=805;
    }
    if(n==1&&((reg==0x6019&&value==0x87)||(reg==0x6018&&value==16)||
              (reg==0xf011&&!value)||(reg==0x61f2&&value==2)))return true;
    if(n!=1&&n!=2)return false;
    for(unsigned i=0;i<25;i++){
        const uint32_t *t=imx888OisAfInit[i];
        if(t[0]==n+1&&t[2]==reg&&t[3]==value)return true;
    }
    return false;
}
struct WireBus {
    int (*read)(unsigned,unsigned,unsigned,unsigned,uint8_t*,unsigned);
    int (*write)(unsigned,unsigned,unsigned,unsigned);
    void (*sleep)(unsigned);
    unsigned (*faults)();
};
// c43: what the last bring-up did. Kept over the end of the stream, which clears the owner. Read only.
struct WireTrace {
    unsigned step,polls,reads,state,why,reg,runs,lens;   // why: 1 bus read, 2 0x6024=ff, 3 never ready, 4 write, 5 fault count, 6 position
    unsigned frames,busy;                                // c44: the wait for the firmware
    unsigned bad,badWhy,badReg,badState,badPolls,pos,want,settle,off;
    uint64_t begin,end,failed;
};
static WireTrace wireTrace;
// c45: where the 888 lens said it was, one entry per frame since it was armed: target, both halves of 0x6188, ms.
struct WirePlace { uint16_t want,at,rest,ms; };
enum { WIRE_PLACES=160 };
static WirePlace wirePlaces[WIRE_PLACES];
static unsigned wirePlaceCount;
static inline void wireBad(unsigned why){
    WireTrace &t=wireTrace;t.why=why;
    if(!t.bad){t.bad=t.step;t.badWhy=why;t.badReg=t.reg;t.badState=t.state;t.badPolls=t.polls;}
}
struct WireLensOwner {
    unsigned id,epoch,fault,booting;     // c44: frames left for the 888 driver to come up
    int code;
    unsigned landing,strikes;            // c45: frames spent on the way to the first target; frames far away from a later one
    int seen;
    uint64_t (*now)();
    bool touched,active;
    WireBus bus;
    bool clean() const {return fault==bus.faults();}
    int send(unsigned reg,unsigned v,unsigned n){
        wireTrace.reg=reg;
        if(!clean()){wireBad(5);return -1;}
        if(bus.write(id,reg,v,n)||!clean()){wireBad(4);return -1;}
        return 0;
    }
    // c44: the vendor's checkDriverStatus @116d1c polls every 2 ms for up to 1 s (0x3b9aca00 ns). Up to 24 ms here, the long
    // wait after the start of the firmware is spread over frames (resume).
    int ready(unsigned most=12){
        uint8_t b=0;
        WireTrace &t=wireTrace;t.reg=0x6024;t.state=0x100;
        for(unsigned i=0;i<most;i++){
            t.polls=i+1;t.reads++;
            if(!clean()||bus.read(888,1,62,0x6024,&b,1)||!clean()){wireBad(1);return -1;}
            t.state=b;
            if(b==255){wireBad(2);return -1;}
            if(b==1)return 0;
            bus.sleep(2);
        }
        wireBad(3);return -1;
    }
    int observe(int want){
        uint8_t b[4]={};
        if(!touched||!clean())return -1;
        if(id==563){
            if(bus.read(563,0,12,0,b,2)||!clean())return -1;
            // Require a left-aligned target echo, never accept 00ff or pad noise.
            return wireBE(b)==unsigned(want)*64?0:-1;
        }
        // c45: the vendor never compares this with the target (onMoveFocus @118480, onInitActuator @1175c0). Measured: 24 codes take one frame, at rest it is
        // within 2 of the target from 175 to 805; 543 for 512 was read 20 ms after the first write. A lens that does not follow at all is still an error.
        int off=0;
        if(place(want,off))return -1;
        if(off>=-64&&off<=64){strikes=0;return 0;}
        if(++strikes<10)return 0;
        wireBad(6);return -1;
    }
    int place(int want,int &off){
        uint8_t b[4]={};
        if(id!=888||!touched||ready()||bus.read(888,1,62,0x6188,b,4)||ready())return -1;
        wireTrace.pos=wireBE(b);wireTrace.want=(unsigned)want;
        seen=(int)(wireBE(b)&1023);off=seen-want;
        if(wirePlaceCount<WIRE_PLACES)
            wirePlaces[wirePlaceCount++]={(uint16_t)want,(uint16_t)wireBE(b),(uint16_t)wireBE(b+2),(uint16_t)(now?now()-wireTrace.begin:0)};
        return 0;
    }
    // c45: one look per frame until it is near 512 and has come to rest. 1: not yet.
    int land(){
        const int before=seen;int off=0;
        if(!clean()||place(512,off))return -1;
        wireTrace.settle=landing;
        if(landing>1&&off>=-16&&off<=16&&seen-before>=-6&&seen-before<=6){
            landing=0;code=512;wireTrace.step=50;active=true;return 0;
        }
        if(++landing<=24)return 1;
        wireBad(6);return -1;
    }
    int settle(int want){
        for(unsigned j=0;j<5;j++){
            bus.sleep(2);wireTrace.settle=j+1;
            int rc=observe(want);
            if(rc<0)return -1;
            if(!rc){code=want;return 0;}
        }
        wireBad(6);return -1;
    }
    int shutdown(){
        active=false;booting=landing=0;
        if(!touched)return 0;
        wireTrace.off++;
        // A NACK may have occurred after committing data. Permit only standby.
        int rc=-1;
        if(id==563)rc=bus.write(id,2,0x40,1);
        if(id==888){
            fault=bus.faults();
            if(!ready())rc=send(0x61f2,2,1);
        }
        if(!rc)touched=false;
        return rc;
    }
    int initUW(){
        touched=true;
        if(send(2,64,1))return -1;
        bus.sleep(1);
        // Eiger +0x8c = 390 -> 86 01. Its upper ten bits mean 536.
        // Both are in travel. Only proceed if HW discards the six padding bits.
        if(send(0,0x8601,2)||observe(536)||send(2,0,1))return -1;
        return settle(536);
    }
    int initBU(){
        WireTrace &t=wireTrace;t.step=1;
        if(ready())return -1;
        touched=true;t.step=2;
        // onPowerUp @116628, no EEPROM or firmware window.
        if(send(0x6019,0x87,1)||send(0x6018,16,1))return -1;
        t.step=3;if(ready())return -1;
        t.step=4;if(send(0x6080,0xc800b4e1,4)||send(0x6084,0,4))return -1;
        t.step=5;if(ready())return -1;
        t.step=6;if(send(0x6080,0xc800b0e1,4)||send(0x6084,1,4))return -1;
        t.step=7;
        bus.sleep(1);
        if(send(0xf011,0,1))return -1;
        bus.sleep(38);
        booting=36;landing=strikes=0;seen=-1;wirePlaceCount=0;
        return 1;
    }
    // One look per frame. 1: not yet, 0: up and in place.
    int resume(){
        if(landing)return land();
        if(!booting||!touched||id!=888)return -1;
        WireTrace &t=wireTrace;t.step=8;t.reg=0x6024;t.frames++;
        uint8_t b=0;
        if(!clean()||bus.read(888,1,62,0x6024,&b,1)||!clean()){wireBad(1);return -1;}
        t.state=b;
        if(b==255){wireBad(2);return -1;}
        if(b!=1){
            if(!t.busy)t.busy=b;
            if(--booting)return 1;
            wireBad(3);return -1;
        }
        booting=0;
        // onInitActuator @1176f0, the vendor's optional gyro update
        // (type 7, result ignored) is omitted. Stop before the OIS branch.
        for(unsigned i=0;i<25;i++){
            const uint32_t *e=imx888OisAfInit[i];
            t.step=10+i;
            if(e[0]==7&&i==18)continue;
            if(e[0]==5){if(ready(20))return -1;}
            else if((e[0]!=2&&e[0]!=3)||send(e[2],e[3],e[0]-1))return -1;
        }
        t.step=40;if(ready())return -1;
        t.step=41;if(send(0x6180,0x42000000,4))return -1;
        t.step=42;
        landing=1;
        return 1;
    }
    int start(const WireVote &v,WireBus io){
        if(touched||!v.operatorEnabled||!v.epoch||!v.identity||!v.limits||!af_ok(&v.permit)||
           v.epoch!=v.permit.epoch)return -1;
        id=v.permit.lens;epoch=v.epoch;bus=io;fault=bus.faults();
        if(id==563){
            if(v.permit.low!=367||v.permit.high!=655||v.permit.version!=0x7377aa||
               v.permit.checksum!=0x16f028f||initUW())return -1;
        }else if(id==888){
            if(v.permit.low!=175||v.permit.high!=805||v.permit.checksum!=0x58b207de)return -1;
            return initBU();
        }else return -1;
        wireTrace.step=50;active=true;return 0;
    }
    int move(const WireVote &v,int target){
        if(!active||!touched||!clean()||wireAllow(v,id,epoch,target)||
           target<(id==563?367:175)||target>(id==563?655:805))return -1;
        if(target==code)return 0;
        int next=af_clamp(target,code-24,code+24);
        if(id==563){
            if(send(0,(unsigned)next<<6,2))return -1;
        }else{
            // 118690 fixed position branch, mode table entry 2, +19b7c = 1.
            // No trajectory / second 6184 packet.
            if(ready()||send(0x6180,0x40000000u|((unsigned)next<<16),4))return -1;
            code=next;return 0;          // looked at with the next frame (observe)
        }
        return settle(next);
    }
};
