#pragma once
#include "PdxCamAfCore.h"
#include "PdxCamFlashCore.h"
#include "PdxTeleWake.h"
/* This file never accepts a bus address, a calibration blob or a grant from IPC. */
struct WireCurve {
    uint16_t sum[2];
    int16_t raw[3][9];
    bool checked;
};
static inline unsigned wireBE(const uint8_t *p){return p[0]*256u+p[1];}
static inline int wireCurve(WireCurve &result,const uint8_t *p,size_t n){
    result={};
    if(!p||n!=0x5000||__builtin_memcmp(p,"LGI12BC0",8))return -1;
    unsigned a=0,b=0;
    for(unsigned i=0;i<0x1700;i++)if(i<0x50||i>=0x6c)a+=p[i];
    for(unsigned i=0x206c;i<0x261c;i++)b+=p[i];
    if(!b||b==255*0x5b0||(a&65535)!=wireBE(p+0x50)||(b&65535)!=wireBE(p+0x2050))return -1;
    WireCurve v={};v.sum[0]=a&65535;v.sum[1]=b&65535;
    for(unsigned r=0;r<3;r++){
        bool varied=false;
        for(unsigned i=0;i<9;i++){
            v.raw[r][i]=(int16_t)wireBE(p+0x16a0+18*r+2*i);
            varied|=v.raw[r][i]!=v.raw[r][0];
        }
        if(!varied)return -1;
    }
    v.checked=true;result=v;return 0;
}
struct WireVote {
    AfPermit permit;
    unsigned epoch;
    bool identity,position,servoReady,limits,operatorEnabled;
};
static inline int wireAllow(const WireVote &v,unsigned lens,unsigned epoch,int code){
    const AfPermit &p=v.permit;
    if(!epoch||epoch!=v.epoch||epoch!=p.epoch||p.lens!=lens||!v.identity||!v.position||
       !v.servoReady||!v.limits||!v.operatorEnabled||!af_ok(&p)||code<p.low||code>p.high)return -1;
    if(lens==AF_888)return code>=175&&code<=805?0:-1;
    if(lens==AF_563)return p.high<=1023?0:-1; // narrower of init and move encodings
    return -1; // telephoto has a separate gate
}
static inline int wireTele(const WireVote &v,unsigned epoch,const WireCurve &curve,
                           const AfKnot *measured,int key,AfState &s){
    if(!epoch||v.epoch!=epoch||v.permit.epoch!=epoch||v.permit.lens!=AF_650||
       !v.identity||!v.position||!v.limits||!v.servoReady||!v.operatorEnabled||
       !curve.checked||!measured||!af_ok(&v.permit))return -1;
    for(unsigned i=0;i<9;i++)if(measured[i].zoom!=curve.raw[0][i])return -1;
    return af_begin(&s,&v.permit,key,measured,9);
}
struct WireMove {unsigned sid,reg,n,delay;uint8_t value[4];};
static inline int wireWide(const WireVote &v,unsigned epoch,int code,bool init,WireMove out[3]){
    if(!out||wireAllow(v,AF_563,epoch,code))return -1;
    if(init){
        out[0]={12,2,1,1000,{0x40}};
        out[1]={12,0,2,0,{(uint8_t)code,(uint8_t)((code>>8)&15)}};
        out[2]={12,2,1,0,{0}};
        return 3;
    }
    out[0]={12,0,2,0,{(uint8_t)(code>>2),(uint8_t)(code<<6)}};
    return 1;
}
static inline bool wireAperture(unsigned id,unsigned bus,unsigned master,unsigned sid,unsigned at,unsigned n){
    if(!n||bus>1||master>1)return false;
    if(id==650&&!bus&&!master&&sid==0x1c)return n==2&&ts_reads(at);
    if(n>4)return false;
    if(id==563)return bus==1&&!master&&sid==12&&!at&&n==2;
    if(bus)return false;
    if(id==888)return master==1&&sid==0x3e&&((at==0x6024&&n==1)||(at==0x6188&&n==4));
    if(id!=650||master)return false;
    if(sid==0x53)return at>=0x8000&&at<=0xd000-n;
    return false;
}
struct WireProbe {
    unsigned sensor,epoch,bytes;
    int rc;
    unsigned word[4];
    WireCurve curve;
    bool requestPos,hasPos;
    unsigned dac,status2,status1;

};
typedef int (*WireRead)(unsigned,unsigned,unsigned,unsigned,uint8_t*,unsigned);
static inline int wireReadChunk(WireProbe &p,unsigned epoch,unsigned bus,WireRead read,uint8_t *ram){
    if(!read||!epoch||epoch!=p.epoch||!p.sensor||p.rc!=1)return -1;
    auto get=[&](unsigned sid,unsigned reg,uint8_t *dst,unsigned n){
        unsigned m=p.sensor==888;
        return wireAperture(p.sensor,bus,m,sid,reg,n)?read(p.sensor,m,sid,reg,dst,n):-1;
    };
    uint8_t d[2]={};
    if(p.sensor==563){
        if(get(12,0,d,2))return -1;
        p.word[0]=wireBE(d);return 0;
    }
    if(p.sensor==888){
        p.hasPos=false;p.dac=p.status2=p.status1=0;
        if(get(0x3e,0x6024,d,1))return -1;
        p.word[0]=d[0];
        if(d[0]!=1)return -1;
        if(!p.requestPos)return 0;
        // 118aec..118bf4: read only the first block. Do not execute the
        // debug write to 61b4, or treat a DAC code as measured travel.
        uint8_t sample[4]={};
        if(get(0x3e,0x6188,sample,4)||get(0x3e,0x6024,d,1)||d[0]!=1)return -1;
        p.status2=sample[0]>>6;p.status1=(sample[0]>>5)&1;
        p.dac=wireBE(sample)&1023;p.hasPos=true;
        return 0;
    }
    if(p.sensor!=650||!ram||p.bytes>=0x5000||p.bytes%4)return -1;
    if(!p.bytes){
        const unsigned reg[]={0x7000,0x700d,0x700e,0x7001};
        for(unsigned i=0;i<4;i++){
            if(get(0x1c,reg[i],d,2))return -1;
            p.word[i]=wireBE(d);
            /* c41r2: an unexpected chip word is reported (id_ok=0), the module EEPROM is still read-only evidence */
        }
    }
    for(unsigned n=0;n<16&&p.bytes<0x5000;n++){
        if(get(0x53,0x8000+p.bytes,ram+p.bytes,4))return -1;
        p.bytes+=4;
    }
    return p.bytes==0x5000?wireCurve(p.curve,ram,p.bytes):1;
}
/* There is no default BU drive mode, compensation word or servo packet.
 * The two 4-byte data words must belong to the attested power epoch. */
static inline int wireMain(const WireVote &v,unsigned epoch,int code,const uint8_t *shape,WireMove *out){
    if(!shape||!out||wireAllow(v,888,epoch,code)||(shape[0]&3u))return -1;
    out[0]={0x3e,0x6180,4,0,{(uint8_t)(shape[0]|(code>>8)),(uint8_t)code,shape[2],shape[3]}};
    out[1]={0x3e,0x6184,4,0,{shape[4],shape[5],shape[6],shape[7]}};
    return 2;
}
// Provider must serialize timer and command callbacks on one owner. A software
// deadline must already be scheduled before either enable write is permitted.
// PM8550, leds-qti-flash.ko. An inactive OTST indication never
// establishes a hardware cutoff. A timer code is only a register decode.
static inline unsigned wireDerate(unsigned status){
    return status&32?200u:status&16?500u:0u;
}
static inline unsigned wireTimerMs(uint8_t code){
    return code&128?10u*((code&127u)+1u):0u;
}
static inline bool wireLightCheck(unsigned subtype,unsigned rt,unsigned a,unsigned b,unsigned ires,unsigned mask){
    return subtype==7&&!(rt&1)&&!a&&!b&&(mask==6||mask==9)&&!(ires&mask);
}
struct WireFlashOps {
    void *ctx;
    int (*sample)(void *,PfSense *);
    int (*write)(void *,unsigned,uint8_t);
    int (*timer)(void *,uint64_t);
    unsigned epoch,proof,armed;
};
struct WireFlash {
    PfState s;
    unsigned epoch;
    bool touched;
};
static inline int wireDark(WireFlash &f,WireFlashOps &io,int reason){
    if(f.touched){
        if(!io.write||!io.sample)return pf_stop(&f.s,PF_FAULT);
        int a=io.write(io.ctx,PF_CHANNEL,0);
        int b=io.write(io.ctx,PF_MODULE,0);
        PfSense v={};
        if(a||b||io.sample(io.ctx,&v)||v.channels||v.module||v.io_error||!v.valid)reason=PF_FAULT;
        else f.touched=false;
    }
    if(!reason&&f.s.stage==PF_TRIPPED){
        PfSense v={};
        if(!io.sample||io.sample(io.ctx,&v))return PF_FAULT;
        return pf_start(&f.s,&v,{PF_OFF,0,0,0,0});
    }
    return pf_stop(&f.s,reason);
}
static inline int wireFlashTick(WireFlash &f,WireFlashOps &io){
    PfSense v={};
    if(!f.touched||!io.armed||!f.epoch||f.epoch!=io.epoch||io.proof!=io.epoch||!io.sample||
        !io.timer||!io.write||io.sample(io.ctx,&v))return wireDark(f,io,PF_FAULT);
    bool pending=f.s.stage==PF_PENDING;
    int rc=pf_tick(&f.s,&v);
    if(rc)return wireDark(f,io,rc);
    if(pending){
        if(io.timer(io.ctx,f.s.deadline)||io.write(io.ctx,PF_MODULE,f.s.out.module)||
           io.write(io.ctx,PF_CHANNEL,f.s.out.channels)||io.sample(io.ctx,&v)||
           pf_tick(&f.s,&v))return wireDark(f,io,PF_FAULT);
    }
    return 0;
}
static inline int wireFlashStart(WireFlash &f,WireFlashOps &io,PfRequest q){
    if(f.touched)return wireDark(f,io,PF_FAULT);
    if(!io.epoch||io.epoch!=io.proof||!io.armed||!io.sample||!io.timer||!io.write||
       (io.armed==3&&(q.mode!=PF_PULSE||q.level!=1||q.mask!=1||q.ms!=100))||
       (io.armed==1&&(q.mode!=PF_TORCH||q.level!=1||(q.mask!=6&&q.mask!=9)||q.ms>100)))return PF_EPERM;
    PfSense v={};
    if(io.sample(io.ctx,&v))return PF_FAULT;
    int rc=pf_start(&f.s,&v,q);
    if(rc||f.s.stage!=PF_PENDING)return rc;
    if(io.timer(io.ctx,f.s.deadline))return pf_stop(&f.s,PF_FAULT);
    f.touched=true;f.epoch=io.epoch;
    for(unsigned i=0;i<(q.mode==PF_PULSE?1u:4u);i++)
        if(io.write(io.ctx,PF_TIMER+i,f.s.out.timer[i])||
           io.write(io.ctx,PF_CURRENT+i,f.s.out.current[i]))return wireDark(f,io,PF_FAULT);
    return wireFlashTick(f,io);
}
