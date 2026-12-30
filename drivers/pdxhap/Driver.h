#pragma once
#include "PdxCs40l25Core.h"
namespace pdx { namespace haptics {
struct Report { unsigned id=0,state=0,heart=0,stop=0,loaded=0,triggered=0; };
inline __attribute__((noinline)) bool eq(const Bus &b,unsigned reg,unsigned expected){
    uint32_t v=0;
    return b.read(b.ctx,reg,&v) && v==expected;
}
inline bool setBits(const Bus &b,unsigned reg,unsigned mask){
    uint32_t v=0;
    return b.read(b.ctx,reg,&v) && b.write(b.ctx,reg,v|mask);
}
// As cs40l2x_dsp_start: errata, memory ready, core on, wait for HALO_STATE. Nothing else is required there.
// Its descriptor for 0x1400d0 lists 0xca and 0xcb: it waits for 0xcb and settles for 0xca after 10 tries.
constexpr uint32_t kStateReady=0xca, kStateRun=0xcb;
inline bool alive(uint32_t s){return s==kStateReady || s==kStateRun;}
inline bool startCore(const Bus &b,Report &r){
    // cs40l2x_dsp_errata[18]; revision A0 requires GLOBAL_EN, refused.
    if(!b.write(b.ctx,0x2bc2020,0) || !b.write(b.ctx,0x2bc20e0,0)) return false;
    for(unsigned bank=0;bank<2;++bank)
        for(unsigned n=0;n<8;n++)
            if(!b.write(b.ctx,0x2b80080+512*bank+8*n,1)) return false;
    if(!setBits(b,0x2900,2) || !setBits(b,0x2bc1000,0x201)) return false;
    for(unsigned i=0;i<10;++i){
        b.sleepMs(b.ctx,10);
        if(!b.read(b.ctx,State,&r.state)) return false;
        if(r.state==kStateRun) break;
    }
    return alive(r.state);
}
// Everything below follows cirrus_cs40l2x.ko: probe, basic mode exit, init, dsp_load, dsp_start,
// with this phone's device tree (1000 nH, 15 uF, 3500 mA, no other tuning property).
constexpr uint32_t ButtonDetect=State+4*0x69, GpioEnable=State+4*0x6d, A2hEnable=0x2800000+4*0x544;
constexpr uint32_t kCompensate=0x2800b5c, kCoreCtl=0x2bc1000, kMemReady=0x2900;
struct RegVal { uint32_t reg,val; };
struct RegField { uint32_t reg,mask,val; };
// Tail of cs40l2x_basic_mode_revert, cs40l2x_rev_b0_errata (used for b1 too), cs40l2x_pcm_routing,
// then the b1 wake source with the pin sources left out. Order matters: 0x40 is the test key.
static constexpr RegVal kInit[]={
    {0x2418,7},{0x2420,7},{0x10910,~0u},{0x10914,~0u},
    {0x3008,0xc1837},{0x3014,0x3008e0e},{0x40,0x55},{0x40,0xaa},{0x391c,0x4dc080},{0x4170,0x2f0065},
    {0x4360,0x2b4f},{0x4100,0},{0x4310,0},{0x40,0xcc},{0x40,0x33},{0x4400,0},
    {0x4c00,0x32},{0x4c40,8},{0x4c44,0x18},{0x4c48,0x19},{0x4c4c,0x28},{0x4c50,9},{0x4c5c,0x29},
    {0x2904,0x88},
};
// Boost: K1/K2 from the 1000 nH/15 uF cell, slope 0x75, peak (3500-1600)/50+16, 11 V, fixed voltage.
static constexpr RegField kBoost[]={
    {0x3810,0xffff,0x2424},{0x3814,0xff03,0x7500},{kBoostPeak,0x7f,54},{kBoostVoltage,0xff,0xaa},
    {kBoostCtl,7,4},{0x201c,0x10,0},
};
inline __attribute__((noinline)) bool setField(const Bus &b,uint32_t reg,uint32_t mask,uint32_t val){
    uint32_t v=0;
    return b.read(b.ctx,reg,&v) && b.write(b.ctx,reg,(v&~mask)|val) && b.read(b.ctx,reg,&v) && (v&mask)==val;
}
inline bool triggersOff(const Bus &b){
    return eq(b,GpioEnable,0) && eq(b,ButtonDetect,0) && eq(b,A2hEnable,0);
}
inline bool boostHeld(const Bus &b){
    uint32_t v=0;
    for(const auto &e:kBoost) if(!b.read(b.ctx,e.reg,&v) || (v&e.mask)!=e.val) return false;
    return true;
}
// Last word on every register write. Opening the output needs every step below in this boot, and
// nothing but play, stop and volume is accepted afterwards. Closing it is final.
struct Guard {
    enum : unsigned { Off=1, Boost=2, Volume=4, Trig=8, Errata=0x40, Core=0x80, Unit=0x100, Comp=0x400, Volt=0x800, Ready=0xfff };
    unsigned seen=0; // three bits from Trig up, two from Unit up
    bool live=false,dead=false;
    bool allow(uint32_t reg,uint32_t v){
        if(reg==Stop) return v==1;
        if(reg==kPwrCtl1) return !(v&1) || (!dead && !live && (seen&(Off|Core))==Off);
        if(reg==kPwrCtl2){
            if(v&1){
                if(!PDX_HAP_MAY_DRIVE || dead || live || v!=kDriveRun || seen!=Ready) return false;
                return live=true;
            }
            // Boost alone only for the short test.
            if(v!=kDriveOff && (v!=(kDriveOff|0x20) || live || dead || (seen&Core))) return false;
            if(live) dead=true;
            live=false;
            seen|=Off;
            return true;
        }
        if(reg==kVolume){
            const uint32_t a=volumeAtten(v);
            if(a==kMaxAttenEighthDb){ seen|=Volume; return true; }
            return live && a>=kHardMinAttenEighthDb && a<kMaxAttenEighthDb;
        }
        if(dead) return false;
        if(reg==kMboxPower) return v==2 && (seen&Core);
        if(live) return PDX_HAP_MAY_DRIVE && reg==kMboxIndex && !v;
        if(seen&Core){
            if(reg==F0){ if(v<kF0Min || v>kF0Max) return false; seen|=Unit; return true; }
            if(reg==ReDC){ if(v<kRedcMin || v>kRedcMax) return false; seen|=Unit<<1; return true; }
            if(reg==kCompensate){ if(v!=3) return false; seen|=Comp; return true; }
            return false;
        }
        if(!(seen&Off)) return reg==kCoreCtl && !(v&1);
        if(reg==kMemReady) return true;
        if(reg==kCoreCtl){
            constexpr unsigned need=Off|Boost|Volt|Volume|Trig*7|Errata;
            if((v&1) && (seen&need)!=need) return false;
            if(v&1) seen|=Core;
            return true;
        }
        for(unsigned i=0;i<3;++i) if(reg==kTriggers[i]) seen=v?seen&~(Trig<<i):seen|(Trig<<i);
        if(reg==F0 || reg==ReDC || reg==kCompensate) return false;
        if(reg>=0x2000000 && reg<0x4000000) return true;
        for(const auto &e:kBoost) if(reg==e.reg){
            if(reg==kBoostCtl) return !(v&2);
            if((v&e.mask)!=e.val) return false;
            if(reg==kBoostPeak) seen|=Boost;
            if(reg==kBoostVoltage) seen|=Volt;
            return true;
        }
        for(const auto &e:kInit) if(reg==e.reg && v==e.val){ if(reg==0x4400) seen|=Errata; return true; }
        return false;
    }
    static constexpr uint32_t kTriggers[]={GpioEnable,ButtonDetect,A2hEnable};
};
struct BootReport {
    unsigned at=0,otpWait=0,ctrl=0,pwr2=0,shortA=0,trig[3]={},vol=0,waves=0,waves2=0,stopMs=0,stopVal=0,
        state2=0,state3=0,wake=0,ticks=0,on=0,glob=0,dsp=0,heart2=0,errA=0,errB=0,boost=0,comp=0;
    ProbeResult p; Report r;
};
// cs40l2x_ack_write: at most ten reads.
inline bool ackWrite(const Bus &b,uint32_t reg,uint32_t val,uint32_t want){
    if(!b.write(b.ctx,reg,val)) return false;
    for(unsigned i=0;i<10;++i){
        b.sleepMs(b.ctx,1);
        if(eq(b,reg,want)) return true;
    }
    return false;
}
// Brings the part up with the amplifier off, every trigger off and the volume at its floor. Never plays.
inline Deny bringUp(const Bus &b,const Blob *files,BootReport &f){
    uint32_t v=0;
    f.at=1; // OTP_BOOT_DONE
    for(;f.otpWait<10;++f.otpWait){
        if(b.read(b.ctx,kIrqC,&v) && (v&2)) break;
        b.sleepMs(b.ctx,10);
    }
    if(!(v&2)) return Deny::NotProbed;
    f.at=2;
    f.p=probe(b);
    f.r.id=f.p.devId;
    if(f.p.status!=ProbeResult::Ok || f.p.revId!=0xb1) return Deny::NotProbed; // tables are for b1
    f.at=3; // OTP_BOOT_ERR
    if((f.p.irq[1]>>31) || !b.read(b.ctx,kCoreCtl,&f.ctrl) || !b.read(b.ctx,kPwrCtl2,&f.pwr2)) return Deny::Locked;
    f.at=4; // the boot ROM's basic mode is running with GLOBAL_EN set: halt it, output off, volume down
    Audit audit;
    if(!files) return Deny::NoFirmware;
    for(unsigned i=0;i<3;++i) if(!parse(Kind(i),files[i],audit)) return Deny::NoFirmware;
    if((f.ctrl&1) && !b.write(b.ctx,kCoreCtl,f.ctrl&~1u)) return Deny::BusError;
    if(!b.write(b.ctx,kPwrCtl1,f.p.pwr&~1u) || !eq(b,kPwrCtl1,f.p.pwr&~1u) ||
       !b.write(b.ctx,kPwrCtl2,kDriveOff) || !eq(b,kPwrCtl2,kDriveOff) ||
       !setField(b,kVolume,0x7ffu<<3,volumeField(kMaxAttenEighthDb))) return Deny::Mismatch;
    f.at=5;
    for(const auto &e:kInit) if(!b.write(b.ctx,e.reg,e.val)) return Deny::BusError;
    f.at=6;
    for(const auto &e:kBoost) if(!setField(b,e.reg,e.mask,e.val)) return Deny::Mismatch;
    f.at=7; // boost short test: bypass, 10 ms on, look, off. The amplifier stays off here.
    if(!b.write(b.ctx,kPwrCtl2,kDriveOff|0x20) || !setField(b,kBoostCtl,3,0) || !setField(b,kPwrCtl1,1,1)) return Deny::Mismatch;
    b.sleepMs(b.ctx,10);
    {
        const bool seen=b.read(b.ctx,kIrqA,&f.shortA);
        const bool off=setField(b,kPwrCtl1,1,0) && b.write(b.ctx,kPwrCtl2,kDriveOff) && eq(b,kPwrCtl2,kDriveOff);
        if(!seen || !off) return Deny::BusError;
    }
    if(f.shortA&0x100) return Deny::Locked;
    f.at=8;
    Sink sink={b.ctx,b.write};
    for(unsigned i=0;i<3;++i){
        if(!parse(Kind(i),files[i],audit,&sink)) return Deny::BusError;
        ++f.r.loaded;
    }
    f.at=9;
    if(!eq(b,0x280000c,0x1400d0) || !eq(b,0x2800010,0xa070d) || !eq(b,0x2800014,0x56e) || !eq(b,0x2800058,0xbedead))
        return Deny::Mismatch;
    f.at=10; // the image enables pin-triggered playback by itself
    for(unsigned i=0;i<3;++i)
        if(!b.read(b.ctx,Guard::kTriggers[i],&f.trig[i]) || !setField(b,Guard::kTriggers[i],~0u,0)) return Deny::Mismatch;
    if(!b.read(b.ctx,kVolume,&f.vol) || volumeAtten(f.vol)!=kMaxAttenEighthDb || !boostHeld(b)) return Deny::Mismatch;
    f.at=11;
    if(!startCore(b,f.r)) return Deny::NoFirmware;
    if(!b.read(b.ctx,Heart,&f.r.heart) || !b.read(b.ctx,WaveCount,&f.waves)) return Deny::BusError;
    f.at=12;
    if(!b.write(b.ctx,Stop,1)) return Deny::NoStopPath;
    f.r.stop=Stop;
    do {
        b.sleepMs(b.ctx,10);
        f.stopMs+=10;
        if(!b.read(b.ctx,Stop,&f.stopVal)) return Deny::NoStopPath;
    } while(f.stopVal && f.stopMs<100);
    if(!b.read(b.ctx,State,&f.state2) || f.stopVal || !alive(f.state2)) return Deny::NoStopPath;
    f.at=13; // the wake request every pulse starts with
    if(!ackWrite(b,kMboxPower,2,0)) return Deny::NoFirmware;
    f.wake=1;
    f.at=14;
    for(;f.ticks<200;++f.ticks){
        if(!b.read(b.ctx,kPwrCtl2,&v)) return Deny::BusError;
        if(v&0x31){f.on=v;return Deny::Locked;} // nothing may power the output stage
        if(!b.read(b.ctx,kPwrCtl1,&v)) return Deny::BusError;
        f.glob+=v&1;
        b.sleepMs(b.ctx,10);
    }
    f.at=15;
    if(!b.read(b.ctx,WaveCount,&f.waves2) || !b.read(b.ctx,kDspStatus,&f.dsp) || !b.read(b.ctx,Heart,&f.heart2) ||
       !b.read(b.ctx,State,&f.state3) || !b.read(b.ctx,kIrqA,&f.errA) || !b.read(b.ctx,kIrq2A,&f.errB) ||
       !b.read(b.ctx,kCompensate,&f.comp) || !b.read(b.ctx,kBoostPeak,&f.boost) || !b.read(b.ctx,kVolume,&f.vol)) return Deny::BusError;
    for(uint32_t reg:Guard::kTriggers) if(!eq(b,reg,0)) return Deny::Mismatch;
    if(volumeAtten(f.vol)!=kMaxAttenEighthDb || f.heart2==f.r.heart || !alive(f.state3) || f.dsp ||
       f.waves2!=20 || ((f.errA|f.errB)&kHwErr) || !boostHeld(b)) return Deny::Mismatch;
    f.r.state=f.state3;
    f.at=16;
    return Deny::None;
}
// One boot-time owner. No user-controlled bus, wave index, address or gain.
inline Deny run(unsigned mode,const Bus &b,const Blob *files,Calibration c,BootReport &f,Player *live=nullptr){
    if(!mode || mode>3) return Deny::Locked;
    Report &r=f.r;
    if(mode==1){
        f.p=probe(b);
        r.id=f.p.devId;
        if(f.p.status!=ProbeResult::Ok) return Deny::NotProbed;
        return b.read(b.ctx,State,&r.state) && b.read(b.ctx,Heart,&r.heart) && !f.p.dsp ? Deny::None : Deny::NoFirmware;
    }
    Deny why=bringUp(b,files,f);
    if(why!=Deny::None || mode==2 || !PDX_HAP_MAY_DRIVE) return why; // no player in a quiet build
    Player local;
    Player &player=live?*live:local;
    auto fail=[&](Deny d){return player.halt(b,d);};
    f.at=17; // this unit's own factory values, never the device tree defaults
    if(c.f0<kF0Min || c.f0>kF0Max) return fail(Deny::F0OutOfRange);
    if(c.redc<kRedcMin || c.redc>kRedcMax) return fail(Deny::RedcOutOfRange);
    if(!setField(b,F0,~0u,c.f0) || !setField(b,ReDC,~0u,c.redc) || !setField(b,kCompensate,~0u,3)) return fail(Deny::Mismatch);
    f.at=18;
    auto armedProbe=f.p; // Preserve the actual cold peak in telemetry. Arm on fresh values only.
    if(!b.read(b.ctx,kBoostPeak,&armedProbe.boostPeak) || !b.read(b.ctx,kDspStatus,&armedProbe.dsp)) return fail(Deny::BusError);
    c.stopReg=r.stop;
    c.firmwareRunning=true;
    why=player.arm(armedProbe,c);
    if(why!=Deny::None) return fail(why);
    f.at=19;
    if(!b.write(b.ctx,kPwrCtl2,kDriveRun) || !player.steady(b)) return fail(Deny::Mismatch);
    f.at=20;
    if(live) return Deny::None; // No autonomous boot pulse.
    why=player.play(b,20,96);
    if(why!=Deny::None) return why;
    r.triggered=1;
    return Deny::None;
}
}}
