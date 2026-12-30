// PdxCs40l25Core.h - CS40L25A 线性马达：只读探测、保护限幅、短震序列。
// 寄存器取自本机原厂 cirrus_cs40l2x.ko（反汇编），限值取自 live.dts L23573-23612。
// 第一阶段只用 Probe（纯读）。Player 默认上锁，未满足全部前置条件时任何写都会被拒。
#pragma once
#include "Firmware.h"
#ifndef PDX_HAP_MAY_DRIVE
#define PDX_HAP_MAY_DRIVE 0
#endif

namespace pdx {
namespace haptics {

constexpr uint8_t kI2cAddress = 0x40;
enum Reg : uint32_t {
    kDevId = 0x0, kRevId = 0x4, kOtpId = 0x10,
    kPwrCtl1 = 0x2014,          // bit0 GLOBAL_EN
    kBoostVoltage = 0x3800, kBoostCtl = 0x3804, kBoostPeak = 0x3808,
    kDieTemp = 0x4308,
    kVolume = 0x6000,           // [13:3] 有符号 1/8 dB
    kIrqA = 0x10010, kIrqB = 0x10018, kIrqC = 0x1001C,
    kMboxIndex = 0x13024,   // 应答值 0xFFFFFFFF
    kMboxPower = 0x1302C,       // 2 = 唤醒，应答值 0
    kDspStatus = 0x2B805C0,
};
constexpr uint32_t kIdL25A = 0x40A25A;
// 0x2018: amplifier is bit 0, boost bits 5:4. 0x3321 is the vendor run value; the boot ROM leaves 0x411.
constexpr uint32_t kPwrCtl2 = 0x2018, kDriveRun = 0x3321, kDriveOff = 0x3300;
// The six bits in cs40l2x_hw_errs: amplifier short, over-temperature, hot, boost short/under/over-voltage.
constexpr uint32_t kIrq2A = 0x10810, kHwErr = 0x800281c0;

// 线格式：4 字节大端地址 + 4 字节大端数据。
static inline void put32be(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}
static inline uint32_t get32be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
static inline void encodeRead(uint8_t out[4], uint32_t reg) { put32be(out, reg); }
static inline void encodeWrite(uint8_t out[8], uint32_t reg, uint32_t v) { put32be(out, reg); put32be(out + 4, v); }

// 由调用方提供；返回 false = NACK/超时。
struct Bus {
    void *ctx;
    bool (*read)(void *ctx, uint32_t reg, uint32_t *v);
    bool (*write)(void *ctx, uint32_t reg, uint32_t v);
    void (*sleepMs)(void *ctx, uint32_t ms);
    uint64_t (*nowUs)(void *ctx);
    void (*reset)(void *ctx);
};

// Defined in Driver.h.
inline bool boostHeld(const Bus &b);
inline bool eq(const Bus &b, unsigned reg, unsigned expected);
inline bool alive(uint32_t state);
inline bool setField(const Bus &b, uint32_t reg, uint32_t mask, uint32_t val);
inline bool triggersOff(const Bus &b);

// ---- 第一阶段：只读探测 ----
struct ProbeResult {
    enum Status : uint8_t { NoResponse, WrongChip, ReadFailed, Ok } status = NoResponse;
    uint32_t devId = 0, revId = 0, otpId = 0, pwr = 0, boostPeak = 0, volume = 0, dieTemp = 0;
    uint32_t irq[3] = {0, 0, 0};
    uint32_t dsp = 0;
    uint8_t attempts = 0;
    bool amplifierOn() const { return pwr & 1; }
};
static inline bool readAllowed(uint32_t reg) {
    switch (reg) {
        case kDevId: case kRevId: case kOtpId: case kPwrCtl1: case kBoostVoltage: case kBoostCtl: case kBoostPeak:
        case kDieTemp: case kVolume: case kIrqA: case kIrqB: case kIrqC: case kDspStatus: return true;
        default: return false;
    }
}
// 芯片休眠时首个事务会 NACK 并把它唤醒，因此 ID 允许有限重试；ID 不对立即停止，不再碰该地址。
static inline ProbeResult probe(const Bus &b) {
    ProbeResult r;
    bool got = false;
    while (r.attempts < 5 && !got) {
        r.attempts++;
        got = b.read(b.ctx, kDevId, &r.devId);
        if (!got) b.sleepMs(b.ctx, 2);
    }
    if (!got) return r;
    if (r.devId != kIdL25A) { r.status = ProbeResult::WrongChip; return r; }
    // Keep probe order, avoiding an array of stack addresses per call.
    static constexpr struct { uint32_t reg,offset; } list[] = {
        {kRevId, __builtin_offsetof(ProbeResult, revId)},
        {kOtpId, __builtin_offsetof(ProbeResult, otpId)},
        {kPwrCtl1, __builtin_offsetof(ProbeResult, pwr)},
        {kBoostPeak, __builtin_offsetof(ProbeResult, boostPeak)},
        {kVolume, __builtin_offsetof(ProbeResult, volume)},
        {kDieTemp, __builtin_offsetof(ProbeResult, dieTemp)},
        {kIrqA, __builtin_offsetof(ProbeResult, irq[0])},
        {kIrqB, __builtin_offsetof(ProbeResult, irq[1])},
        {kIrqC, __builtin_offsetof(ProbeResult, irq[2])},
        {kDspStatus, __builtin_offsetof(ProbeResult, dsp)},
    };
    for (const auto &e : list) {
        uint32_t value=0;
        if (!b.read(b.ctx,e.reg,&value)) { r.status=ProbeResult::ReadFailed; return r; }
        __builtin_memcpy(reinterpret_cast<unsigned char *>(&r)+e.offset,&value,sizeof value);
    }
    r.status = ProbeResult::Ok;
    return r;
}

// ---- 保护 ----
constexpr uint32_t kF0Min = 0x27C000, kF0Max = 0x2CC000;       // Q14 Hz：159-179
constexpr uint32_t kRedcMin = 0x49C20, kRedcMax = 0x63FBA;
constexpr uint32_t kBoostPeakMaxMa = 3500;
constexpr uint32_t kHardMaxMs = 100;                            // 单次上限，配置无法突破
constexpr uint32_t kHardMinAttenEighthDb = 6 * 8;               // 至少衰减 6 dB，配置无法突破
constexpr uint32_t kMaxAttenEighthDb = 816;
constexpr uint32_t kDutyWindowMs = 1000;

struct Limits {
    uint32_t maxMs = 30;
    uint32_t minAttenEighthDb = 12 * 8;
    uint32_t minGapMs = 150;
    uint32_t dutyMs = 100;       // 任意 1 s 窗内最多出力时间
    // 收紧到硬上限以内；只会更保守。
    void clamp() {
        if (maxMs > kHardMaxMs) maxMs = kHardMaxMs;
        if (minAttenEighthDb < kHardMinAttenEighthDb) minAttenEighthDb = kHardMinAttenEighthDb;
        if (minAttenEighthDb > kMaxAttenEighthDb) minAttenEighthDb = kMaxAttenEighthDb;
        if (minGapMs < 50) minGapMs = 50;
        if (dutyMs > 200) dutyMs = 200;
    }
};
static inline uint32_t boostPeakMa(uint32_t reg) {              // 原厂：code = (mA-1600)/50 + 0x10
    const uint32_t c = reg & 0x7F;
    return c <= 0x10 ? 1600 : 1600 + (c - 0x10) * 50;
}
static inline uint32_t volumeField(uint32_t attenEighthDb) { return ((0u - attenEighthDb) & 0x7FF) << 3; }
static inline uint32_t volumeAtten(uint32_t reg) {              // 正增益返回 0（视为违规）
    const uint32_t f = (reg >> 3) & 0x7FF;
    return f & 0x400 ? 0x800 - f : 0;
}

struct Calibration {
    uint32_t f0 = 0, redc = 0;        // 每台机器的标定值；由独立标定单元提供
    uint32_t stopReg = 0;             // 固件 ENDPLAYBACK 寄存器，须由 wmfw 符号表解析
    bool firmwareRunning = false;     // cs40l25a 固件已加载并自检
};

enum class Deny : uint8_t {
    None, NotArmed, NotProbed, NoFirmware, NoStopPath, F0OutOfRange, RedcOutOfRange, BoostTooHigh,
    BadDuration, TooSoon, DutyExceeded, ClockWentBack, BusError, Mismatch, Amplitude, Deadline, Locked,
};

// Defined alongside Driver.h's boost and trigger tables in Boot.cpp.
struct SteadyField { uint32_t reg,mask,val; };
extern const SteadyField steadyFields[14];

class Player {
    struct Pulse { uint64_t end; uint32_t ms; };
    // 50 ms hard minimum gap, so a 1 s window cannot evict a live entry.
    Pulse history[21]={};
    unsigned next=0;
    uint64_t last=0;
    Limits limits_;
    bool ready=false,locked=false;
    bool ack(const Bus &b,uint32_t reg,uint32_t val,uint32_t want,uint64_t start,uint32_t budget){
        if(!writeAllowed(reg,val) || !b.write(b.ctx,reg,val)) return false;
        for(unsigned i=0;i<10;++i){
            uint32_t v=0;
            if(b.nowUs(b.ctx)-start>=budget || !b.read(b.ctx,reg,&v)) return false;
            if(v==want) return true;
            if(b.nowUs(b.ctx)-start+1000>=budget) return false;
            b.sleepMs(b.ctx,1);
        }
        return false;
    }
public:
    uint8_t failStep=0, steadyStep=0;
    uint32_t steadyVal=0;
    void (*beforeHalt)(void *,const Player &)=nullptr;
    explicit Player(Limits l=Limits()):limits_(l){limits_.clamp();}
    bool armed() const {return ready;}
    const Limits &limits() const {return limits_;}
    Deny arm(const ProbeResult &p,const Calibration &c){
        ready=false;
        if(locked) return Deny::Locked;
        if(p.status!=ProbeResult::Ok || p.devId!=kIdL25A) return Deny::NotProbed;
        if(!c.firmwareRunning || p.dsp) return Deny::NoFirmware;
        if(c.stopReg!=Stop) return Deny::NoStopPath;
        if(c.f0<kF0Min || c.f0>kF0Max) return Deny::F0OutOfRange;
        if(c.redc<kRedcMin || c.redc>kRedcMax) return Deny::RedcOutOfRange;
        if((p.boostPeak&127)<16 || boostPeakMa(p.boostPeak)>kBoostPeakMaxMa) return Deny::BoostTooHigh;
        ready=true;
        return Deny::None;
    }
    Deny check(uint32_t ms,uint64_t now) const {
        if(!ready) return Deny::NotArmed;
        if(ms<3 || ms>limits_.maxMs) return Deny::BadDuration;
        if(now<last || now>UINT64_MAX-1000000) return Deny::ClockWentBack;
        if(last && now-last<uint64_t(limits_.minGapMs)*1000) return Deny::TooSoon;
        unsigned on=ms;
        for(auto &h:history) if(now-h.end<1000000) on+=h.ms;
        return on>limits_.dutyMs ? Deny::DutyExceeded : Deny::None;
    }
    bool writeAllowed(uint32_t reg,uint32_t v) const {
        if(!ready) return false;
        if(reg==kVolume) return volumeAtten(v)>=limits_.minAttenEighthDb && volumeAtten(v)<=kMaxAttenEighthDb;
        return (reg==Stop && v==1) || (reg==kMboxIndex && v==0) || (reg==kMboxPower && v==2);
    }
    // Only after positive chip identity and a verified image. Never on mode 0/1.
    Deny halt(const Bus &b,Deny d){
        if(beforeHalt) beforeHalt(b.ctx,*this);
        ready=false; locked=true;
        // Orderly first, then the reset line whatever the bus said.
        b.write(b.ctx,Stop,1);
        setField(b,kVolume,0x7ffu<<3,volumeField(kMaxAttenEighthDb));
        b.write(b.ctx,kPwrCtl2,kDriveOff);
        setField(b,kPwrCtl1,1,0);
        b.reset(b.ctx);
        return d;
    }
    // Reset leaves the device disarmed. Caller must reload, probe and arm;
    // retain pulse history so recovery cannot bypass thermal limits.
    bool resetFault(const Bus &b){
        if(!locked || !b.reset) return false;
        b.reset(b.ctx);
        ready=false;
        locked=false;
        return true;
    }
    // Nothing may have moved since bring-up: no hardware error, vendor limits in place, triggers off.
    Deny steadyResult(const Bus &source) {
        for(unsigned i=0;i<14;++i){
            const auto &f=steadyFields[i];
            steadyStep=uint8_t(i+1);
            if(!source.read(source.ctx,f.reg,&steadyVal)){
                steadyVal=0;
                return Deny::BusError;
            }
            if(i==13 ? !alive(steadyVal) : (steadyVal&f.mask)!=f.val)
                return i<2?Deny::Locked:Deny::Mismatch;
        }
        steadyStep=0;
        steadyVal=0;
        return Deny::None;
    }
    bool steady(const Bus &b){return steadyResult(b)==Deny::None;}
    Deny play(const Bus &b,uint32_t ms,uint32_t att){
        if(!ready) return Deny::NotArmed;
        auto fail=[&](uint8_t step,Deny why){
            failStep=step; // halt permanently disarms this player
            return halt(b,why);
        };
        uint64_t now=b.nowUs(b.ctx);
        Deny d=check(ms,now);
        if(d!=Deny::None) return d==Deny::ClockWentBack ? fail(14,d) : d;
        if(att<limits_.minAttenEighthDb || att>kMaxAttenEighthDb) return Deny::Amplitude;
        uint32_t v=0;
        if(!ack(b,kMboxPower,2,0,now,15000)) return fail(1,Deny::BusError);
        d=steadyResult(b);
        if(d!=Deny::None) return fail(2,d);
        if(!b.read(b.ctx,kVolume,&v)) return fail(3,Deny::BusError);
        uint32_t want=(v&~(0x7ffu<<3))|volumeField(att);
        if(!writeAllowed(kVolume,want) || !b.write(b.ctx,kVolume,want)) return fail(4,Deny::BusError);
        if(!b.read(b.ctx,kVolume,&v)) return fail(5,Deny::BusError);
        if(volumeAtten(v)!=att) return fail(6,Deny::Mismatch);
        uint64_t start=b.nowUs(b.ctx);
        if(start<now || start>UINT64_MAX-1000000) return fail(7,Deny::ClockWentBack);
        // Index 0, not a duration. Include ACK latency and reserve 2 ms for STOP.
        unsigned budget=ms*1000;
        if(!ack(b,kMboxIndex,0,0xffffffff,start,budget)) return fail(8,Deny::BusError);
        uint64_t used=b.nowUs(b.ctx)-start;
        if(used>=budget) return fail(9,Deny::Deadline);
        if(used+2000<budget) b.sleepMs(b.ctx,unsigned((budget-used-2000)/1000));
        if(!b.write(b.ctx,Stop,1)) return fail(10,Deny::BusError);
        last=b.nowUs(b.ctx);
        if(last-start>budget) return fail(11,Deny::Deadline);
        // The firmware clears the request (seen within 10 ms on this phone). Silence comes first.
        if(!setField(b,kVolume,0x7ffu<<3,volumeField(kMaxAttenEighthDb))) return fail(12,Deny::Mismatch);
        for(unsigned i=0;;++i){
            if(!b.read(b.ctx,Stop,&v) || (v && i==20)) return fail(13,Deny::NoStopPath);
            if(!v) break;
            b.sleepMs(b.ctx,1);
        }
        history[next]={last,ms};
        next=(next+1)%21;
        return Deny::None;
    }
};
}}
