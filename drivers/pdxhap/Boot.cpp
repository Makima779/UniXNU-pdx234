// Compiled policy, no writable sysctl. Never reset/reconfigure SE11 or unvote.
#include <IOKit/IOLib.h>
#include <IOKit/IODeviceMemory.h>
#include <kern/clock.h>
#include <kern/thread.h>
#include <sys/errno.h>
#include <sys/sysctl.h>
extern "C" {
#include "../pdxaudio/GeniI2c.h"
#include "../pdxaudio/TouchBoard.h"
bool sm8550_gcc_update32(volatile uint32_t *,uint32_t,uint32_t);
}
#ifndef PDX_HAP_FW_ONLY
#define PDX_HAP_FW_ONLY 0
#endif
#if defined(PDX_HAP_MODE) && PDX_HAP_MODE==3
#define PDX_HAP_MAY_DRIVE 1
#endif
#include "Driver.h"
// Keep the original read order and masks. The last read uses alive().
namespace pdx { namespace haptics {
static_assert(sizeof(kBoost)/sizeof(kBoost[0])==6,"steady boost count");
constexpr SteadyField boostCheck(RegField f){return {f.reg,f.mask,f.val};}
const SteadyField steadyFields[14]={
    {kIrqA,kHwErr,0},{kIrq2A,kHwErr,0},{kPwrCtl2,~0u,kDriveRun},
    boostCheck(kBoost[0]),boostCheck(kBoost[1]),boostCheck(kBoost[2]),
    boostCheck(kBoost[3]),boostCheck(kBoost[4]),boostCheck(kBoost[5]),
    {GpioEnable,~0u,0},{ButtonDetect,~0u,0},{A2hEnable,~0u,0},
    {kDspStatus,~0u,0},{State,0,0}
};
} }
#ifndef PDX_HAP_IOS_BRIDGE
#define PDX_HAP_IOS_BRIDGE 0
#endif
#if PDX_HAP_IOS_BRIDGE
#include "ioa2/NativeIOA2Audio.h"
#include "IosSink.h"
#include <kern/sched_prim.h>
static IosSink ios;
static unsigned stops,pulses,lastReason,envelopes;
// A single worker owns the bus, STOP acknowledgement and all duty history.
extern "C" uint64_t pdx_cam_battery(void);
extern "C" volatile int32_t native_battery_stats[16],pdx_battery_fake;
static unsigned hold,duplicates,limited,dropped;
static uint64_t lastInput,inputTime;
static uint64_t inputUs(){
    uint64_t ns;
    absolutetime_to_nanoseconds(mach_absolute_time(),&ns);
    return ns/1000;
}
// No stale cached sample, simulated percentage or disconnected power channel.
static unsigned powerGate(uint64_t now,bool cooling){
    const uint64_t sample=pdx_cam_battery();
    const int mv=uint16_t(sample),temp=int16_t(sample>>16);
    const int pct=native_battery_stats[1];
    if(!sample || native_battery_stats[0]!=4 || pdx_battery_fake>=0 ||
       uint32_t(now/1000)-uint32_t(sample>>32)>35000 ||
       pct<0 || pct>100 || mv>4700 || temp<500)return 1;
    if(temp>=4300 || pct<=15 || mv<3500)return 3;
    if(temp>=(cooling?3900:4100))return 2;
    if(mv<3600 || pct<20)return 1;
    return 0;
}
struct BurstBudget{
    uint64_t end[12]={};
    unsigned next=0;
    bool allow(uint64_t now)const{
        return !end[next] || (now>=end[next] && now-end[next]>=10000000);
    }
    void record(uint64_t now){end[next]=now;next=(next+1)%12;}
};
static unsigned phase,hw,checks,low,denied,elapsed;
static unsigned irqRecovered,irqFailed;
static unsigned pathCounts[16],submitted;
extern "C" void pdx_hap_path(unsigned i,unsigned v){
    if(i<12)__atomic_fetch_add(&pathCounts[i],v,__ATOMIC_RELAXED);
    else if(i<16)__atomic_store_n(&pathCounts[i],v,__ATOMIC_RELAXED);
}
static unsigned pf[5];
static char irqFailure[256];
// Longest successful IRQ poll span per register. One writer, one atomic word.
static unsigned irqSpan[2];
static void publish(unsigned &field,unsigned v){__atomic_store_n(&field,v,__ATOMIC_RELEASE);}
static unsigned snap(const unsigned &field){return __atomic_load_n(&field,__ATOMIC_ACQUIRE);}
// The legacy command cannot arm, replay or clear the latch.
extern "C" int pdx_hap_once(void){return 0;}
static int sinkStart(void *){return 0;}
static void sinkOpen(void *){ios.route(true);}
static void sinkStop(void *){ios.route(false);__atomic_fetch_add(&stops,1u,__ATOMIC_RELAXED);}
static void sinkSample(void *,uint8_t a){
    if(a) __atomic_fetch_add(&envelopes,1u,__ATOMIC_RELAXED);
    if(!a || a>127)return;
    const uint64_t t=inputUs();
    const uint64_t prev=__atomic_exchange_n(&lastInput,t,__ATOMIC_ACQ_REL);
    if(prev && (t<=prev || t-prev<150000)){
        __atomic_fetch_add(&duplicates,1u,__ATOMIC_RELAXED);
        return;
    }
    if(snap(phase)!=7 || (snap(ios.state)&127))return;
    __atomic_store_n(&inputTime,t,__ATOMIC_RELEASE);
    if(ios.submit(1))__atomic_fetch_add(&submitted,1u,__ATOMIC_RELAXED);
}
static int publishActuator(){
    const NativeIOA2ActuatorOps ops={nullptr,sinkStart,sinkOpen,sinkSample,sinkStop};
    return native_ioa2_audio_publish_actuator_ops(&ops,true,"Sony");
}
#endif
#ifndef PDX_HAP_MODE
#define PDX_HAP_MODE 0
#endif
#ifndef PDX_HAP_ID_ONLY
#define PDX_HAP_ID_ONLY 0
#endif
#if PDX_HAP_ID_ONLY && (PDX_HAP_MODE!=1 || PDX_HAP_IOS_BRIDGE)
#error "ID only means mode 1: no chip writes, no firmware, no iOS bridge"
#endif
#if PDX_HAP_FW_ONLY && (PDX_HAP_MODE!=2 || PDX_HAP_IOS_BRIDGE)
#error "firmware only means mode 2 without the iOS bridge"
#endif
namespace {
using namespace pdx::haptics;
static char statusText[800]="mode=0 off";
#if PDX_HAP_MODE >= 2
#include "Pinned.inc"
#endif
#if PDX_HAP_MODE
struct Window {
    IOMemoryMap *map=nullptr;
    volatile uint32_t *p=nullptr;
    bool open(uint64_t pa,uint32_t n){
        IODeviceMemory *m=IODeviceMemory::withRange(pa,n);
        if(!m) return false;
        map=m->map(kIOMapAnywhere|kIOMapInhibitCache);
        m->release();
        if(!map) return false;
        p=reinterpret_cast<volatile uint32_t *>(map->getVirtualAddress());
        return p!=nullptr;
    }
    ~Window(){if(map) map->release();}
};
struct Engine {
    Window pins,vote,wrap,rcg,se;
    GeniI2c g={};
    unsigned resets=0;
    unsigned step=0,pin[6]={},clk[7]={},eng[4]={}; // setup() samples, reads only
    static bool stopped(unsigned v){return (v>>31)&&!(v&2);} // see pdxaudio setupClocks()
    const char *sample(char *out,unsigned size){
        snprintf(out,size,"step=%u pin=%x/%x/%x/%x io66=%x clk=%x/%x/%x/%x/%x/%x polls=%u se=%x/%x/%x lvl=%x",step,
            pin[0],pin[1],pin[2],pin[4],pin[3],clk[0],clk[1],clk[2],clk[3],clk[4],clk[5],clk[6],
            eng[0],eng[1],eng[2],eng[3]);
        return out;
    }
    static uint32_t rd(void *ctx,uint32_t reg){return static_cast<Engine *>(ctx)->se.p[reg/4];}
    static void wr(void *ctx,uint32_t reg,uint32_t v){
        static_cast<Engine *>(ctx)->se.p[reg/4]=v;
        __asm__ volatile("dsb sy" ::: "memory");
    }
    bool setup(){
        // Only claim pre-muxed SDA/SCL. GPIO66 must already be an output; load() releases it.
        if(!pins.open(0x0f140000,0x4000) || !vote.open(0x152000,0x1000) ||
           !wrap.open(0x123000,0x1000) || !rcg.open(0x11e000,0x1000) ||
           !se.open(0x888000,0x4000)) return false;
        step=1;
        pin[0]=pins.p[0]; pin[1]=pins.p[1024]; pin[2]=pins.p[2048]; pin[3]=pins.p[2049];
        pin[4]=pins.p[3072]; // GPIO67, unused by the I2C wiring
        const bool wired=(pin[0]&0x3c)==4 && (pin[1]&0x3c)==4 &&
                         (pin[2]&0x23c)==0x200 && (PDX_HAP_ID_ONLY || PDX_HAP_MODE>=2 || (pin[3]&2));
        // C49 shared GCC lock, clear mask ZERO. Wrap2+SE2, no SE3 changes.
        constexpr unsigned mask=0x0f|(1u<<6);
        if(!sm8550_gcc_update32(vote.p+4,0,mask) || (vote.p[4]&mask)!=mask) return false;
        step=2;
        bool ready=false;
        for(unsigned i=0;i<2000 && !ready;i++){
            const unsigned v[]={vote.p[4],wrap.p[0x3cc/4],wrap.p[0x3d0/4],wrap.p[0x3d4/4],wrap.p[1],rcg.p[0x274/4]};
            ready=true;
            for(unsigned n=0;n<6;n++){
                clk[n]=v[n];
                if(n && stopped(v[n])) ready=false;
            }
            clk[6]=i;
            if(!ready) IODelay(10);
        }
        if(!ready) return false; // never touch an engine without running clocks
        step=3;
        eng[0]=rd(this,GENI_FW_REVISION); eng[1]=rd(this,GENI_CLK_CFG); eng[2]=rd(this,GENI_SCL_COUNTERS);
        unsigned level=0xff;
        for(unsigned l=0;l<TB_DFS_LEVELS && level==0xff;l++){
            const unsigned b=0x280/4;
            if(tb_dfs_level_hz(rcg.p[b+TB_RCG_PERF_CFG(l)/4],rcg.p[b+TB_RCG_PERF_M(l)/4],
                rcg.p[b+TB_RCG_PERF_N(l)/4])==19200000ULL) level=l;
        }
        eng[3]=level;
        // The pads and the released reset line are the boot loader's to set.
        if(!wired) return false;
        step=4;
        if(rd(this,0x40)&1) return false;
        if(((eng[0]>>8)&0xff)!=GENI_PROTO_I2C) return false;
        step=5;
        if(!(eng[1]&1) || !eng[2]){
            // Same 400 kHz setup as pdxaudio setupBus(), private to SE2.
            if(level==0xff) return false;
            wr(this,0x28,rd(this,0x28)|0x7f);
            wr(this,0xe30,rd(this,0xe30)|0xf);
            wr(this,0x24,0x7f);
            wr(this,0x20,1);
            wr(this,0xe18,0);
            wr(this,0x7c,level);
            wr(this,GENI_CLK_CFG,2u<<4|1u);
            wr(this,GENI_SCL_COUNTERS,5u<<20|11u<<10|22u);
        }
        step=6;
        GeniIo io={rd,wr,this};
        uint32_t cfg=0;
        return !geni_i2c_prepare(&g,&io,kI2cAddress,&cfg);
    }
#if PDX_HAP_ID_ONLY || PDX_HAP_MODE >= 2
    unsigned io[3]={},nack=0;
    void line(unsigned v){
        pins.p[2049]=v;
        __asm__ volatile("dsb sy" ::: "memory");
    }
#endif
#if PDX_HAP_MODE >= 2
    unsigned writes=0,refused=0;
    unsigned *stage=nullptr;
    bool irqWatch=false;
    unsigned beforePoll=0;
#if PDX_HAP_MODE==3 && PDX_HAP_IOS_BRIDGE
    unsigned rxUs=0, pollGap=0, lastPollUs=0, gapPhase=0, moved=0;
#endif
    unsigned *monitorTick=nullptr;
    unsigned edgeCount=0,edgeOk=0,edgeReg=0,edgeTick=0,edgeUs=0,edgePhase=0,edgeIrq=0,edgeFifo=0;
    // The address and RX commands have already been submitted. Accept only
    // an unambiguous single 4-byte completion. Never initiate, extend or replay I/O.
    bool finishMonitorRead(uint32_t reg,uint32_t *out,uint64_t start){
        ++edgeCount;
        edgeReg=reg; edgeTick=monitorTick?*monitorTick:0; edgeUs=unsigned(us(this)-start);
        edgePhase=g.phase;
        edgeIrq=rd(this,GENI_M_IRQ_STATUS);
        edgeFifo=rd(this,GENI_RX_FIFO_STATUS);
        const unsigned done=GENI_M_CMD_DONE|GENI_M_RX_LAST;
        const unsigned allowed=done|(1u<<7)|GENI_M_RX_WATERMARK;
        const unsigned last=(edgeFifo>>28)&7;
        if(g.phase!=GeniReadDone || !g.reading || g.rx_buffer || g.rx_length!=4 ||
           (edgeIrq&done)!=done || (edgeIrq&~allowed) ||
           GENI_RX_FIFO_WORDS(edgeFifo)!=1 || (last!=0 && last!=4))return false;
        // Acknowledge precisely the sampled IRQ. Keep the GENI FIFO and
        // completion checks, including a second FIFO presence check.
        wr(this,GENI_M_IRQ_CLEAR,edgeIrq);
        if(geni_i2c_event(&g,edgeIrq)!=GeniDone)return false;
        *out=__builtin_bswap32(g.rx);
        ++edgeOk;
        return true;
    }
    unsigned retries=0,firstStatus=0,firstError=0;
    Guard guard;
    // Any outcome short of an armed player puts the part back in reset.
    Deny load(BootReport &f,Calibration c,Player *live=nullptr){
        io[0]=pins.p[2049];
        line(2);
        IOSleep(10);
        io[1]=pins.p[2049];
        Bus b={this,read,write,sleep,us,reset};
        const Blob files[]={{image,sizeof image},{waves,sizeof waves},{audio,sizeof audio}};
        stage=&f.at; monitorTick=&f.ticks;
        Deny d=run(PDX_HAP_MODE,b,files,c,f,live);
        stage=nullptr; monitorTick=nullptr;
        if(d!=Deny::None || !live){
            line(0);
            IODelay(10);
        }
        io[2]=pins.p[2049];
        nack=d==Deny::None ? 0 : g.error_status;
        return d;
    }
#endif
#if PDX_HAP_ID_ONLY
    // Release GPIO66, read DEVID exactly once, put the line back as found (low).
    bool readOnce(uint32_t *id){
        io[0]=pins.p[2049];
        line(2);
        IOSleep(10); // the part needs at least 2 ms
        io[1]=pins.p[2049];
        bool ok=read(this,kDevId,id);
        nack=ok?0:g.error_status;
        line(io[0]&2);
        IODelay(10);
        io[2]=pins.p[2049];
        return ok;
    }
#endif
    static uint64_t us(void *){
        uint64_t ns=0;
        absolutetime_to_nanoseconds(mach_absolute_time(),&ns);
        return ns/1000;
    }
    static void sleep(void *,uint32_t ms){IOSleep(ms);}
#if PDX_HAP_MODE >= 2
    static void reset(void *ctx){
        auto &e=*static_cast<Engine *>(ctx);
        e.pins.p[2049]=0;
        __asm__ volatile("dsb sy" ::: "memory");
        e.resets++;
    }
#endif
    bool transfer(uint32_t reg,uint32_t *out,uint32_t value){
        uint8_t buf[8];
#if PDX_HAP_MODE >= 2
        encodeWrite(buf,reg,value);
        if(out ? geni_i2c_start_read_bytes(&g,buf,4,4) : geni_i2c_start_write_bytes(&g,buf,8)) return false;
#else
        (void)value;
        encodeRead(buf,reg);
        if(!out || geni_i2c_start_read_bytes(&g,buf,4,4)) return false;
#endif
        for(unsigned step=0;step<3;step++){
#if PDX_HAP_MODE==3 && PDX_HAP_IOS_BRIDGE
            const bool trace=irqWatch && !step;
            uint64_t cpu=0;
            if(trace){
                rxUs=pollGap=lastPollUs=gapPhase=moved=0;
#ifdef __aarch64__
                __asm__ volatile("mrs %0, mpidr_el1" : "=r"(cpu));
#endif
            }
#endif
            uint64_t start=us(this);
#if PDX_HAP_MODE==3 && PDX_HAP_IOS_BRIDGE
            const unsigned budget=step?500:2500;
#else
            const unsigned budget=500;
#endif
            do {
#if PDX_HAP_MODE==3
                if(irqWatch && !step)beforePoll=g.phase;
#endif
                int r=geni_i2c_poll(&g);
#if PDX_HAP_MODE==3 && PDX_HAP_IOS_BRIDGE
                if(trace){
                    const unsigned t=unsigned(us(this)-start);
                    if(t-lastPollUs>pollGap){pollGap=t-lastPollUs;gapPhase=beforePoll;}
                    lastPollUs=t;
                    if(beforePoll!=GeniReadDone && g.phase==GeniReadDone)rxUs=t;
#ifdef __aarch64__
                    uint64_t here;
                    __asm__ volatile("mrs %0, mpidr_el1" : "=r"(here));
                    moved|=here!=cpu;
#else
                    (void)cpu;
#endif
                }
#endif
                if(r==GeniFailed) return false;
                if(r==GeniDone){
                    if(step) return false;
                    if(out) *out=__builtin_bswap32(g.rx);
                    return true;
                }
#if PDX_HAP_MODE==3 && PDX_HAP_IOS_BRIDGE
                // With zero CPU idle latency, IODelay can block on a timer.
                // Leave IRQs and preemption on throughout normal transfers.
                if(!step){
                    const uint64_t pause=mach_absolute_time();
                    uint64_t ns;
                    do {
                        absolutetime_to_nanoseconds(mach_absolute_time()-pause,&ns);
                    } while(ns<2000);
                }else
#endif
                IODelay(2);
            }while(us(this)-start<budget);
#if PDX_HAP_MODE==3 && PDX_HAP_IOS_BRIDGE
            if(!step){
                const int late=geni_i2c_poll(&g);
                if(late==GeniFailed) return false;
                if(late==GeniDone){
                    if(out) *out=__builtin_bswap32(g.rx);
                    return true;
                }
            }
#endif
#if PDX_HAP_FW_ONLY
            // Preemption can span the deadline after the previous pending poll.
            if(!step && !out && stage && *stage==8){
                int late=geni_i2c_poll(&g);
                if(late!=GeniPending) return late==GeniDone;
            }
#endif
#if PDX_HAP_MODE >= 2
            if(!step && out && (
#if PDX_HAP_MODE==3
               (irqWatch && !stage && !monitorTick && (reg==0x10010 || reg==0x10810)) ||
#endif
               (stage && *stage==14 && monitorTick && *monitorTick<200 &&
                (reg==kPwrCtl2 || reg==kPwrCtl1)))){
                if(finishMonitorRead(reg,out,start))return true;
                if(g.phase==GeniIdle)return false; // completed with a FIFO error
            }
#endif
            if(geni_i2c_timeout(&g)!=GeniPending) break;
        }
        return false;
    }
    static bool read(void *ctx,uint32_t reg,uint32_t *out){
        return static_cast<Engine *>(ctx)->transfer(reg,out,0);
    }
#if PDX_HAP_MODE >= 2
#if PDX_HAP_FW_ONLY
    // Only the CRC-checked DSP memory sink. One replay budget for all three blobs.
    bool retryWord(uint32_t reg,uint32_t value){
        if(!stage || *stage!=8 || retries || g.phase!=GeniIdle) return false;
        const unsigned status=g.error_status;
        const unsigned nackBit=1u<<10; // GENI GP_IRQ1
        const bool nackDone=g.error==GeniErrBus &&
            (status & ~(GENI_M_CMD_FAILURE|GENI_M_TX_WATERMARK))==(GENI_M_CMD_DONE|nackBit);
        if(!nackDone && !(g.error==GeniErrState && status==GENI_M_CMD_DONE)) return false;
        IODelay(100);
        if((rd(this,0x40)&1) || rd(this,GENI_M_IRQ_STATUS) ||
           (rd(this,GENI_TX_FIFO_STATUS)&0xffffff) || (rd(this,GENI_RX_FIFO_STATUS)&0xffffff)) return false;
        firstStatus=status;
        firstError=g.error;
        ++retries;
        ++writes;
        return transfer(reg,nullptr,value);
    }
#endif
    static bool write(void *ctx,uint32_t reg,uint32_t value){
        auto &e=*static_cast<Engine *>(ctx);
        if(!e.guard.allow(reg,value)){ e.refused++; return false; }
        e.writes++;
        if(e.transfer(reg,nullptr,value)) return true;
#if PDX_HAP_FW_ONLY
        return e.retryWord(reg,value);
#else
        return false;
#endif
    }
#endif
};
#endif
}
// A single producer publishes immutable text after the last bus access.
static unsigned finished;
static int hapStatus SYSCTL_HANDLER_ARGS {
#pragma unused(oidp,arg1,arg2)
    if(req->newptr) return EPERM;
    const char *msg=__atomic_load_n(&finished,__ATOMIC_ACQUIRE)?statusText:
                    (PDX_HAP_MODE?"pending":"mode=0 off");
#if PDX_HAP_IOS_BRIDGE
    // Read-only aggregate telemetry. Never expose samples, tickets or addresses.
    char snapshot[1400];
    auto *st=native_ioa2_audio_state();
    const unsigned completed=snap(pulses),reason=snap(lastReason);
    // At most 16 ten-digit counters plus 15 separators and NUL.
    char path[16*11];
    unsigned used=0;
    for(unsigned i=0;i<16;++i)
        used+=snprintf(path+used,sizeof(path)-used,
                       i==0?"%u":(i==12 || i==13)?"/%x":"/%u",snap(pathCounts[i]));
    snprintf(snapshot,sizeof(snapshot),"%s ready_io=%u starts=%u stops=%u env=%u peak=%u plays=%u reason=%u failStep=%u phase=%u hw=%x checks=%u low=%u denied=%u elapsed=%u samples=%u pulses=%u recovered=%u sent=%u path=%s ispan=%u/%u resident=1 hold=%u dup=%u limit=%u drop=%u %s pf=%u/%x/%u/%x/%u",
        msg,__atomic_load_n(&ios.physical,__ATOMIC_ACQUIRE),
        __atomic_load_n(&st->actuator_starts,__ATOMIC_RELAXED),
        __atomic_load_n(&stops,__ATOMIC_RELAXED),
        __atomic_load_n(&st->actuator_envelopes,__ATOMIC_RELAXED),
        __atomic_load_n(&st->actuator_peak,__ATOMIC_RELAXED),
        completed,
        reason&255u,reason>>8,snap(phase),snap(hw),snap(checks),snap(low),snap(denied),snap(elapsed),snap(envelopes),completed,snap(irqRecovered),snap(submitted),
        path,snap(irqSpan[0]),snap(irqSpan[1]),snap(hold),snap(duplicates),snap(limited),snap(dropped),snap(irqFailed)?irqFailure:"",
        snap(pf[0]),snap(pf[1]),snap(pf[2]),snap(pf[3]),snap(pf[4]));
    msg=snapshot;
#endif
    return SYSCTL_OUT(req,msg,strlen(msg)+1);
}
SYSCTL_PROC(_kern,OID_AUTO,pdx_hap,CTLTYPE_STRING|CTLFLAG_RD|CTLFLAG_LOCKED,
            nullptr,0,hapStatus,"A","PDX CS40L25A boot diagnostics");
#if PDX_HAP_MODE >= 2
static void report(const char *tag,bool bus,Deny d,const BootReport &f,Engine &e){
    char raw[224];
    snprintf(statusText,sizeof(statusText),"%s=1 bus=%u rc=%u at=%u id=%x rev=%x otp=%x/%u irq=%x/%x/%x short=%x err=%x/%x boost=%x/%x comp=%x ctrl=%x "
        "loaded=%u trig=%x/%x/%x vol=%x state=%x/%x heart=%x/%x stop=%x ack=%u/%x wake=%u ticks=%u on=%x glob=%u pwr=%x/%x dsp=%x/%x "
        "waves=%x/%x "
#if PDX_HAP_IOS_BRIDGE
        "bootpulse=%u"
#else
        "pulses=%u"
#endif
        " wr=%u ref=%u live=%u line=%x/%x/%x reset=%u nack=%x retry=%u first=%u/%x last=%u timeout=%u edge=%u/%u er=%x et=%u eus=%u eph=%u eirq=%x efifo=%x %s",tag,
        unsigned(bus),unsigned(d),f.at,f.p.devId,f.p.revId,f.p.otpId,f.otpWait,f.p.irq[0],f.p.irq[1],f.p.irq[2],f.shortA,f.errA,f.errB,
        f.p.boostPeak,f.boost,f.comp,f.ctrl,f.r.loaded,f.trig[0],f.trig[1],f.trig[2],f.vol,f.state2,f.state3,f.r.heart,f.heart2,
        f.r.stop,f.stopMs,f.stopVal,f.wake,f.ticks,f.on,f.glob,f.p.pwr,f.pwr2,f.p.dsp,f.dsp,f.waves,f.waves2,f.r.triggered,
        e.writes,e.refused,unsigned(e.guard.live),e.io[0],e.io[1],e.io[2],e.resets,e.nack,e.retries,e.firstError,e.firstStatus,unsigned(e.g.error),unsigned(e.g.timeouts),
        e.edgeCount,e.edgeOk,e.edgeReg,e.edgeTick,e.edgeUs,e.edgePhase,e.edgeIrq,e.edgeFifo,e.sample(raw,sizeof(raw)));
    __atomic_store_n(&finished,1u,__ATOMIC_RELEASE);
}
#endif
#if PDX_HAP_MODE
static void __attribute__((unused)) probeHap(){
    Engine engine;
#if PDX_HAP_ID_ONLY
    uint32_t id=0;
    char raw[224];
    const bool bus=engine.setup(),ok=bus && engine.readOnce(&id);
    snprintf(statusText,sizeof(statusText),"idonly=1 bus=%u ack=%u id=%x match=%u line=%x/%x/%x err=%x %s",
        unsigned(bus),unsigned(ok),id,unsigned(ok && id==kIdL25A),engine.io[0],engine.io[1],engine.io[2],
        engine.nack,engine.sample(raw,sizeof(raw)));
    __atomic_store_n(&finished,1u,__ATOMIC_RELEASE);
    return;
#elif PDX_HAP_MODE >= 2
    BootReport f;
    Calibration c;
    c.f0=unit_f0; c.redc=unit_redc;
    const bool bus=engine.setup();
    const Deny d=bus?engine.load(f,c):Deny::Locked;
    report(PDX_HAP_FW_ONLY?"fwonly":"hap",bus,d,f,engine);
#else
    BootReport f;
    Deny result=Deny::Locked;
    if(engine.setup()){
        Bus b={&engine,Engine::read,nullptr,Engine::sleep,Engine::us,nullptr};
        result=run(1,b,nullptr,{},f);
    }
    snprintf(statusText,sizeof(statusText),"mode=1 rc=%u id=%x state=%x heart=%x",
        unsigned(result),f.r.id,f.r.state,f.r.heart);
    __atomic_store_n(&finished,1u,__ATOMIC_RELEASE);
#endif
}
#if PDX_HAP_MODE >= 2
static void hapWorker(void *,wait_result_t){
#if PDX_HAP_IOS_BRIDGE && PDX_HAP_MODE==3
    // Keep the mapped engine and the single Player (including duty history)
    // on this worker for its entire life. Missing calibration never touches MMIO.
    Engine engine;
    Limits l;
    l.maxMs=8;l.minAttenEighthDb=222;l.minGapMs=250;l.dutyMs=24;
    Player player(l);
    Calibration c;
    c.f0=unit_f0; c.redc=unit_redc;
    Bus b={&engine,Engine::read,Engine::write,Engine::sleep,Engine::us,Engine::reset};
    BootReport f;
    Deny result=Deny::Locked;
    const bool bus=c.f0 && c.redc && engine.setup();
    if(bus) result=engine.load(f,c,&player);
    bool live=bus && result==Deny::None && player.armed();
    report("ios",bus,result,f,engine);
    if(live){
        const uint64_t start=Engine::us(nullptr);
        player.beforeHalt=[](void *ctx,const Player &p){
            const auto &g=static_cast<Engine *>(ctx)->g;
            publish(pf[0],p.steadyStep);
            publish(pf[1],p.steadyVal);
            publish(pf[2],g.error);
            publish(pf[3],g.error_status);
            publish(pf[4],g.timeouts);
        };
        auto watch=[&](uint32_t reg,uint32_t *out){
            unsigned old=engine.edgeCount;
            uint64_t begin=Engine::us(nullptr);
            engine.beforePoll=0;
            engine.irqWatch=true;
            bool ok=b.read(b.ctx,reg,out);
            engine.irqWatch=false;
            bool edge=old!=engine.edgeCount;
            if(ok){
                if(edge)publish(irqRecovered,snap(irqRecovered)+1);
                // Saturate the three microsecond fields independently at 1023.
                auto cap=[](unsigned n){return n>1023?1023u:n;};
                unsigned &span=irqSpan[reg==kIrq2A];
                unsigned total=cap(edge?engine.edgeUs:engine.lastPollUs);
                if(total>(snap(span)&1023u))
                    publish(span,total|(cap(engine.rxUs)<<10)|(cap(engine.pollGap)<<20)|(engine.moved<<30));
                return true;
            }
            // Save before halt() changes GENI state. Publish once.
            snprintf(irqFailure,sizeof(irqFailure),
                "ir=%x it=%u ius=%u iph=%u iirq=%x ififo=%x ie=%u ist=%x ito=%u iedge=%u irx=%u igap=%u igp=%u ilast=%u imove=%u",
                reg,snap(checks),edge?engine.edgeUs:unsigned(Engine::us(nullptr)-begin),
                edge?engine.edgePhase:engine.beforePoll,edge?engine.edgeIrq:engine.g.error_status,
                edge?engine.edgeFifo:Engine::rd(&engine,GENI_RX_FIFO_STATUS),
                unsigned(engine.g.error),engine.g.error_status,unsigned(engine.g.timeouts),unsigned(edge),
                engine.rxUs,engine.pollGap,engine.gapPhase,engine.lastPollUs,engine.moved);
            publish(irqFailed,1);
            return false;
        };
        auto verify=[&](){
            uint32_t a=0,h=0;
            if(!watch(kIrqA,&a) || !watch(kIrq2A,&h))return Deny::BusError;
            publish(hw,(a|h)&kHwErr);
            publish(checks,snap(checks)+1);
            return ((a|h)&kHwErr)?Deny::Locked:Deny::None;
        };
        BurstBudget budget;
        uint64_t previous=start,lastCheck=0;
        bool cooling=false;
        for(;;){
            const uint64_t now=Engine::us(nullptr);
            if(now<previous){result=Deny::ClockWentBack;break;}
            previous=now;
            const unsigned guard=powerGate(now,cooling);
            publish(hold,guard);
            if(guard==3){result=Deny::Locked;break;}
            if(guard==2)cooling=true;
            if(!guard)cooling=false;
            if(!lastCheck || now-lastCheck>=100000){
                result=verify();
                if(result!=Deny::None)break;
                lastCheck=now;
            }
            if(now-start<90000000 || guard){
                publish(ios.physical,0);publish(phase,guard?1:0);
                ios.take();IOSleep(100);continue;
            }
            publish(ios.physical,1);publish(phase,7);
            const unsigned route=snap(ios.state)&~127u;
            if(!ios.take()){IOSleep((route&128)?4:16);continue;}
            publish(ios.physical,0);publish(phase,3);
            const uint64_t event=__atomic_load_n(&inputTime,__ATOMIC_ACQUIRE);
            const uint64_t t=Engine::us(nullptr);
            const Deny check=player.check(8,t);
            if(check==Deny::TooSoon || check==Deny::DutyExceeded || !budget.allow(t)){
                publish(limited,snap(limited)+1);continue;
            }
            if(check!=Deny::None){result=check;break;}
            result=verify();
            if(result!=Deny::None)break;
            const uint64_t fire=Engine::us(nullptr);
            if(fire<t || fire<event){result=Deny::ClockWentBack;break;}
            const unsigned finalGate=powerGate(fire,cooling);
            if(finalGate==3){publish(hold,3);result=Deny::Locked;break;}
            if(finalGate==2)cooling=true;
            if(finalGate || fire-event>40000 || !(route&128) ||
               (snap(ios.state)&~127u)!=route){
                publish(dropped,snap(dropped)+1);continue;
            }
            result=player.play(b,8,IosSink::attenuation(1));
            const uint64_t end=Engine::us(nullptr);
            publish(elapsed,unsigned(end-fire));
            if(result!=Deny::None)break;
            if(end<fire){result=Deny::ClockWentBack;break;}
            budget.record(end);
            result=verify();
            if(result!=Deny::None)break;
            result=player.steadyResult(b);
            if(result!=Deny::None){player.failStep=2;break;}
            if(!eq(b,Stop,0) || engine.refused){
                result=Deny::Mismatch;break;
            }
            publish(pulses,snap(pulses)+1);
        }
        publish(ios.physical,0);
        publish(phase,3);
        if(player.armed())player.halt(b,result);
        IODelay(10);
        publish(low,(engine.pins.p[2049]&3)==0);
        publish(denied,engine.refused);
        if(!snap(low) || engine.refused)result=Deny::Locked;
        publish(lastReason,unsigned(result)|(unsigned(player.failStep)<<8));
        publish(phase,5);
    }else{
        publish(lastReason,unsigned(result));
        publish(phase,5);
    }
#else
    probeHap();
#endif
    thread_terminate(current_thread());
}
#endif
#endif
#if PDX_HAP_MODE == 3 && PDX_HAP_IOS_BRIDGE
#include <IOKit/IOService.h>
#include <IOKit/IODeviceTreeSupport.h>
// Publish only the haptics capability. D27 speaker tuning does not describe PDX234.
static bool hapNode(IORegistryEntry *parent,const char *path,const char *name,const char *key,uint32_t value){
    auto entry=IORegistryEntry::fromPath(path,gIODTPlane);
    const bool fresh=!entry;
    if(fresh){
        entry=new IORegistryEntry;
        if(!entry)return false;
        if(!entry->init()){entry->release();return false;}
        // MG walks the DT plane but IORegistryEntryGetName reads the default name.
        entry->setName(name);
        entry->setName(name,gIODTPlane);
    }
    bool ok;
    if(auto old=entry->getProperty(key)){
        auto data=OSDynamicCast(OSData,old);
        ok=data && data->isEqualTo(&value,sizeof(value));
    }else{
        ok=entry->setProperty(key,&value,sizeof(value));
    }
    if(ok && fresh)ok=entry->attachToParent(parent,gIODTPlane);
    entry->release();
    return ok;
}
static bool publishHapDT(){
    auto product=IORegistryEntry::fromPath("/product",gIODTPlane);
    if(!product)return false;
    bool ok=hapNode(product,"/product/haptics","haptics","closed-loop",1);
    product->release();
    return ok;
}
#endif
extern "C" void pdx_hap_boot(void){
#if PDX_HAP_MODE || PDX_HAP_IOS_BRIDGE
    static unsigned once;
    if(__atomic_exchange_n(&once,1u,__ATOMIC_ACQ_REL)) return;
#if PDX_HAP_IOS_BRIDGE
#if PDX_HAP_MODE == 3
    int rc=publishHapDT()?publishActuator():EINVAL;
#else
    int rc=publishActuator();
#endif
    if(rc || PDX_HAP_MODE!=3){
        snprintf(statusText,sizeof(statusText),"ios=1 rc=%d physical=0",rc);
        __atomic_store_n(&finished,1u,__ATOMIC_RELEASE);
        return;
    }
#endif
#if PDX_HAP_MODE
#if PDX_HAP_MODE >= 2
    thread_t th=THREAD_NULL;
    if(kernel_thread_start(hapWorker,nullptr,&th)==KERN_SUCCESS) thread_deallocate(th);
    else {
        snprintf(statusText,sizeof(statusText),"thread_start_failed");
        __atomic_store_n(&finished,1u,__ATOMIC_RELEASE);
    }
#else
    probeHap();
#endif
#endif
#endif
}
