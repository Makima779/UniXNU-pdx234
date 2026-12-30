// SPDX-License-Identifier: BSD-2-Clause-Patent
#include <IOKit/IOService.h>
#include <IOKit/IOLib.h>
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOWorkLoop.h>
#include <IOKit/IOTimerEventSource.h>
#include <IOKit/IOLocks.h>
#include <IOKit/IOPlatformExpert.h>
#include <pexpert/pexpert.h>
#include <kern/clock.h>
#include <machine/machine_routines.h>
#include "Native069.h"
#include "src/PdxDsppRuntime.h"
#include "Resources069.h"
#include "SonyDisplay069.generated.h"
#include "SonySharedResources.h"
// ARC uses encoded corner units and CommandDB aux conversion. This is the
// common RPMh provider ABI, not a second private TCS implementation.
extern "C" int sony_shared_arc_vote(unsigned,const char *,unsigned,bool);
extern "C" void native_sony_oled_backlight_probe(void);
extern "C" int PE_current_console(PE_Video *);
extern "C" int sony_shared_config_lock(void);
extern "C" void sony_shared_config_unlock(void);

// NM-DAILY-G N1: [0] GOP fallback failures, [1] retries after power-down, [2] power-downs finished without it (panel at DBV 0),
// [3] live.failed cleared, [4] owed fallbacks that worked later; inject: coming fallbacks that report failure.
extern "C" {volatile uint32_t native_sony_power_recover[5],native_sony_power_inject;}
namespace {
struct Window {
    IOMemoryMap *map=nullptr;volatile uint32_t *words=nullptr;
    bool open(unsigned region){
        if(words)return true;
        auto memory=IODeviceMemory::withRange(kD69Base[region],kD69Bytes[region]);
        if(memory){map=memory->map(kIOMapAnywhere|kIOMapInhibitCache);memory->release();}
        words=map?reinterpret_cast<volatile uint32_t *>(map->getVirtualAddress()):nullptr;return words;
    }
} windows[D69Regions];
D69Resources resources;
D69Display display;
D69SharedPower installed;
uint32_t installedState,probeState,powerBits;
bool resourcesOn=false,transactionHeld=false;
uint32_t sharedGccError;
volatile uint64_t brightnessRequest;
uint64_t powerToken;
IOWorkLoop *workloop;
IOTimerEventSource *timer;
bool fpsRequested,stopped;
bool suspended;
uint32_t desiredPower=1;
unsigned powerRetries;
IOLock *sinkLock;
void (*refreshSink)(void *);
OSObject *refreshContext;
uint64_t retryUntil;
char teLog[16][640];
unsigned teLogCount;
void recordTe(const D69Transaction *tx,bool before,bool accepted) {
    const auto &t=*tx;
    const unsigned count=__atomic_load_n(&teLogCount,__ATOMIC_RELAXED);
    if(count>=sizeof(teLog)/sizeof(teLog[0]))return;
    const auto wide=[](uint64_t v){return (unsigned long long)v;};
    snprintf(teLog[count],sizeof(teLog[count]),
        "[sony069-te] %s before=%u window=%u mode=%u reason=%u link=%u elapsed_us=%llu events=%u/%u rate=%u/%u min_us=%llu/%llu median_us=%u/%u max_us=%llu/%llu span_us=%llu/%llu first_us=%llu/%llu last_us=%llu/%llu rejected_us=%llu limits_120=8196-8475 extrema=7900-8800 jitter=500 limits_60=16129-17241 extrema=15500-18000 jitter=800 boundary=2p+3000 edge=p+3000\n",
        accepted?"accepted":"rejected",unsigned(before),unsigned(t.te_window),unsigned(t.te_mode),t.te_failure,t.te_failure_link,
        wide(t.te_elapsed_us),t.te_events[0],t.te_events[1],t.te_rate[0],t.te_rate[1],wide(t.te_period_min[0]),wide(t.te_period_min[1]),
        unsigned(t.te_median[0]),unsigned(t.te_median[1]),wide(t.te_period_max[0]),wide(t.te_period_max[1]),wide(t.te_span_us[0]),wide(t.te_span_us[1]),
        wide(t.te_first_seen[0]),wide(t.te_first_seen[1]),wide(t.te_last_seen[0]>=t.te_since?t.te_last_seen[0]-t.te_since:0),
        wide(t.te_last_seen[1]>=t.te_since?t.te_last_seen[1]-t.te_since:0),wide(t.te_rejected_period_us));
    __atomic_store_n(&teLogCount,count+1,__ATOMIC_RELEASE);
    IOLog("%s",teLog[count]);
}
uint64_t nowUs(){uint64_t ns=0;absolutetime_to_nanoseconds(mach_absolute_time(),&ns);return ns/1000;}
uint32_t ioRead(void *,unsigned region,uint32_t offset){
    if(region>=D69Regions || offset%4 || offset>=kD69Bytes[region] || !windows[region].words)return UINT32_MAX;
    return windows[region].words[offset/4];
}
unsigned liveStarts,allowLiveCalls;
bool powerRestoreLive();
void powerWakeLive();
void ioWrite(void *,unsigned region,uint32_t offset,uint32_t value){
    if(region==D69Mdss && offset==kD69_ctl[0]+0x1c)__atomic_fetch_add(&liveStarts,1u,__ATOMIC_RELAXED);
    if(region>=D69Regions || offset%4 || offset>=kD69Bytes[region] || !windows[region].words)return;
    if(region==D69Gcc){
        // Only DISP branch enablebit is owned here. Preserve all shared GCC
        // fields under commonprovider lock, never overwrite a stale fullword.
        if(sony_shared_gcc_update(offset,0,value&1))sharedGccError=1;
        return;
    }
    windows[region].words[offset/4]=value;__asm__ volatile("dsb sy":::"memory");
}
uint64_t ioNow(void *){return nowUs();}
void ioDelay(void *,uint32_t us){IODelay(us);}
bool criticalIrqs;
void ioCritical(void *,bool enter){
    // No sleeping/allocation in this short single-buffer programming section.
    // The XNU IRQ API preserves/restores its standard DAIF state; it does not
    // change GIC/DSI interrupt routing or mask validation.
    if(enter)criticalIrqs=ml_set_interrupts_enabled(FALSE);
    else ml_set_interrupts_enabled(criticalIrqs);
}
int ioConfigLock(void *){return sony_shared_config_lock();}
void ioConfigUnlock(void *){sony_shared_config_unlock();}
int sharedVote(void *,const char *,const D69VoteSpec *specs,unsigned count,uint64_t *token){
    if(count!=D69Rails||!token)return D69Argument;
    int error=native_sony_shared_resources_init();if(error)return error;
    for(unsigned i=0;i<count;++i){const auto &vote=specs[i];
        if(vote.kind==D69Vrm)error=sony_shared_vote(SONY_SHARED_DISPLAY,vote.resource,vote.mode,vote.voltage_mv*1000,vote.enable);
        else if(vote.kind==D69Arc)error=sony_shared_arc_vote(SONY_SHARED_DISPLAY,vote.resource,vote.corner,vote.enable);
        else return D69Argument;
        if(error){
            // A remote write may still commit after timeout. Retain partial
            // lifetime votes and stop; do not claim an all-or-error rollback.
            native_sony_display069_stats[10]=(int32_t)powerBits;
            return error;
        }
        powerBits|=1u<<i;
    }
    *token=++powerToken;return 0;
}
int sharedRelease(void *,uint64_t token){
    if(token!=powerToken||powerBits!=((1u<<D69Rails)-1))return D69Epoch;
    // Display lifetime votes intentionally remain while inherited scanout runs.
    // Per-command release has no authority to shut down the panel or PLL.
    return 0;
}
bool sharedHeld(void *,uint64_t token){return token==powerToken&&powerBits==((1u<<D69Rails)-1);}
int physicalHold(void *){
    if(!resourcesOn)return D69Resource;
    const int error=d69_resources_hold(&resources);if(error)return resources.pinned?D69Poisoned:error;
    if(sharedGccError){resources.pinned=true;resources.last_error=D69Resource;return D69Poisoned;}
    transactionHeld=true;return 0;
}
bool physicalHeld(void *){return transactionHeld&&!sharedGccError&&d69_resources_held(&resources);}
int physicalRelease(void *){
    int error=d69_resources_release(&resources);
    if(error)return resources.pinned?D69Poisoned:error;
    transactionHeld=false;
    return 0;
}
void stats(){
    native_sony_display069_stats[0]=display.ready?4:2;
    native_sony_display069_stats[1]=display.last_error;
    native_sony_display069_stats[2]=display.requested;
    native_sony_display069_stats[3]=display.transmitted;
    native_sony_display069_stats[4]=(int32_t)display.current_verified;
    native_sony_display069_stats[5]=display.observed_hz;
    native_sony_display069_stats[6]=display.tx.state;
    native_sony_display069_stats[7]=display.packets_sent;
    native_sony_display069_stats[8]=display.failures;
    native_sony_display069_stats[9]=display.poisoned;
    native_sony_display069_stats[11]=display.tx.mdp_over_budget;
    native_sony_display069_stats[12]=display.tx.te_events[0];
    native_sony_display069_stats[13]=display.tx.te_events[1];
}
// On-demand snapshot. Offsets are relative to Sony mdp_phys,
// from the captured SDE catalogue and the existing DisplayTimingProbe.
struct ScanoutSnapshot {
    uint64_t physical;
    uint32_t row, width, height, depth, rotate, version;
    uint32_t pipes[10][12], ctl[6][8], intf[2][6], trigger[2], ppEnable, ppStatus;
};
constexpr uint32_t ppEnableReg=0x1010, ppStatusReg=0x1014, ppClearReg=0x1018;
constexpr uint32_t ppDoneBits=0xf00;
uint32_t ppMask(uint32_t mux) {
    // The normal bind replaces the low nibble and leaves the upper bits alone.
    // Bit 3 marks an invalid low nibble. 0x10000 is Sony's distinct route.
    const unsigned index=mux&7u;
    return mux!=0x10000 && !(mux&8u) && index<4 ? 1u<<(8+index) : 0;
}
constexpr uint32_t ssppBases[]={0x5000,0x7000,0x9000,0xb000,0x25000,0x27000,0x29000,0x2b000,0x2d000,0x2f000};
constexpr uint32_t ssppFields[]={0x00,0x04,0x08,0x0c,0x10,0x14,0x18,0x24,0x30,0x34,0x38,0x44};
constexpr uint32_t ctlFields[]={0x00,0x04,0x14,0x18,0xe8,0xf4,0x12c,0x130};
constexpr uint32_t intfFields[]={0x210,0x214,0x218,0x284,0x288,0x25c};
bool captureScanout(ScanoutSnapshot &snap){
    PE_Video video={};
    if(PE_current_console(&video)||!video.v_baseAddr||!video.v_rowBytes)return false;
    const uint32_t version=ioRead(nullptr,D69Mdss,0x1000);
    if(!version||version==UINT32_MAX)return false;
    snap.physical=video.v_baseAddr;
    snap.row=(uint32_t)video.v_rowBytes;
    snap.width=(uint32_t)video.v_width;
    snap.height=(uint32_t)video.v_height;
    snap.depth=(uint32_t)video.v_depth;
    snap.rotate=(uint32_t)video.v_rotate;
    snap.version=version;
    snap.ppEnable=ioRead(nullptr,D69Mdss,ppEnableReg);
    snap.ppStatus=ioRead(nullptr,D69Mdss,ppStatusReg);
    for(unsigned pipe=0;pipe<10;++pipe)
        for(unsigned field=0;field<12;++field)
            snap.pipes[pipe][field]=ioRead(nullptr,D69Mdss,ssppBases[pipe]+ssppFields[field]);
    for(unsigned ctl=0;ctl<6;++ctl)
        for(unsigned field=0;field<8;++field)
            snap.ctl[ctl][field]=ioRead(nullptr,D69Mdss,kD69_ctl[ctl]+ctlFields[field]);
    for(unsigned link=0;link<2;++link){
        for(unsigned field=0;field<6;++field)
            snap.intf[link][field]=ioRead(nullptr,D69Mdss,kD69_intf[link]+intfFields[field]);
        snap.trigger[link]=ioRead(nullptr,D69Dsi0+link,0x84);
    }
    return true;
}
bool pdxTick();
void pdxCapture();
void tick(OSObject *,IOTimerEventSource *sender){
    if(!stopped && !pdxTick()){sender->setTimeoutUS(500);return;}
    if(stopped)return;
    int result=0;
    if(!__atomic_load_n(&desiredPower,__ATOMIC_ACQUIRE) && !powerRestoreLive()) {
        // Keep the DPU and its page tables running until it provably left our slots. The panel itself is dark
        // already (the backlight service sends DBV 0), so giving up here costs power, never a stuck power state.
        if(powerRetries<20) {++powerRetries;native_sony_power_recover[1]=native_sony_power_recover[1]+1;sender->setTimeoutMS(50);}
        else native_sony_power_recover[2]=native_sony_power_recover[2]+1;
        stats();return;
    }
    powerRetries=0;
    if(d69_busy(&display))result=d69_step(&display);
    else if(!__atomic_load_n(&desiredPower,__ATOMIC_ACQUIRE)) {
        if(!suspended){result=d69_stop(&display);suspended=result==D69OK;}
        stats();if(result==D69Busy)sender->setTimeoutMS(1);return;
    }
    else if(suspended){result=d69_resume(&display);if(!result){suspended=false;powerWakeLive();}}
    else if(!display.ready){result=d69_probe(&display);if(!result)native_sony_oled_backlight_probe();}
    else if(fpsRequested){result=d69_switch120(&display);if(result!=D69Busy)fpsRequested=false;}
    else if(const uint64_t request=__atomic_exchange_n(&brightnessRequest,0ull,__ATOMIC_ACQUIRE)) {
        result=d69_brightness(&display,(uint32_t)request&0xffff);
        if(result==D69Busy){uint64_t empty=0;__atomic_compare_exchange_n(&brightnessRequest,&empty,request,false,__ATOMIC_RELEASE,__ATOMIC_RELAXED);}
    }
    stats();
    if(result<0){IOLog("[sony069-display] error=%d state=%u poisoned=%u packet=%u/%u tx=%u current-unverified=%u observed-hz=%u\n",
        result,display.tx.state,display.poisoned,display.tx.index,display.tx.count,display.transmitted,display.current_verified,display.observed_hz);
        if(display.poisoned){stopped=true;return;}
    }
    if(display.observed_hz==120){pdxCapture();native_sony_display069_notify_refresh();}
    if(!display.ready&&nowUs()>retryUntil){
        static bool extended;
        if(!extended&&!display.poisoned){
            extended=true;retryUntil=nowUs()+30000000;sender->setTimeoutMS(100);return;
        }
        stopped=true;IOLog("[sony069-display] retained path not ready after boundedretry error=%d\n",result);return;}
    if(d69_busy(&display)||fpsRequested||__atomic_load_n(&brightnessRequest,__ATOMIC_ACQUIRE))sender->setTimeoutMS(1);
    else if(!display.ready)sender->setTimeoutMS(20);
    // Ready/idle has no periodic4ms wakeup. Real requests and lifecycle edges
    // re-arm this event source; a running panel does not imply CPU polling.
}
}
extern "C" {volatile int32_t native_sony_display069_stats[16];}
extern "C" int native_sony_display069_install_power(const D69SharedPower *provider){
    if(!provider||provider->abi_version!=1||provider->bytes!=sizeof(*provider)||!provider->vote||!provider->release||!provider->held)return D69Argument;
    uint32_t expected=0;if(!__atomic_compare_exchange_n(&installedState,&expected,1u,false,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE))return D69Busy;
    installed=*provider;__atomic_store_n(&installedState,2u,__ATOMIC_RELEASE);return 0;
}
extern "C" unsigned native_sony_display069_te_report(char *out, unsigned capacity) {
    if (!out || !capacity) return 0;
    unsigned used=0;
    const unsigned count=__atomic_load_n(&teLogCount,__ATOMIC_ACQUIRE);
    for(unsigned i=0;i<count && used+1<capacity;++i){
        const int n=snprintf(out+used,capacity-used,"%s",teLog[i]);
        if(n>0)used+=(unsigned)n<capacity-used?(unsigned)n:capacity-used-1;
    }
    return used;
}
extern "C" D69Display *native_sony_display069_instance(void){return &display;}
extern "C" void native_sony_display069_start_backlight(void){native_sony_oled_backlight_probe();}
extern "C" int native_sony_display069_producer_enter(void){
    if(!display.initialized)return D69OK;
    return d69_producer_enter(&display);
}
extern "C" void native_sony_display069_producer_leave(void){if(display.initialized)d69_producer_leave(&display);}
extern "C" bool r127_display_fallback();
extern "C" int native_sony_display069_stop(void){
    __atomic_store_n(&desiredPower,0u,__ATOMIC_RELEASE);
    if(!r127_display_fallback())return D69Busy;
    return d69_stop(&display);
}
extern "C" unsigned native_sony_display069_observed_hz(void){return display.observed_hz;}
// NM-R64: read-only INTF (link 0) timestamp registers for the refresh tick: out[0]=+0x210 (capture enable), out[1]=+0x214/+0x218,
// out[2]=+0x21c/+0x220 (64-bit, hi re-read for tearing). No MMIO is touched while the display is powered down, suspended or unmapped.
extern "C" bool native_sony_display069_te_stamps(uint64_t out[3]){
    if(!out||!display.initialized||suspended||!__atomic_load_n(&desiredPower,__ATOMIC_ACQUIRE)||!windows[D69Mdss].words)return false;
    const uint32_t in=kD69_intf[0];
    const auto pair=[in](uint32_t lo){uint32_t hi=ioRead(nullptr,D69Mdss,in+lo+4),low=ioRead(nullptr,D69Mdss,in+lo),again=ioRead(nullptr,D69Mdss,in+lo+4);
        if(hi!=again){hi=again;low=ioRead(nullptr,D69Mdss,in+lo);}return (uint64_t(hi)<<32)|low;};
    out[0]=ioRead(nullptr,D69Mdss,in+0x210);out[1]=pair(0x214);out[2]=pair(0x21c);return true;
}
extern "C" int native_sony_display069_request(uint32_t level){
    if(!display.ready||display.poisoned)return D69Resource;if(level>4095)level=4095;
    __atomic_store_n(&brightnessRequest,UINT64_C(1)<<63|level,__ATOMIC_RELEASE);
    if(timer)timer->setTimeoutUS(1);return 0;
}
extern "C" void native_sony_display069_power(unsigned ordinal){
    __atomic_store_n(&desiredPower,ordinal?1u:0u,__ATOMIC_RELEASE);
    if(!ordinal)(void)r127_display_fallback();   // tick() retries a failed one
    if(timer)timer->setTimeoutUS(1);
}
extern "C" void native_sony_display069_set_refresh_sink(void (*callback)(void *),void *context){
    IOLock *lock=__atomic_load_n(&sinkLock,__ATOMIC_ACQUIRE);
    if(!lock){IOLock *candidate=IOLockAlloc();if(!candidate)return;
        if(!__atomic_compare_exchange_n(&sinkLock,&lock,candidate,false,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE))IOLockFree(candidate);
        else lock=candidate;}
    OSObject *next=callback&&context?static_cast<OSObject *>(context):nullptr;if(next)next->retain();
    IOLockLock(lock);OSObject *old=refreshContext;refreshContext=next;refreshSink=next?callback:nullptr;IOLockUnlock(lock);
    if(old)old->release();
}
extern "C" void native_sony_display069_notify_refresh(void){
    static bool delivered=false;if(delivered||!sinkLock)return;
    IOLockLock(sinkLock);auto callback=refreshSink;OSObject *context=refreshContext;if(context)context->retain();IOLockUnlock(sinkLock);
    if(callback&&context){delivered=true;callback(context);__atomic_store_n(&allowLiveCalls,1u,__ATOMIC_RELEASE);}if(context)context->release();
}
extern "C" void native_sony_display069_probe(void){
    uint32_t enable=0;if(!PE_parse_boot_argn("backlight",&enable,sizeof(enable))||enable!=1)return;
    uint32_t expected=0;if(!__atomic_compare_exchange_n(&probeState,&expected,1u,false,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE))return;
    PE_Video video={};if(PE_current_console(&video)||!video.v_display||!video.v_baseAddr||!video.v_width||!video.v_height){native_sony_display069_stats[0]=-1;return;}
    // Actual inherited GOP remains live. Resource votes establish normal access
    // before first display register access; no prior brightness/120 certificate.
    if(__atomic_load_n(&installedState,__ATOMIC_ACQUIRE)!=2){
        const D69SharedPower common={1,sizeof(D69SharedPower),nullptr,sharedVote,sharedRelease,sharedHeld};installed=common;installedState=2;
    }
    D69Io io={nullptr,ioRead,ioWrite,ioNow,ioDelay,physicalHold,physicalRelease,physicalHeld,ioCritical,ioConfigLock,ioConfigUnlock};
    int error=d69_resources_init(&resources,&io,&installed,kD69Votes);
    if(error){native_sony_display069_stats[0]=-2;native_sony_display069_stats[1]=error;return;}
    // GCC registers and dispcc resource ranges are exactDT. No protectedaliases.
    for(unsigned region=0;region<D69Regions;++region)if(!windows[region].open(region)){
        native_sony_display069_stats[0]=-3;native_sony_display069_stats[1]=kIOReturnNoMemory;return;}
    // Acquire shared RPMh/ARC votes once, then activate inherited GCC/DISPCC
    // branches through the normal owner before any controller register read.
    error=d69_resources_hold(&resources);
    if(error){native_sony_display069_stats[0]=-4;native_sony_display069_stats[1]=error;
        native_sony_display069_stats[10]=resources.last_error;return;}
    resourcesOn=true;
    D69Board board={};memcpy(board.ctl,kD69_ctl,sizeof(board.ctl));memcpy(board.dsc,kD69_dsc,sizeof(board.dsc));
    memcpy(board.dsc_enc,kD69_dsc_enc,sizeof(board.dsc_enc));memcpy(board.pp,kD69_pp,sizeof(board.pp));memcpy(board.intf,kD69_intf,sizeof(board.intf));
    board.width=(uint32_t)video.v_width;board.height=(uint32_t)video.v_height;memcpy(board.phy,kD69Phy,sizeof(board.phy));
    // DISPCC bi_tcxo is clock-controller /4 of Sony76.8MHz xo_board; exactPLL
    // Sony4nm ref is19.2MHz. VSYNC rate is reverse-derived from inheritedRCG.
    board.pll_ref_hz=kD69XoBoard/4;board.bit_clock_hz=1191321360;board.vsync_hz=d69_vsync_rate(&resources,kD69XoBoard/4);
    for(const auto &mode:kD69TimingBudgets)if(mode.width==board.width&&mode.height==board.height){
        if(mode.hz==60)board.mdp_budget_60_us=mode.transfer_us;
        else if(mode.hz==120)board.mdp_budget_120_us=mode.transfer_us;
    }
    // Sony's matching DSI command-mode driver polls STATUS.MDP_BUSY every2ms
    // for200ms in dsi_ctrl_hw_cmn_wait_for_cmd_mode_mdp_idle().
    board.mdp_idle_timeout_us=200000;
    if(!board.mdp_budget_60_us||!board.mdp_budget_120_us){native_sony_display069_stats[0]=-5;native_sony_display069_stats[1]=D69Mode;return;}
    board.timestamp_hz=kD69TimerHz; // INTF timestamp uses the architectural timer clock.
    error=d69_init(&display,&io,&board);
    if(error){native_sony_display069_stats[0]=-5;native_sony_display069_stats[1]=error;return;}
    display.te_report=recordTe;
    uint32_t fps=0;PE_parse_boot_argn("panel120",&fps,sizeof(fps));fpsRequested=fps==1;
    workloop=IOWorkLoop::workLoop();timer=IOTimerEventSource::timerEventSource(IOService::getPlatform(),tick);
    if(!workloop||!timer||workloop->addEventSource(timer)){native_sony_display069_stats[0]=-6;return;}
    retryUntil=nowUs()+30000000;timer->setTimeoutMS(1);
    IOLog("[sony069-display] ownerstarted GOP=%ux%u vsync-source=%u resourcesvoted firstprobe pending\n",board.width,board.height,board.vsync_hz);
}

extern "C" unsigned native_sony_display069_scanout_report(char *out,unsigned capacity){
    if(!out||!capacity)return 0;
    ScanoutSnapshot snap{};
    auto sample=[](OSObject *,void *context,void *,void *,void *) -> IOReturn {
        if(stopped||suspended||fpsRequested||!display.ready||display.poisoned||
           display.observed_hz!=120||d69_busy(&display)||!d69_resources_held(&resources))return kIOReturnNotReady;
        if(d69_producer_enter(&display))return kIOReturnBusy;
        const bool captured=captureScanout(*static_cast<ScanoutSnapshot *>(context));
        d69_producer_leave(&display);
        return captured?kIOReturnSuccess:kIOReturnNotReady;
    };
    if(!workloop||workloop->runAction(sample,IOService::getPlatform(),&snap)!=kIOReturnSuccess){
        const int n=snprintf(out,capacity,"ERR DPU_TOPOLOGY display not in verified idle 120 Hz state\n");
        return n>0?((unsigned)n<capacity?(unsigned)n:capacity-1):0;
    }
    unsigned used=0;
    auto append=[&](const char *format,auto... args){
        if(used>=capacity-1)return;
        const int n=snprintf(out+used,capacity-used,format,args...);
        if(n>0)used+=(unsigned)n<capacity-used?(unsigned)n:capacity-used-1;
    };
    append("DPU_TOPOLOGY mdp_phys=0x%llx\n",(unsigned long long)kD69Base[D69Mdss]);
    append("phase=120hz pa=0x%llx row=%u width=%u height=%u depth=%u rotate=%u version=%08x\n",
           (unsigned long long)snap.physical,snap.row,snap.width,snap.height,snap.depth,snap.rotate,snap.version);
    for(unsigned pipe=0;pipe<10;++pipe){
        const auto &p=snap.pipes[pipe];
        append("sspp%u off=%05x src=%08x img=%08x xy=%08x out=%08x outxy=%08x a0=%08x a1=%08x stride=%08x fmt=%08x unpack=%08x op=%08x status44=%08x\n",
               pipe,ssppBases[pipe],p[0],p[1],p[2],p[3],p[4],p[5],p[6],p[7],p[8],p[9],p[10],p[11]);
    }
    for(unsigned ctl=0;ctl<6;++ctl){
        const auto &c=snap.ctl[ctl];
        append("ctl%u off=%05x layer0=%08x layer1=%08x top=%08x flush=%08x dsc=%08x intf=%08x sspp=%08x layers=%08x\n",
               ctl,kD69_ctl[ctl],c[0],c[1],c[2],c[3],c[4],c[5],c[6],c[7]);
    }
    for(unsigned link=0;link<2;++link){
        const auto &i=snap.intf[link];
        append("intf%u off=%05x ts_cfg=%08x ts=%08x%08x te_en=%08x te_cfg=%08x dsi_trig=%08x mux=%08x\n",
               link+1,kD69_intf[link],i[0],i[2],i[1],i[3],i[4],snap.trigger[link],i[5]);
    }
    const uint32_t left=ppMask(snap.intf[0][5]),right=ppMask(snap.intf[1][5]);
    append("PP_DONE enable=%08x status=%08x left=%08x right=%08x distinct=%u snapshot_only=1\n",
           snap.ppEnable,snap.ppStatus,left,right,unsigned(left && right && left!=right));
    return used;
}


// A bounded edge probe on retained GOP. Leave sources, clocks and IRQ enables alone.
extern "C" unsigned native_sony_display069_pp_probe(char *out,unsigned capacity) {
    if(!out || !capacity)return 0;
    struct Sample {
        uint32_t mux[2], mask[2], before, afterClear, observed, finalStatus, enable;
        uint64_t elapsed[2];
        unsigned phase;
    } sample{};
    auto capture=[](OSObject *,void *context,void *,void *,void *) -> IOReturn {
        auto &result=*static_cast<Sample *>(context);
        if(stopped || suspended || fpsRequested || !display.ready || display.poisoned ||
           display.observed_hz!=120 || d69_busy(&display) || !d69_resources_held(&resources) ||
           d69_producer_enter(&display))return kIOReturnNotReady;
        struct Leave { ~Leave() { d69_producer_leave(&display); } } leave;
        const auto read=[](uint32_t reg){return ioRead(nullptr,D69Mdss,reg);};
        if(read(0x1000)!=0x90000000 || read(kD69_ctl[0]+0xf4)!=6 ||
           !(read(kD69_ctl[0]+0x14)&(1u<<17)) || read(kD69_ctl[0]+0x18))return kIOReturnUnsupported;
        for(unsigned link=0;link<2;++link) {
            result.mux[link]=read(kD69_intf[link]+0x25c);
            result.mask[link]=ppMask(result.mux[link]);
            if(read(ssppBases[link]+0x14)!=0xb8000000 || read(ssppBases[link]+0x24)!=4384)
                return kIOReturnNotReady;
        }
        const uint32_t mask=result.mask[0]|result.mask[1];
        if(!result.mask[0] || !result.mask[1] || result.mask[0]==result.mask[1])return kIOReturnUnsupported;
        result.enable=read(ppEnableReg);
        if(result.enable&ppDoneBits)return kIOReturnBusy;
        result.phase=1;
        result.before=read(ppStatusReg);
        ioWrite(nullptr,D69Mdss,ppClearReg,mask);
        result.afterClear=read(ppStatusReg);
        if(result.afterClear&mask)return kIOReturnBusy;
        result.phase=2;
        const uint64_t start=nowUs();
        do {
            result.finalStatus=read(ppStatusReg);
            const uint32_t newlySet=(result.finalStatus&mask)&~result.observed;
            for(unsigned link=0;link<2;++link)
                if(newlySet&result.mask[link])result.elapsed[link]=nowUs()-start;
            result.observed|=newlySet;
            if(result.observed==mask) {
                result.phase=3;
                return kIOReturnSuccess;
            }
            IODelay(50);
        } while(nowUs()-start<20000);
        return kIOReturnTimeout;
    };
    const IOReturn result=workloop?workloop->runAction(capture,IOService::getPlatform(),&sample):kIOReturnNotReady;
    const int n=snprintf(out,capacity,
        "DPU_PP_EDGE source=gop rc=%x phase=%u mux=%08x/%08x mask=%08x/%08x enable=%08x before=%08x cleared=%08x seen=%08x final=%08x elapsed_us=%llu/%llu\n",
        unsigned(result),sample.phase,sample.mux[0],sample.mux[1],sample.mask[0],sample.mask[1],sample.enable,
        sample.before,sample.afterClear,sample.observed,sample.finalStatus,
        (unsigned long long)sample.elapsed[0],(unsigned long long)sample.elapsed[1]);
    return n>0 ? ((unsigned)n<capacity?(unsigned)n:capacity-1) : 0;
}

extern "C" bool pdx119_cb5_start(uint64_t,uint64_t);
extern "C" bool r125_cb5_healthy();
extern "C" uint32_t r125_cb5_faults(unsigned);
extern "C" volatile uint32_t native_legacy_display_sleeping;
namespace {
constexpr uint32_t visualGop=0xb8000000, visualGopStride=4384;
constexpr unsigned width126=1096,height126=2560,mask126=0x300,misrReady126=0x200;
constexpr uint64_t bytes126=uint64_t(visualGopStride)*height126;
constexpr uint32_t visualFetch=0xfc;
struct PpEpoch {
    uint32_t attempts=0, before=0, clear=0, seen=0, raced=0;
    uint64_t clearedUs=0, completeUs=0;
};
uint32_t vr(uint32_t off){return ioRead(nullptr,D69Mdss,off);}
void vw(uint32_t off,uint32_t value){ioWrite(nullptr,D69Mdss,off,value);}
bool powered(){return __atomic_load_n(&desiredPower,__ATOMIC_ACQUIRE) && !native_legacy_display_sleeping;}
bool observed(){return !stopped && !suspended && display.ready && !display.poisoned && d69_resources_held(&resources);}
bool visualRoute() {
    const uint32_t ctl = kD69_ctl[0];
    if (vr(0x1000) != 0x90000000 || vr(ctl+0xf4) != 6 || vr(ctl+0xe8) != 3 ||
        !(vr(ctl+0x14) & (1u<<17)) || vr(ctl+visualFetch) != 0x30000 ||
        (vr(ppEnableReg) & ppDoneBits)) return false;
    for (unsigned i = 1; i < 6; ++i) if (vr(kD69_ctl[i]+0xf4) & 6) return false;
    for (unsigned i = 0; i < 2; ++i) {
        if (ppMask(vr(kD69_intf[i]+0x25c)) != (0x100u<<i) || vr(kD69_intf[i]+0x284) != 1 ||
            vr(kD69_intf[i]+0x288) != 0x0018003a || ioRead(nullptr,D69Dsi0+i,0x84) != 0x80000004)
            return false;
    }
    return true;
}

bool visualGeometry(uint32_t addr, uint32_t stride) {
    for (unsigned i = 0; i < 2; ++i) {
        const uint32_t v = ssppBases[i];
        if (vr(v) != 0x0a000224 || vr(v+4) != 0 || vr(v+8) != i*548 ||
            vr(v+0xc) != 0x0a000224 || vr(v+0x10) != i*548 || vr(v+0x14) != addr ||
            vr(v+0x18) != 0 || vr(v+0x1c) != 0 || vr(v+0x20) != 0 || vr(v+0x24) != stride ||
            vr(v+0x28) != 0 || vr(v+0x30) != 0x000237ff || vr(v+0x34) != 0x03020001 ||
            vr(v+0x38) != 0x80000000) return false;
    }
    return true;
}

bool visualDisplayReady() {
    return !stopped && !suspended && !fpsRequested && display.ready && !display.poisoned &&
        display.observed_hz == 120 && !d69_busy(&display) && d69_resources_held(&resources);
}

bool activeRoute(){return vr(kD69_ctl[0]+0x14)==0xf0020000 && vr(kD69_intf[0]+0x2b4)==0x80000001 && vr(kD69_intf[1]+0x2b4)==0 && visualRoute();}
bool freshDual(PpEpoch &e){
    if(!e.clearedUs){
        if(e.attempts>=8)return false;
        ++e.attempts;
        e.before=vr(ppStatusReg)&mask126;
        vw(ppClearReg,mask126);
        __asm__ volatile("dsb sy" ::: "memory");
        e.clear=vr(ppStatusReg)&mask126;
        if(e.clear){e.raced|=e.clear;return false;}
        e.clearedUs=nowUs();
        return false;
    }
    e.seen|=vr(ppStatusReg)&mask126;
    if(e.seen!=mask126)return false;
    e.completeUs=nowUs();return true;
}
bool sourceActive(uint32_t address){
    return vr(ssppBases[0]+0xa4)==address && vr(ssppBases[1]+0xa4)==address;
}
}
extern "C" bool r127_gpu_ready(IOMemoryDescriptor *,uint64_t,uint32_t *,uint32_t *,unsigned *);
extern "C" uint32_t r127_cb5_slot(unsigned);
extern "C" bool r127_cb5_matches(unsigned,IOMemoryDescriptor *,unsigned);
extern "C" bool r127_cb5_occupied(unsigned);
extern "C" bool r127_cb5_install(unsigned,IOMemoryDescriptor *,unsigned);
extern "C" bool r127_cb5_remove(unsigned);
extern "C" {volatile uint64_t native069_pace[8][3];}
namespace {
/* nm-r9d frame_pace (display-controller side), read-only. Rows are {count, sum_us, max_us} except the
 * reject rows, which are plain counters:
 *  0 r127_gpu_ready (the fence gate), 1 latchLive (register write + dualLatch + geometry verify),
 *  2 dualLatch (FLUSH -> both sticky bits + both active addresses), 3 visualGeometry verify,
 *  4 pdx119_cb5_start, 5 availableSlot (CB5 slot install),
 *  6 gate rejects [0] total [1] surface pending [2] not backable, 7 latch rejects [0] total. */
static void pace069(unsigned row,uint64_t us){
    native069_pace[row][0]=native069_pace[row][0]+1;
    native069_pace[row][1]=native069_pace[row][1]+us;
    if(us>native069_pace[row][2])native069_pace[row][2]=us;
}
struct LiveDisplay {
    uint32_t addr=visualGop,stride=visualGopStride;
    unsigned attempts=0,flips=0,latches=0,restores=0,maps=0,retires=0,reuses=0,rejects=0;
    unsigned restoreFails=0,sleeps=0,wakes=0,restoreTimeouts=0,restorePower=0,restoreSkipped=0;
    unsigned rejectGpu=0,rejectFence=0,rejectBacking=0,rejectGeometry=0,rejectSlot=0,rejectPower=0,rejectCb5=0,rejectLatch=0;
    uint64_t slotUse[4]={};
    uint64_t useClock=0;
    bool pending=false,disabled=false,powerStopped=false,failed=false;
    /* nm-r10 asynchronous latch state. pendingAsync means the register write is out and the DPU has not
     * consumed it yet; pendingAddr/pendingStride are the values only confirmLiveLatch() is allowed to
     * promote into addr/stride. */
    bool pendingAsync=false;
    uint32_t pendingAddr=0,pendingStride=0;
    uint64_t pendingSince=0;
    unsigned asyncConfirms=0,asyncTimeouts=0;
} live;
unsigned liveCount(){unsigned count=0;for(unsigned n=0;n<4;++n)count+=r127_cb5_occupied(n);return count;}
bool dualLatch(uint32_t addr,bool allowPowerOff){
    PpEpoch e{}; const uint64_t end=nowUs()+50000;
    do {
        if(!allowPowerOff && !powered())return false;
        // Clear the two sticky bits only AFTER the FLUSH. A later read of both bits
        // plus both active-address registers proves the newly submitted surface.
        if(freshDual(e) && sourceActive(addr) && !vr(kD69_ctl[0]+0x18))return true;
        if(e.attempts>=8 && !e.clearedUs)return false;
        IOSleep(1);
    } while(nowUs()<end);
    return false;
}
bool latchLive(uint32_t addr,unsigned stride,bool gop){
    if(!observed() || !activeRoute() || (!gop && !powered()))return false;
    live.pending=true;live.pendingAsync=false;
    for(unsigned i=0;i<2;++i){vw(ssppBases[i]+0x24,stride);vw(ssppBases[i]+0x14,addr);}
    __asm__ volatile("dsb sy" ::: "memory");
    vw(kD69_ctl[0]+0x18,3);
    const uint64_t paceLatchMark=nowUs();
    const bool dualOk=dualLatch(addr,gop);
    pace069(2,nowUs()-paceLatchMark);
    if(!dualOk)return false;
    const uint64_t paceGeometryMark=nowUs();
    const bool geometryOk=visualGeometry(addr,stride);
    pace069(3,nowUs()-paceGeometryMark);
    if(!geometryOk)return false;
    live.addr=addr;live.stride=stride;live.pending=false;
    ++live.latches;
    return true;
}
/* nm-r10 asynchronous DPU latch, nm-r9a Candidate 1 behaviour. The normal direct-flip path writes the two
 * VIG stride/address pairs, the store barrier and CTL+0x018=0x3 and then returns at once. The DPU takes
 * the latch at its own VSYNC, so the wait dualLatch() spends spinning (6,810 us of a 27,619 us frame on
 * nm-r9d) does not belong to the driver. The display owner retry timer confirms the latch 250 us later
 * through r127_display_latch_confirm(), which is non-blocking. restoreLive() (GOP), powerRestoreLive()
 * (screen off) and CB5 slot eviction keep the synchronous latchLive(): they may only retire a slot or
 * drop power after the hardware has provably left it. */
bool dsppFlush(unsigned merge);
bool beginLiveLatch(uint32_t addr,unsigned stride){
    if(live.pending || !observed() || !activeRoute() || !powered())return false;
    live.pending=true;live.pendingAsync=true;
    live.pendingAddr=addr;live.pendingStride=stride;live.pendingSince=nowUs();
    for(unsigned i=0;i<2;++i){vw(ssppBases[i]+0x24,stride);vw(ssppBases[i]+0x14,addr);}
    __asm__ volatile("dsb sy" ::: "memory");
    if (!dsppFlush(3)) vw(kD69_ctl[0]+0x18,3);
    if(!visualGeometry(addr,stride)){live.pending=false;live.pendingAsync=false;return false;}
    return true;
}
/* 1: hardware switched, addr/stride promoted. 0: still settling, ask again. -1: the latch can no longer
 * be trusted and the caller has to restore the GOP. Same evidence dualLatch() accepts, without sleeping:
 * the sticky bits cleared (CTL+0x18 & 3 == 0) and both VIG active-address registers read the new slot. */
int confirmLiveLatch(){
    if(!live.pendingAsync)return 1;
    if(!powered() || !observed() || !activeRoute())return -1;
    if(vr(kD69_ctl[0]+0x18)&3)return 0;
    if(!sourceActive(live.pendingAddr))return 0;
    if(!visualGeometry(live.pendingAddr,live.pendingStride) || !r125_cb5_healthy())return -1;
    live.addr=live.pendingAddr;live.stride=live.pendingStride;
    live.pending=false;live.pendingAsync=false;
    ++live.latches;++live.asyncConfirms;
    return 1;
}
bool restoreLive(){
    if(live.addr==visualGop && sourceActive(visualGop)){
        live.pending=false;
        ++live.restoreSkipped;
        return true;
    }
    if(!latchLive(visualGop,visualGopStride,true)){
        ++live.restoreFails;
        ++live.restoreTimeouts;
        return false;
    }
    ++live.restores;
    return true;
}
bool retireInactiveSlots(){
    if(!sourceActive(visualGop))return false;
    for(unsigned n=0;n<4;++n){
        if(!r127_cb5_occupied(n))continue;
        if(sourceActive(r127_cb5_slot(n)) || !r127_cb5_remove(n))return false;
        ++live.retires;
        live.slotUse[n]=0;
    }
    return true;
}
int availableSlot(IOMemoryDescriptor *memory,unsigned stride){
    for(unsigned n=0;n<4;++n)if(r127_cb5_matches(n,memory,stride)){
        ++live.reuses;live.slotUse[n]=++live.useClock;return int(n);
    }
    int slot=-1;
    for(unsigned n=0;n<4;++n)if(!r127_cb5_occupied(n)){slot=int(n);break;}
    if(slot<0){
        uint64_t oldest=UINT64_MAX;
        for(unsigned n=0;n<4;++n){
            if(sourceActive(r127_cb5_slot(n)))continue;
            if(live.slotUse[n]<oldest){oldest=live.slotUse[n];slot=int(n);}
        }
        if(slot>=0){
            if(!r127_cb5_remove(unsigned(slot)))return -1;
            ++live.retires;live.slotUse[slot]=0;
        }
    }
    if(slot<0 || !r127_cb5_install(unsigned(slot),memory,stride))return -1;
    live.slotUse[slot]=++live.useClock;
    ++live.maps;return slot;
}
bool tryFlipLive(IOMemoryDescriptor *memory,unsigned stride,uint32_t *watermark,uint32_t *epoch,bool &wait){
    ++live.attempts;
    if(live.pendingAsync){
        // nm-r10: one latch may be in flight. Asking for the next one before the DPU consumed the last
        // would overwrite a pending address, so this is a wait, not a rejection.
        ++live.rejectFence;wait=true;return false;
    }
    if(live.disabled || live.failed || !powered()){
        ++live.rejectPower;return false;
    }
    if(!visualDisplayReady() || !activeRoute() || !memory || (stride!=4608 && stride!=4480 && stride!=4416) ||
       !visualGeometry(live.addr,live.stride) || vr(kD69_ctl[0]+0x18)){
        ++live.rejectGeometry;return false;
    }
    if(!sourceActive(live.addr)){++live.rejectBacking;return false;}
    const uint64_t paceCb5=nowUs();
    if(!pdx119_cb5_start(visualGop,bytes126) || !r125_cb5_healthy()){++live.rejectCb5;return false;}
    const uint64_t paceSlot=nowUs();pace069(4,paceSlot-paceCb5);
    int slot=availableSlot(memory,stride);
    if(slot<0){++live.rejectSlot;return false;}
    // This slot owns a wired descriptor throughout physical verification and scanout.
    const uint64_t paceGate=nowUs();pace069(5,paceGate-paceSlot);
    unsigned gpuReason=0;
    const bool gpuReady=r127_gpu_ready(memory,uint64_t(stride)*height126,watermark,epoch,&gpuReason);
    const uint64_t paceLatched=nowUs();pace069(0,paceLatched-paceGate);
    if(!gpuReady){
        if(gpuReason==1){++live.rejectFence;native069_pace[6][1]=native069_pace[6][1]+1;}
        else if(gpuReason==2){++live.rejectBacking;native069_pace[6][2]=native069_pace[6][2]+1;}
        else ++live.rejectGpu;
        native069_pace[6][0]=native069_pace[6][0]+1;
        wait=true;return false;
    }
    const bool latched=beginLiveLatch(r127_cb5_slot(unsigned(slot)),stride) && r125_cb5_healthy();
    pace069(1,nowUs()-paceLatched);
    if(!latched){++live.rejectLatch;native069_pace[7][0]=native069_pace[7][0]+1;return false;}
    live.slotUse[slot]=++live.useClock;
    ++live.flips;return true;
}
bool powerRestoreLive(){
    ++live.restorePower;
    if(!restoreLive() || !retireInactiveSlots()){live.failed=true;return false;}
    // The GOP is on screen and every CB5 slot is retired: nothing is uncertain any more.
    if(live.failed && native_sony_power_recover[3]<4) {live.failed=false;native_sony_power_recover[3]=native_sony_power_recover[3]+1;}
    if(!live.powerStopped){live.powerStopped=true;++live.sleeps;}
    return true;
}
void powerWakeLive(){if(live.powerStopped){live.powerStopped=false;++live.wakes;}}
}
static void pdx4_barrier(){__asm__ volatile("dsb sy" ::: "memory");}
#include "pdx4/Owner.inc"
namespace {
void pdxCapture(){
    if(!pdx4::eng.hw.started && visualDisplayReady() && activeRoute())pdx4::init();
}
bool pdxTick(){
    auto &e=pdx4::eng;
    if(!e.hw.started || (!e.dirty && !e.drain && !e.hw.pendingFlushMask && !pdx4::slotMask))return true;
    if(!pdx4::service(!powered() || fpsRequested || pdx4::requestedStop))return false;
    // A brightness command only needs a quiet FLUSH, exactly like R127. The
    // picture stays; pdx4_flip() holds new frames until the panel is done.
    if(__atomic_load_n(&brightnessRequest,__ATOMIC_ACQUIRE) && (e.hw.pendingFlushMask || e.epoch))return false;
    if(pdx4::requestedStop){
        pdx4::requestedStop=false;
        if(!pdx4::transition(pdx4::switchTarget)){
            e.fail(8);if(pdx4::published)pdx4::faulted();
        }
    }
    if(e.dirty && timer)timer->setTimeoutUS(e.epoch?500:8000);
    return true;
}
}
extern "C" int r127_display_flip(IOMemoryDescriptor *memory,unsigned stride,uint32_t *watermark,uint32_t *epoch){
    struct Call{IOMemoryDescriptor *mem;unsigned stride;uint32_t *watermark,*epoch;bool wait;} c{memory,stride,watermark,epoch,false};
    if(!workloop || !__atomic_load_n(&allowLiveCalls,__ATOMIC_ACQUIRE))return false;
    const IOReturn result=workloop->runAction([](OSObject *,void *arg,void *,void *,void *)->IOReturn{
        auto &c=*static_cast<Call*>(arg);
        if(pdx4::eng.dirty || pdx4::eng.drain){c.wait=true;return kIOReturnNotReady;}
        if(tryFlipLive(c.mem,c.stride,c.watermark,c.epoch,c.wait))return kIOReturnSuccess;
        if(c.wait)return kIOReturnNotReady;
        ++live.rejects;
        if(!restoreLive())live.failed=true;
        return kIOReturnNotReady;
    },IOService::getPlatform(),&c);
    if(result==kIOReturnSuccess)return 1;
    return c.wait?-1:0;
}
extern "C" bool pdx4_blank(){
    if(!workloop)return false;
    return workloop->runAction([](OSObject*,void*,void*,void*,void*)->IOReturn{
        pdx4::blanking=true;
        if(!pdx4::service(true,true) || !restoreLive())return kIOReturnNotReady;
        return kIOReturnSuccess;
    },IOService::getPlatform())==kIOReturnSuccess;
}
extern "C" bool r127_display_fallback(){
    if(!workloop || !__atomic_load_n(&allowLiveCalls,__ATOMIC_ACQUIRE))return true;
    return workloop->runAction([](OSObject *,void *,void *,void *,void *)->IOReturn{
        if(!pdx4::service(true))return kIOReturnNotReady;
        if(native_sony_power_inject) {native_sony_power_inject=native_sony_power_inject-1;live.failed=true;return kIOReturnNotReady;}
        if(restoreLive()) {
            // Our frames have provably left the DPU: direct flips may be tried again, a few times per boot.
            if(live.failed && native_sony_power_recover[3]<4) {live.failed=false;native_sony_power_recover[3]=native_sony_power_recover[3]+1;}
            return kIOReturnSuccess;
        }
        live.failed=true;return kIOReturnNotReady;
    },IOService::getPlatform())==kIOReturnSuccess;
}
/* nm-r10: non-blocking confirmation of the asynchronous latch, run on the same workloop gate as the flip
 * itself. 1 confirmed, 0 still settling, -1 the caller must fall back to the GOP. */
extern "C" int r127_display_latch_confirm(){
    if(!workloop || !__atomic_load_n(&allowLiveCalls,__ATOMIC_ACQUIRE))return -1;
    struct Call {int rc;bool ran;} c{0,false};
    workloop->runAction([](OSObject *,void *arg,void *,void *,void *)->IOReturn{
        auto &c=*static_cast<Call*>(arg);
        c.rc=confirmLiveLatch();c.ran=true;
        return kIOReturnSuccess;
    },IOService::getPlatform(),&c);
    return c.ran?c.rc:0;
}
extern "C" unsigned r127_direct_report(char *out,unsigned capacity,unsigned action){
    if(!out || !capacity || !workloop)return 0;
    struct Call {char *buf;unsigned cap,action,used;} c{out,capacity,action,0};
    workloop->runAction([](OSObject *,void *arg,void *,void *,void *)->IOReturn{
        auto &c=*static_cast<Call*>(arg);bool ok=true;
        if(c.action==1){live.disabled=true;ok=restoreLive();if(!ok)live.failed=true;}
        else if(c.action==2){ok=!live.failed;if(ok)live.disabled=false;}
        else if(c.action)ok=false;
        int n=snprintf(c.buf,c.cap,"DPU_DIRECT direct=%u flips=%u latches=%u maps=%u retires=%u active=%u fault=%08x gfsr=%08x start_writes=%u sleep=%u wake=%u reuse=%u restore_from_direct=%u restore_timeout=%u restore_power=%u restore_skipped_gop=%u reject_fence=%u reject_import=%u reject_geometry=%u reject_slot=%u reject_power=%u reject_gpu=%u reject_cb5=%u reject_latch=%u latch_async=%u/%u rejects=%u restore_fail=%u enabled=%u pending=%u addr=%08x power=%u ok=%u\n",
            live.attempts,live.flips,live.latches,live.maps,live.retires,liveCount(),r125_cb5_faults(0),r125_cb5_faults(1),__atomic_load_n(&liveStarts,__ATOMIC_RELAXED),live.sleeps,live.wakes,live.reuses,live.restores,live.restoreTimeouts,live.restorePower,live.restoreSkipped,live.rejectFence,live.rejectBacking,live.rejectGeometry,live.rejectSlot,live.rejectPower,live.rejectGpu,live.rejectCb5,live.rejectLatch,live.asyncConfirms,live.asyncTimeouts,live.rejects,live.restoreFails,unsigned(!live.disabled && !live.failed),unsigned(live.pending),live.addr,unsigned(powered()),unsigned(ok));
        if(n>0)c.used=unsigned(n)<c.cap?unsigned(n):c.cap-1;
        return kIOReturnSuccess;
    },IOService::getPlatform(),&c);
    return c.used;
}

#include "src/PdxDsppNative.inc"
