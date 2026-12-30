// C49 FIFO-only alternative to the legacy DMA BluetoothProbe.cpp.
#include <IOKit/IOLib.h>
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOService.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IODeviceTreeSupport.h>
#include <libkern/c++/OSData.h>
#include <kern/clock.h>
#include <kern/thread.h>
#include <sys/errno.h>
#include "SonyWcnPower.h"
#include "BluetoothFirmware.h"
#include "include/qbt.h"
#include "include/qbt_geni.h"
#include "include/qbt_transport.h"
#include "Pump.h"
#include "Policy.h"
#include <sys/systm.h>
#ifndef PDX_BT_MODE
#define PDX_BT_MODE 0
#endif
static_assert(PDX_BT_MODE>=0&&PDX_BT_MODE<=3,"bad BT mode");

extern "C" {
bool sm8550_gcc_update32(volatile uint32_t *,uint32_t,uint32_t);
}
namespace pdxbt {
static Vote floorVotes;
}
extern "C" int sony_wcn_power_get(unsigned radio){
    return radio==SONY_WCN_BLUETOOTH&&pdxbt::floorVotes.get(true)?0:ENXIO;
}
extern "C" int sony_wcn_power_put(unsigned radio){
    return radio==SONY_WCN_BLUETOOTH&&pdxbt::floorVotes.put()?0:EINVAL;
}
namespace pdxbt {
struct Window {
    IOMemoryMap *mapping=nullptr;
    volatile uint32_t *p=nullptr;
    bool open(uint64_t addr,unsigned size){
        IODeviceMemory *m=IODeviceMemory::withRange(addr,size);
        if(!m) return false;
        mapping=m->map(kIOMapAnywhere|kIOMapInhibitCache);
        m->release();
        p=mapping?reinterpret_cast<volatile uint32_t *>(mapping->getVirtualAddress()):nullptr;
        return p!=nullptr;
    }
    void close(){if(mapping) mapping->release();mapping=nullptr;p=nullptr;}
    void write(unsigned off,unsigned value){p[off/4]=value;asm volatile("dsb sy":::"memory");}
};
// A branch under hardware clock control (bit 1) reports CLK_OFF while idle.
// Same rule as pdxaudio setupClocks() on this wrapper.
static inline bool stopped(unsigned v){return (v>>31)&&!(v&2);}
static constexpr unsigned kBranch[]={0x233cc,0x233d0,0x233d4,0x23004,0x1e754};
static unsigned rawRx[7]; // byte count, then the first 24 bytes of the ROM version/build/board replies
static unsigned rawClock[11]; // vote, five branches, polls, SE14 RCG before (dfsr, cfg) and after (cmd, cfg)
extern "C" unsigned pdx_bt_clock(unsigned i){
    return i<11?__atomic_load_n(rawClock+i,__ATOMIC_RELAXED):i<18?__atomic_load_n(rawRx+i-11,__ATOMIC_RELAXED):0;
}
struct Board {
    Window gen,tlmm,cc;
    uint64_t us(){uint64_t ns;absolutetime_to_nanoseconds(mach_absolute_time(),&ns);return ns/1000;}
    void delay(unsigned u){if(u>=1000) IOSleep(u/1000);else IODelay(u);}
    bool get(){return !sony_wcn_power_get(SONY_WCN_BLUETOOTH);}
    bool put(){return !sony_wcn_power_put(SONY_WCN_BLUETOOTH);}
    bool clocked=false;
    // QUP2 core and AHB are shared. Only SE6 is private to this UART.
    bool healthy(){return !clocked || (cc.p && (gcc(0x52010)&0x40f)==0x40f && !stopped(gcc(0x1e754)));}
    bool releaseClock(){
        if(!clocked) return true;
        if(!sm8550_gcc_update32(cc.p+0x52010/4,0x400,0)) return false;
        clocked=false;
        return true;
    }
    bool map(){return cc.open(0x100000,0x54000)&&gen.open(0x898000,0x4000)&&tlmm.open(0xf14c000,0x8000);}
    void unmap(){if(!releaseClock()) clocked=false;tlmm.close();gen.close();cc.close();}
    unsigned gcc(unsigned off){return cc.p[off/4];}
    void trace(uint8_t c){ // controller replies only, before any address or link data exists
        const unsigned n=rawRx[0];
        if(n<24) rawRx[1+n/4]|=unsigned(c)<<(24-8*(n&3));
        rawRx[0]=n+1;
    }
    void gccWrite(unsigned off,unsigned v){
        static bool seen;
        if(!seen){seen=true;rawClock[7]=gcc(0x1e774);rawClock[8]=gcc(0x1e764);}
        cc.write(off,v);
        if(off==0x1e760){rawClock[9]=gcc(off);rawClock[10]=gcc(0x1e764);}
    }
    bool clock(){
        if(clocked) return healthy();
        if(!sm8550_gcc_update32(cc.p+0x52010/4,0,0x40f)) return false;
        clocked=true;
        for(unsigned i=0;i<2000;i++){
            bool ready=true;
            rawClock[0]=gcc(0x52010);
            for(unsigned n=0;n<5;n++){
                rawClock[n+1]=gcc(kBranch[n]);
                if(stopped(rawClock[n+1])) ready=false;
            }
            rawClock[6]=i;
            if(ready) return true;
            IODelay(10);
        }
        (void)releaseClock();
        return false;
    }
    void enable(bool on){
        // Window starts at GPIO76. Pin 81 is the only output driven directly.
        static const unsigned active[]={4,5,7,4},idle[]={0,1,3,1};
        tlmm.write(0x5004,0);tlmm.write(0x5000,0x201);
        for(unsigned i=0;i<4;i++) tlmm.write(4096*i,idle[i]);
        IOSleep(100);
        if(on){
            tlmm.write(0x5004,2);IOSleep(60);
            for(unsigned i=0;i<4;i++) tlmm.write(4096*i,active[i]);
        }
    }
    unsigned read(unsigned reg){return gen.p[reg/4];}
    void write(unsigned reg,unsigned v){gen.write(reg,v);}
    static OSData *property(IORegistryEntry *entry,const char *key){
        return OSDynamicCast(OSData,entry->getProperty(key));
    }
    bool address(uint8_t *mac){
        auto chosen=IORegistryEntry::fromPath("/chosen",gIODTPlane);
        if(!chosen) return false;
        OSData *d=property(chosen,"mac-address-bluetooth0");
        if(d&&d->getLength()==6) memcpy(mac,d->getBytesNoCopy(),6);
        else {
            OSData *id=property(chosen,"unique-chip-id");
            if(id&&id->getLength()>=8){
                const uint8_t *p=static_cast<const uint8_t *>(id->getBytesNoCopy());
                uint64_t h=0xcbf29ce484222325ULL;
                unsigned nz=0;
                for(unsigned i=0;i<id->getLength();i++){h=(h^p[i])*0x100000001b3ULL;nz|=p[i];}
                if(nz){
                    for(unsigned i=0;i<6;i++) mac[i]=static_cast<uint8_t>(h>>(8*i));
                    mac[0]=(mac[0]&0xfe)|2;
                }
            }
        }
        chosen->release();
        return !(mac[0]&1)&&(mac[0]|mac[1]|mac[2]|mac[3]|mac[4]|mac[5]);
    }
    bool load(bool patch,unsigned board,uint8_t *&p,size_t &n){
        char name[32];
        if(patch) return !sheng_bt_firmware_read("qca/hmtbtfw20.tlv",&p,&n);
        if(board){
            snprintf(name,sizeof name,"qca/hmtnv20.b%02x",board);
            int rc=sheng_bt_firmware_read(name,&p,&n);
            if(rc!=ENOENT) return rc==0;
        }
        return !sheng_bt_firmware_read("qca/hmtnv20.bin",&p,&n);
    }
    void release(uint8_t *p,size_t n){sheng_bt_firmware_release(p,n);}
};
static Controller<Board> device;
static unsigned once,events[4];
static_assert(sizeof(Stats)%4==0,"word status");
static unsigned snapshot[sizeof(Stats)/4];
static void publish(){
    unsigned words[sizeof(Stats)/4];
    memcpy(words,&device.stats,sizeof words);
    unsigned *dest=snapshot;
    for(unsigned i=0;i<sizeof words/4;i++) __atomic_store_n(dest+i,words[i],__ATOMIC_RELEASE);
}
extern "C" unsigned pdx_bt_stat(unsigned i){
    if(i>=20 && i<24) return __atomic_load_n(events+i-20,__ATOMIC_RELAXED);
    return i<sizeof(Stats)/4?__atomic_load_n(snapshot+i,__ATOMIC_ACQUIRE):0;
}
#if PDX_BT_MODE == 3
#include "Bridge.inc"
#endif
static void worker(void *,wait_result_t){
#if PDX_BT_MODE == 3
    qbt_transport_ops ops={nullptr,kick,power};
    if(libStage!=5||binStage!=5||qbt_transport_init(&ops)){
        device.stats.error=Runtime;publish();
        qbt_transport_boot_result(ENXIO,"",0);
        thread_terminate(current_thread());
        return;
    }
#endif

#if PDX_BT_MODE == 3
    supervise();
#else
    device.stats.error=device.run(PDX_BT_MODE);
    publish();
#endif
    thread_terminate(current_thread());
}
extern "C" void pdx_bt_start(){
    if(!PDX_BT_MODE||__atomic_exchange_n(&once,1u,__ATOMIC_ACQ_REL)) return;
    thread_t th=THREAD_NULL;
    if(kernel_thread_start(worker,nullptr,&th)==KERN_SUCCESS) thread_deallocate(th);
    else {device.stats.error=Runtime;publish();}
}
}
