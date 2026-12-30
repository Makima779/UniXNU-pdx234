// PDX234, GENI UART FIFO. No DMA domain, wrapper reset or shared-bus unvote.
#pragma once
#include <stdint.h>
#include <stddef.h>
#include "include/qbt_geni_regs.h"
namespace pdxbt {
enum Fault { OK, Power, Mapping, Clock, Protocol, Busy, Fifo, Timeout, BadFrame,
             Rejected, WrongChip, Image, Sleep, Runtime, Health, Address, Stopped };
struct Vote {
    // C49 keeps its original WLAN RPMh votes for the life of the kernel.
    // Adopt that permanent floor. Never restore, reprogram or unvote it.
    unsigned users=0;
    bool get(bool ready) {
        if (!ready) return false;
        unsigned n=__atomic_load_n(&users,__ATOMIC_RELAXED);
        while(n!=~0u)
            if(__atomic_compare_exchange_n(&users,&n,n+1,false,__ATOMIC_ACQ_REL,__ATOMIC_RELAXED)) return true;
        return false;
    }
    bool put() {
        unsigned n=__atomic_load_n(&users,__ATOMIC_RELAXED);
        while(n)
            if(__atomic_compare_exchange_n(&users,&n,n-1,false,__ATOMIC_ACQ_REL,__ATOMIC_RELAXED)) return true;
        return false;
    }
};
template<class IO> struct Se14 {
    IO io;
    unsigned tx=0,rx=0,shift=0,left=0;
    bool owned=false;
    uint32_t r(unsigned reg) { return io.read(reg); }
    void w(unsigned reg,uint32_t value) { io.write(reg,value); }
    bool wait(unsigned reg,unsigned mask,unsigned value,unsigned usec) {
        auto until=io.us()+usec;
        do {
            if((r(reg)&mask)==value) return true;
            io.delay(5);
        } while(io.us()<until);
        return false;
    }
    bool failed() {
        return (r(G_M_IRQ)&0x3300000e) || (r(G_S_IRQ)&(G_LINE_ERRORS|G_CMD_ERRORS));
    }
    bool cancel(bool master) {
        unsigned active=master?G_M_ACTIVE:G_S_ACTIVE,ctrl=master?G_M_CTRL:G_S_CTRL;
        if(!(r(G_STATUS)&active)) return true;
        w(ctrl,G_CANCEL);
        if(wait(G_STATUS,active,0,10000)) return true;
        w(ctrl,G_ABORT);
        return wait(G_STATUS,active,0,10000);
    }
    Fault stop() {
        if(!owned) return OK;
        w(G_MANUAL_RFR,G_RFR_OFF);
        bool m=cancel(true),s=cancel(false);
        if(m&&s){
            for(unsigned i=0;i<rx && (r(0x804)&0x1ffffff);++i) (void)r(0x780);
            w(G_S_CLEAR,~0u);w(G_M_CLEAR,~0u);
        }
        left=shift=0;
        owned=false;
        return m&&s?OK:Stopped;
    }
    // GCC UART14 source, sequence and values from UniXNU-sm8550-common
    // kits/Sm8550Platform/Sm8550GeniUart.c (BSD-2-Clause-Patent) and gcc-sm8550.c
    // ftbl_gcc_qupv3_wrap2_s6_clk_src. The boot loader provisions no usable DFS level
    // here. SE14 alone uses this RCG. No PLL, branch or other SE is changed.
    bool source(unsigned baud,unsigned &hz) {
        unsigned m,n;
        if(baud==115200){m=384;n=15625;hz=7372800;}
        else if(baud==3200000){m=64;n=375;hz=51200000;}
        else return false;
        const unsigned root=0x1e760;
        io.gccWrite(root+0x14,io.gcc(root+0x14)&~1u);
        if(io.gcc(root+0x14)&1) return false;
        io.gccWrite(root+8,(io.gcc(root+8)&~0xffffu)|m);
        io.gccWrite(root+12,(io.gcc(root+12)&~0xffffu)|(~(n-m)&0xffffu));
        io.gccWrite(root+16,(io.gcc(root+16)&~0xffffu)|(~n&0xffffu));
        io.gccWrite(root+4,(io.gcc(root+4)&~0x10371fu)|1u|(6u<<8)|(2u<<12));
        io.gccWrite(root,io.gcc(root)|1u);
        for(unsigned i=0;i<1000;i++){
            if(!(io.gcc(root)&1)) return true;
            io.delay(1);
        }
        return false;
    }
    Fault speed(unsigned baud) {
        if(!cancel(false)) return Timeout;
        unsigned hz=0;
        if(!source(baud,hz)) return Clock;
        const unsigned div=hz/(baud*16);
        for(unsigned i=0;i<rx && (r(0x804)&0x1ffffff);++i) (void)r(0x780);
        left=shift=0;
        w(G_S_CLEAR,~0u);
        w(G_CLK_SEL,0);
        w(G_M_CLK,div*16+1); w(G_S_CLK,div*16+1);
        w(G_S_CMD,(1u<<27)|(1u<<7));
        if(!wait(G_STATUS,G_S_ACTIVE,G_S_ACTIVE,2000)) return Timeout;
        w(G_MANUAL_RFR,0);
        return OK;
    }
    Fault start() {
        if(((r(G_FW_REV)>>8)&255)!=2) return Protocol;
        if(r(G_STATUS)&(G_M_ACTIVE|G_S_ACTIVE)) return Busy;
        unsigned a=r(0xe24),b=r(G_HW_PARAM1);
        tx=(a>>16)&255; rx=(b>>16)&255;
        if(tx<4||rx<4||((a>>24)&63)!=32||((b>>24)&63)!=32) return Fifo;
        owned=true;
        struct Setting { uint32_t reg,value; };
        static constexpr Setting disable[]={
            {G_IRQ_EN,0},
            {G_GSI_EVENT,0},
            {G_M_IRQ_EN,0},
            {G_S_IRQ_EN,0},
            {G_M_CLEAR,~0u},
            {G_S_CLEAR,~0u},
        };
        for(const auto &item:disable) w(item.reg,item.value);
        w(G_CGC,r(G_CGC)|127); w(G_OUTPUT,127); w(G_FORCE_DEFAULT,1);
        w(G_DMA_MODE,0); w(G_DMA_IF_EN,r(G_DMA_IF_EN)&~1u);
        static constexpr Setting format[]={
            {G_MANUAL_RFR,G_RFR_OFF},
            {G_LOOPBACK,0},
            {G_TX_PACK0,0x4380e},
            {G_RX_PACK0,0x4380e},
            {G_TX_PACK1,0xc3e0e},
            {G_RX_PACK1,0xc3e0e},
            {G_BYTE_GRAN,0},
            {G_TX_WORD,8},
            {G_RX_WORD,8},
            {G_TX_STOP,0},
            {G_TX_PARITY,0},
            {G_RX_PARITY,0},
            {G_TX_CFG,0},
            {G_RX_CFG,0},
            {G_RX_STALE,160},
            {G_RX_WM,2},
        };
        for(const auto &item:format) w(item.reg,item.value);
        w(G_RX_RFR_WM,rx-2);
        return speed(115200);
    }
    Fault send(const uint8_t *p,size_t n) {
        if(!owned||!p||!n||n>4101) return Fifo;
        if(!wait(G_STATUS,G_M_ACTIVE,0,20000)) return Timeout;
        if(failed()) return Fifo;
        w(G_M_CLEAR,~0u); w(G_TX_LEN,n); w(G_M_CMD,1u<<27);
        auto end=io.us()+100000;
        while(n){
            if(failed()) return Fifo;
            if(io.us()>=end) return Timeout;
            unsigned count=r(G_TX_FIFO_STATUS)&0x0fffffff;
            if(count>tx) return Fifo;
            if(count==tx){io.delay(3);continue;}
            uint32_t word=0;
            for(unsigned j=0;j<4&&n;j++,n--) word|=uint32_t(*p++)<<(8*j);
            w(0x700,word);
        }
        if(!wait(G_M_IRQ,1,1,100000)||!wait(G_STATUS,G_M_ACTIVE,0,10000)) return Timeout;
        return failed()?Fifo:OK;
    }
    int readByte() {
        if(!left){
            if(failed()) return -1;
            unsigned stat=r(0x804),words=stat&0x1ffffff,valid=(stat>>28)&7;
            if(!words) return 0;
            if(words>rx||((stat>>31)&&valid>4)) return -1;
            left=words==1&&(stat>>31)&&valid?valid:4;
            shift=r(0x780);
        }
        int b=shift&255; shift>>=8; --left;
        return b+1;
    }
};
}
