#pragma once
#include "Controller.h"
namespace pdxbt {
// Only the UART owner calls step. UART.SK transfers byte streams, not H4 packets.
template<class Port> struct Pump {
    Port port;
    uint8_t chunk[512];
    unsigned used=0,count=0;
    Bytes pending;
    size_t sent=0;
    uint64_t blocked=0,outSince=0;
    bool ready=false,wasActive=false;
    template<class IO> Fault step(Controller<IO> &c){
        auto &io=c.se.io;
        uint64_t now=io.us();
        Fault e;
        bool active=port.active();
        if(!active&&wasActive){
            c.output.resync(); count=used=0; ready=false; outSince=0;
            pending={};sent=0;blocked=0;
        }
        wasActive=active;
        for(unsigned i=0;i<2048;i++){
            if(pending.n){
                size_t n=port.deliver(pending.p+sent,pending.n-sent);
                if(n>pending.n-sent) return Runtime;
                sent+=n;
                if(sent!=pending.n){
                    if(!blocked) blocked=now;
                    if(now-blocked>250000) return Timeout;
                    break;
                }
                pending={};sent=0;blocked=0;c.stats.rxFrames++;
            }
            if(!c.se.left&&!(c.se.r(0x804)&0x1ffffff)) break;
            if((e=c.receive(pending,0))) return e;
            if(pending.n&&pending.p[0]==kCmd) return BadFrame;
        }
        if(c.se.failed()) return Fifo;
        if(c.input.idle()) c.fragment=0;
        else if(!c.fragment) c.fragment=now;
        else if(now-c.fragment>250000) return Timeout;
        if(active&&!ready){
            if(used==count){used=0;count=port.take(chunk,sizeof chunk);}
            if(count>sizeof chunk) return Runtime;
            if(used<count){
                Rx x;
                used+=c.output.feed(chunk+used,count-used,x);
                if(x==Rx::Bad||x==Rx::Ibs) return BadFrame;
                ready=x==Rx::Frame;
                if(ready&&c.output.frame().p[0]==kEvt) return BadFrame;
            }
            if(c.output.idle()) outSince=0;
            else if(!outSince) outSince=now;
            else if(now-outSince>250000) return Timeout;
        }
        uint64_t ms=io.us()/1000;
        if(ready){
            unsigned bits=c.ibs.wantTx(ms);
            if((e=c.action(bits))) return e;
            if(bits&IbsLink::kTxReady){
                Bytes f=c.output.frame();
                if((e=c.se.send(f.p,f.n))) return e;
                ready=false;c.stats.txFrames++;
            }
        }
        return c.action(c.ibs.tick(ms,ready||used<count||!c.output.idle()||!c.input.idle()||pending.n));
    }
};
}
