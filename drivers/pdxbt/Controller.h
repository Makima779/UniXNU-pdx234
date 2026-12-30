#pragma once
#include "Se14.h"
#include "bt/PdxBtHciCore.h"
namespace pdxbt {
using namespace pdx;
using namespace pdx::bt;
struct Stats {
    unsigned phase=0, error=0, soc=0, rom=0, board=0, baud=0, segments=0,
        cc=0, vendor=0, progress=0, resets=0, rxFrames=0, txFrames=0, health=0,
        clean=0, votes=0, buildBytes=0, wrapper=0, lib=0, bin=0;
};
// Exactly one worker owns both parsers and IBS. Other threads only signal work.
template<class IO> struct Controller {
    Se14<IO> se;
    H4Parser<4101> input,output;
    IbsLink ibs;
    Version ver;
    Stats stats;
    uint8_t cmd[kMaxCommand], mac[6]={};
    uint64_t fragment=0;
    bool sleepAllowed=false;
    Fault action(unsigned bits){
        if(bits&IbsLink::kClockOn){
            sleepAllowed=false;
            if(!se.io.clock()) return Clock;
        }
        if(bits&IbsLink::kDead) return Sleep;
        if(bits&IbsLink::kClockOff) sleepAllowed=true; // owner gates after FIFO drains
        if(!(bits&(IbsLink::kSendAck|IbsLink::kSendWake|IbsLink::kSendSleep))) return OK;
        uint8_t c=bits&IbsLink::kSendAck?kWakeAck:bits&IbsLink::kSendWake?kWake:kSleep;
        return se.send(&c,1);
    }
    Fault receive(Bytes &frame,uint64_t end){
        frame={};
        do {
            int b=se.readByte();
            if(b<0) return Fifo;
            if(!b){
                if(!end) return OK;
                se.io.delay(10);
                continue;
            }
            uint8_t c=b-1;
            if(stats.phase==3) se.io.trace(c);
            Rx state;
            input.feed(&c,1,state);
            if(state==Rx::Bad) return BadFrame;
            if(state==Rx::Ibs){
                // During ROM probing never emit IBS or any command beyond the allowlist.
                if(stats.phase<8) return BadFrame;
                Fault e=action(ibs.onByte(c,se.io.us()/1000));
                if(c==kSleep && ibs.tx()==IbsLink::Tx::Asleep) sleepAllowed=true;
                if(e) return e;
            }
            if(state==Rx::Frame){frame=input.frame();return OK;}
        } while(se.io.us()<end);
        return end?Timeout:OK;
    }
    Fault query(uint8_t sub){
        size_t n=encodeEdlQuery(cmd,sizeof cmd,sub);
        Fault e=se.send(cmd,n);
        if(e) return e;
        uint64_t end=se.io.us()+1000000;
        do {
            Bytes f;
            if((e=receive(f,end))) return e;
            Bytes result=edlResult(f,sub);
            if(!result.p){
                if(commandComplete(f,kOpEdl).p) return Rejected;
                continue; // e.g. late baud report
            }
            if(sub==kEdlVersion){
                // result.p[0] precedes the 12 version bytes. btqca.c qca_read_soc_version()
                // skips it unread for WCN3991 and later; the controller does not send zero.
                if(!parseVersion(f,ver)) return BadFrame;
                stats.soc=ver.soc>65535?ver.soc:ver.socVersion();
                stats.rom=ver.rom;
                if(stats.soc!=kSocWcn7850V2||ver.rom!=0x200||ver.product!=0x19) return WrongChip;
                ver.soc=0x4017; // normalize full and split ROM encodings for M3
            }else if(sub==kEdlBuild){
                if(!result.n||!result.p[0]||result.p[0]>result.n-1) return BadFrame;
                stats.buildBytes=result.p[0];
            }else{
                uint16_t id;
                if(!parseBoardId(f,id)||(result.p[0]!=0&&result.p[0]!=2)) return BadFrame;
                stats.board=id;
            }
            return OK;
        }while(se.io.us()<end);
        return Timeout;
    }
    Fault download(Bytes file,uint8_t mode){
        Downloader d;
        if(!d.begin(file,mode)) return Image;
        while(d.state()!=Downloader::State::Done){
            size_t n=d.poll(se.io.us()/1000,cmd,sizeof cmd);
            if(!n) return Rejected;
            Fault e=se.send(cmd,n);
            if(e) return e;
            stats.segments++;
            uint64_t end=se.io.us()+2000000;
            bool wait=d.state()==Downloader::State::WaitAck;
            // Drain queued progress even when the patch suppresses intermediate ACKs.
            for(unsigned i=0;i<512;i++){
                Bytes f;
                if((e=receive(f,wait?end:0))) return e;
                if(!f.n){
                    if(!wait&&!input.idle()) continue;
                    break;
                }
                Bytes cc=commandComplete(f,kOpEdl);
                bool vs=f.n>=6&&f.p[0]==4&&f.p[1]==255&&!f.p[3]&&f.p[4]==4;
                if(cc.n>=2&&cc.p[1]==kEdlTlv&&(cc.p[0]==0x10||cc.p[0]==0x11||cc.p[0]==1)&&mode==kSkipBoth){
                    stats.progress++;continue;
                }
                if(!wait){if(cc.p||vs) return Rejected;continue;}
                if(!vs&&!cc.p) continue;
                if(!d.onFrame(f)||d.state()==Downloader::State::Failed) return Rejected;
                if(vs) stats.vendor++; else stats.cc++;
                // Some ROMs send VSE followed by CC. Consume its companion here.
                if(vs){
                    Bytes second;
                    e=receive(second,se.io.us()+3000);
                    if(e==Timeout&&input.idle()) break;
                    if(e) return e;
                    Bytes extra=commandComplete(second,kOpEdl);
                    if(!extra.p||extra.p[0]||(extra.n>1&&extra.p[1]!=4&&extra.p[1]!=kEdlTlv)) return Rejected;
                    stats.cc++;
                }
                break;
            }
            if(d.state()==Downloader::State::WaitAck) return Timeout;
        }
        return OK;
    }
    Fault load(){
        uint8_t *p=nullptr,*n=nullptr;
        size_t np=0,nn=0;
        Fault e=Image;
        if(!se.io.load(true,0,p,np)) return Image;
        if(se.io.load(false,stats.board,n,nn)){
            PatchInfo info;
            NvmInfo tags;
            if(parsePatch({p,np},info)&&rd24(p+1)==np-4&&patchMatches(info,ver)&&
               nn>=4&&rd24(n+1)==nn-4&&patchNvm(n,nn,3200000,tags)&&tags.sleep){
                // Only the private, verified RAM copy. Require a unique address tag.
                unsigned found=0;
                for(size_t i=4;i<nn;i+=12+rd16(n+i+2)){
                    if(rd16(n+i)!=2) continue;
                    if(rd16(n+i+2)!=6){found=2;break;}
                    for(unsigned j=0;j<6;j++) n[i+12+j]=mac[5-j];
                    found++;
                }
                if(found==1){
                    stats.phase=5;
                    e=download({p,np},info.mode);
                    if(!e){stats.phase=6;e=download({n,nn},kAckAll);}
                }
            }
            se.io.release(n,nn);
        }
        se.io.release(p,np);
        return e;
    }
    Fault boot(unsigned mode){
        if(!mode||mode>3) return OK;
        input.resync();output.resync();ibs.reset();fragment=0;
        sleepAllowed=false;stats.clean=stats.error=stats.wrapper=0;
        stats.phase=1;
        if(!se.io.get()) return Power;
        stats.votes=1;
        if(!se.io.map()) return Mapping;
        if(!se.io.clock()) return Clock;
        stats.wrapper=1;
        Fault e=se.start();
        if(e) return e;
        stats.phase=2;stats.baud=115200;
        se.io.enable(true);
        // RX ran while its pad was still a GPIO, so reset produced stray bytes. Restart it
        // on the switched pads, the order UniXNU-sheng BluetoothProbe.cpp powerOn() uses.
        if((e=se.speed(115200))) return e;
        input.resync();
        se.w(G_M_CLEAR,~0u);
        stats.phase=3;
        if((e=query(kEdlVersion))||(e=query(kEdlBuild))||(e=query(kEdlBoard))||mode==1) return e;
        if(!se.io.address(mac)) return Address;
        stats.phase=4;
        se.w(G_MANUAL_RFR,G_RFR_OFF);
        se.w(G_TX_CFG,2);
        if((e=se.send(cmd,encodeBaud(cmd,sizeof cmd,3200000)))) return e;
        se.io.delay(1000);
        se.w(G_TX_CFG,0);
        if((e=se.speed(3200000))) return e;
        stats.baud=3200000;
        se.io.delay(10000);
        if((e=query(kEdlVersion))||(e=load())) return e;
        stats.phase=7;
        if((e=se.send(cmd,encodeReset(cmd,sizeof cmd)))) return e;
        uint64_t end=se.io.us()+2000000;
        do {
            Bytes f;
            if((e=receive(f,end))) return e;
            Bytes result=commandComplete(f,kOpReset);
            if(!result.p) continue;
            if(result.n!=1||result.p[0]) return Rejected;
            stats.resets++; stats.phase=8; ibs.reset(); return OK;
        }while(se.io.us()<end);
        return Timeout;
    }
    Fault close(Fault reason){
        if(stats.votes){
            Fault stop=se.stop();
            if(stats.phase>=2) se.io.enable(false);
            se.io.unmap();stats.wrapper=0;
            if(!se.io.put()) stop=Power;
            else stats.votes=0;
            stats.health=se.io.healthy();
            stats.clean=stop;
            if(!reason) reason=stop?stop:stats.health?OK:Health;
        }
        stats.error=reason;
        return reason;
    }
    Fault run(unsigned mode){
        Fault e=boot(mode);
        if(!e&&mode==3) {
            if(se.io.healthy()) return OK;
            e=Health;
        }
        return close(e);
    }
};
}
