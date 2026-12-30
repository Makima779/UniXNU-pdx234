#define main old_main86
#include "bb84_parity.cpp"
#undef main
#include <cassert>
int main(){
    gNow=60000;
    br76.modeSeen89=1;br76.active89=1;br76.card89=1;br76.tape.ready=1;
    cbq_server_new(&br76.b,9,2,0,109);
    auto c=mkCtlGetCid(1,9);
    br76.host(0,c.data(),(unsigned)c.size());
    unsigned txn=1;
    auto send=[&](unsigned m,std::vector<uint8_t> tlvs){
        auto r=mkQmuxReq(9,1,++txn,m,tlvs);
        unsigned count=br76.count;
        br76.host(0,r.data(),(unsigned)r.size());
        return br76.count>count;
    };
    assert(!send(0x36,{}));
    assert(send(0x31,{1,1,0,3}));
    gVoice86=2;
    assert(send(0x36,{}));
    assert(!send(0x33,{1,2,0,1,15}));
    gVoice86=15;
    assert(send(0x33,{1,2,0,1,15}));
    assert(!send(0x31,{1,1,0,6}));
    assert(!send(0x20,{1,1,0,'0',16,1,0,9}));
    assert(!send(0x20,{1,1,0,'0',16,1,0,11}));
    assert(send(0x29,{1,2,0,1,'#'}));
    assert(!send(0x30,{1,1,0,3})&&!send(0x32,{}));
    br76.stopped91=1;
    assert(!send(0x37,{}));
    br76.stopped91=0;
    br76.voice130=0;
    assert(!send(0x37,{}));
    dumpState("mock86");
    puts("PASS host bridge gating");
}
