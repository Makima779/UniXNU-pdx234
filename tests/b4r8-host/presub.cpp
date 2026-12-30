#include <cassert>
#include <cstdint>
#include <cstdio>

static unsigned native_data_persist_state = 2, native_data_persist_header = 0, native_data_persist_errors = 0;
struct Bridge76 {
    static constexpr unsigned ImssDone128 = 3;
    unsigned sahOpens93 = 1, cycles96 = 0, resetRequest92 = 0, lastResetReq132 = 0;
    unsigned down95 = 0, restart94 = 0, stopped91 = 0;
    unsigned firstPush92 = 0, firstConfig92 = 0, abort91[2] = {}, firstReset91 = 0, absent90 = 0;
    unsigned reg101 = 1, modeSeen89 = 1, mode89 = 0, live = 2, imssEn128 = 1;
    struct { unsigned stage = 3, closed = 1, setHave = 1, setRes = 0, setErr = 0; } imss128;
    unsigned ddsSwitching132 = 0, dsdsEn132 = 1, imsEn129 = 1;
    unsigned lpaWrite = 0, lpaIdle = 0, voice = 0;
    struct { unsigned reg = 1; } subNet132[2];
    unsigned nasRealLive128() const { return live; }
    bool lpaWriteOrActive136b() const { return lpaWrite != 0; }
    bool lpaIdleBatch136b() const { return lpaIdle != 0; }
    bool voiceBusy132() const { return voice != 0; }
} br76;

#include "unit.inc"
int main() {
    unsigned sub = 0;
    assert(ccTimeReady126(58000u, &sub) && sub == (1u << 16));
    br76.lpaIdle = 1;
    assert(ccStable126() && ccTimeReady126(58000u, &sub) && sub == ((1u << 16) | (1u << 17)));
    br76.lpaIdle = 0;
    br76.lpaWrite = 1;
    assert(!ccStable126() && !ccTimeReady126(58000u, &sub) && (sub & (1u << 12)));
    assert(ccTimeReady126(76000u, &sub) && (sub & (1u << 12)) && !(sub & (1u << 16)));
    br76.lpaWrite = 0;
    br76.live = 1;
    assert(!ccTimeReady126(63420u, &sub) && (sub & (1u << 9)));
    br76.live = 2;
    br76.sahOpens93 = 2; assert(!ccTimeReady126(58000u, &sub) && (sub & (1u << 0))); br76.sahOpens93 = 1;
    br76.cycles96 = 1; assert(!ccTimeReady126(58000u, &sub) && (sub & (1u << 1))); br76.cycles96 = 0;
    br76.resetRequest92 = 1; assert(!ccTimeReady126(58000u, &sub) && (sub & (1u << 2))); br76.resetRequest92 = 0;
    br76.stopped91 = 6; assert(!ccTimeReady126(58000u, &sub) && (sub & (1u << 3))); br76.stopped91 = 0;
    native_data_persist_state = 1; assert(!ccTimeReady126(58000u, &sub) && (sub & (1u << 4))); native_data_persist_state = 2;
    br76.firstPush92 = 1; assert(!ccTimeReady126(58000u, &sub) && (sub & (1u << 5))); br76.firstPush92 = 0;
    br76.firstReset91 = 1; assert(!ccTimeReady126(58000u, &sub) && (sub & (1u << 6))); br76.firstReset91 = 0;
    br76.reg101 = 0; assert(!ccTimeReady126(58000u, &sub) && (sub & (1u << 7))); br76.reg101 = 1;
    br76.mode89 = 1; assert(!ccTimeReady126(58000u, &sub) && (sub & (1u << 8))); br76.mode89 = 0;
    br76.imss128.setErr = 1; assert(!ccTimeReady126(58000u, &sub) && (sub & (1u << 10))); br76.imss128.setErr = 0;
    br76.ddsSwitching132 = 1; assert(!ccTimeReady126(58000u, &sub) && (sub & (1u << 11))); br76.ddsSwitching132 = 0;
    br76.voice = 1; assert(!ccTimeReady126(58000u, &sub) && (sub & (1u << 13))); br76.voice = 0;
    br76.imsEn129 = 0; assert(!ccTimeReady126(58000u, &sub) && (sub & (1u << 14))); br76.imsEn129 = 1;
    br76.subNet132[0].reg = 0; assert(!ccTimeReady126(58000u, &sub) && (sub & (1u << 15))); br76.subNet132[0].reg = 1;
    puts("PASS Task A preSub: all 18 bits verified (idle SessBatch informational only, write/NAS<2 block)");
    return 0;
}
