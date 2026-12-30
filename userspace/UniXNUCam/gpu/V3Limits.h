#pragma once
#include "PdxGpuStrip.h"
#include <algorithm>
#include <cmath>
#include <cstdint>
// All coordinates use the uncropped native sensor grid. The scaler owns the final crop.
struct V3Window {int left,top;};
inline V3Window v3Window(int w,int h,float factor){
    float z=std::isfinite(factor)?std::clamp(factor,1.f,16.f):1.f;
    // Round outward to a Bayer cell, plus 32 px for flow, guide and pyramid context.
    return {std::max(0,(int((w-w/z)*.5f)-32)&~1),std::max(0,(int((h-h/z)*.5f)-32)&~1)};
}
constexpr uint64_t kV3PeakMB=550;       // v36: nothing is allocated that would take the process there
struct V3Strip {
    int rows,cap;
    int take(int remain)const{return std::min(remain,rows);}
    bool advance(int used,double ms){
        if(!std::isfinite(ms)||ms<0||ms>450)return false;
        // v36: the short rest at the end of a pass says little; the pace is kept for the next pass unless even the rest was slow.
        if(used<rows&&ms<=PDX_STRIP_MS)return true;
        rows=std::min(cap,pdx_strip_next(used,ms));
        return true;
    }
};
inline V3Strip v3Limit(bool sr,bool search,bool block,bool sharp){
    // v36: the time a strip took decides, not the cap: with 128 rows most strips were over in 3 to 8 ms and cost a round trip of 1 to 2 ms each.
    if(sr)return {8,128};
    if(search)return {8,512};
    if(block)return {PDX_STRIP_FIRST_TEAM,192};
    if(sharp)return {8,64};
    return {PDX_STRIP_FIRST_TEAM,2048};
}
inline bool v3CanReserve(uint64_t measured,uint64_t next){
    constexpr uint64_t usable=(kV3PeakMB-6)*1048576;
    return measured>0 && measured<=usable && next<=usable-measured;
}
// All transitions under the GPU owner's lock. Only the serial compiler publishes a stage.
struct V3Boot {
    enum Stage : unsigned {Idle,Starting,Preview,Basic,Photo,HDR};
    Stage stage=Idle;
    bool pending=false;
    uint64_t next=0;
    bool request(uint64_t clock,bool dead){
        if(dead || pending || stage!=Idle || clock<next)return false;
        stage=Starting;pending=true;return true;
    }
    void retry(uint64_t clock,uint64_t delay){stage=Idle;pending=false;next=clock+delay;}
    void publish(Stage s){if(pending&&s>stage)stage=s;}
    void done(bool hdr){if(hdr)publish(HDR);pending=false;}
    bool waitPhoto(uint64_t now,uint64_t deadline)const{return pending&&stage<Basic&&now<deadline;}
    bool waitMerge(uint64_t now,uint64_t deadline)const{return pending&&now<deadline;}
};
