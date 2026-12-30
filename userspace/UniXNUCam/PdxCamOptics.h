#pragma once
#include "PdxCamLiveV2.h"
// Approximate full-frame equivalents. Horizontal FOV in the 4:3 output,
// 2 atan(34.6 / (2 f)). User-facing ratios follow the requested steps.
struct PdxOptics {const char *name,*uid,*sensor,*hex;float zoom,mm,fov;};
static const PdxOptics pdxOptics[]={
    {"Front Camera","org.unixnu.cam.front","IMX663","0x0663",1,21.4f,78},
    {"Back Ultra Wide Camera","org.unixnu.cam.ultra","IMX563","0x0563",0.5f,12,110.5f},
    {"Back Camera","org.unixnu.cam.back","IMX888","0x0888",1,24,71.6f},
    {"Back Telephoto Camera","org.unixnu.cam.tele","IMX650","0x0650",3.5f,84,23.3f}
};

// 24A446 CAMCaptureDevicePosition is not AVCaptureDevicePosition.
// CAMCaptureConversions at 0x1bea0b3c0 maps CAM 0/1/2 to AV 1/2/2.
// CAMDebugStringForCaptureDevice at 0x1beb27134 indexes the device table.
enum : long long { PdxCamBack=0, PdxCamBackAuto=0, PdxCamBackWide=2, PdxCamBackWideDual=6 };
static inline bool pdxCamRear(long long position){return position==PdxCamBack;}
// 24A446 may select BackWideDual before the graph is built. That composite
// is absent in the physical-only D27 list, so choose its wide port directly.
static inline long long pdxPreferredPhysical(long long position,long long device){
    return pdxCamRear(position)&&device==PdxCamBackWideDual?PdxCamBackWide:device;
}
static inline double pdxDefaultZoom(double zoom,long long position,long long device,long long custom,bool forced){
    const bool wide=device==PdxCamBackAuto||device==PdxCamBackWide||device==PdxCamBackWideDual;
    return pdxCamRear(position)&&wide&&!custom&&!forced&&zoom==2.0?1.0:zoom;
}
