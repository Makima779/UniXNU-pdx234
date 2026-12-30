#include "PdxWireFocus.h"
#include "SonyShutter.h"
#include <CoreFoundation/CoreFoundation.h>
#include <os/lock.h>
#include <time.h>
static os_unfair_lock wireLock=OS_UNFAIR_LOCK_INIT;
static WireFocus search;
static bool aimed;
static unsigned aimX=32768,aimY=32768,revision=1,zoomFixed=256;
// LensPosition is a fraction of the calibrated span in millionths.
static int measured=-1,afState=-1;
void pdxAim(unsigned x,unsigned y){
    if(x>65535||y>65535)return;
    os_unfair_lock_lock(&wireLock);
    aimed=true;aimX=x;aimY=y;++revision;if(afState>=0)afState=0;
    os_unfair_lock_unlock(&wireLock);
}
void pdxRescan(){
    os_unfair_lock_lock(&wireLock);++revision;if(afState>=0)afState=0;os_unfair_lock_unlock(&wireLock);
}
void pdxZoom(float z){
    if(!(z>=1.f&&z<=32.f))return;
    os_unfair_lock_lock(&wireLock);zoomFixed=(unsigned)(z*256);os_unfair_lock_unlock(&wireLock);
}
int pdxFocusRead(bool position){
    os_unfair_lock_lock(&wireLock);int v=position?measured:afState;os_unfair_lock_unlock(&wireLock);return v;
}
// c43: a window is news only when it moved; asking again for the same place while a scan runs does not start it over.
static uint64_t scanAt;
bool pdxFocusNow(bool moved){
    const uint64_t now=clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
    os_unfair_lock_lock(&wireLock);
    const bool busy=afState==0&&now-scanAt<2500000000ull,go=moved||!busy;
    if(go){scanAt=now;++revision;if(afState>=0)afState=0;}
    os_unfair_lock_unlock(&wireLock);
    return go;
}
static void wireClear(){
    os_unfair_lock_lock(&wireLock);
    measured=afState=-1;search={};aimed=false;aimX=aimY=32768;zoomFixed=256;++revision;
    os_unfair_lock_unlock(&wireLock);
}
static void wireSample(io_connect_t port,const PdxCamLiveFrame *f,const uint8_t *pixels){
    os_unfair_lock_lock(&wireLock);
    unsigned x=aimX,y=aimY,ver=revision,z=zoomFixed;
    bool rescan=ver!=search.serial;
    const bool wantTile=aimed && (rescan || !search.af.stage || search.af.spatial);
    unsigned target=(!rescan&&afState==0&&search.target>=0&&search.target<=1023)?(unsigned)search.target+1:0;
    os_unfair_lock_unlock(&wireLock);
    AfRoi roi={pixels,f->bytes,f->stride,f->width,f->height,0,0,0,0,6,1};
    uint32_t score=0;
    if(!wireRoi(roi,x,y,f->flip,z)||af_tenengrad(&roi,&score))return;
    uint64_t in[]={f->sequence,score|((uint64_t)rescan<<32)|((uint64_t)target<<33)};
    WireReply r={};size_t n=sizeof r;
    if(IOConnectCallMethod(port,PDX_CAM_LIVE_WIRE,in,2,nullptr,0,nullptr,nullptr,&r,&n)||n!=sizeof r){wireClear();return;}
    const unsigned centerScore=(!r.rc && r.armed==1 && (r.sensor==563||r.sensor==888))?wireCenter(roi):0;
    const unsigned tile=wantTile && centerScore ? wireTile(roi) : 0;
    os_unfair_lock_lock(&wireLock);
    if(r.events&SH_FOCUS){search.hold=1;search.target=-1;++revision;}
    if(r.events&(SH_UP|SH_UNLOCK))search.hold=0;
    int before=afState;
    if(ver==revision){
        afState=wireFocusStep(search,r,ver,score,f->mean,centerScore,tile);
        measured=afState>=0&&r.high>r.low?(r.position-r.low)*1000000/(r.high-r.low):-1;
        if(afState<0)search.serial=ver;
    }
    bool changed=before!=afState;
    os_unfair_lock_unlock(&wireLock);
    CFNotificationCenterRef center=CFNotificationCenterGetDarwinNotifyCenter();
    if(changed)CFNotificationCenterPostNotification(center,CFSTR("org.unixnu.camera.af.state"),nullptr,nullptr,true);
    if(r.events&SH_SHOT)CFNotificationCenterPostNotification(center,CFSTR("org.unixnu.camera.key"),nullptr,nullptr,true);
    if(r.events)os_log_error(OS_LOG_DEFAULT,"C40 keys=%u epoch=%u",r.events,r.epoch);
}
