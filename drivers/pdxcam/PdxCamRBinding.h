#pragma once
#include "PdxCamRBus.h"
#include "PdxCamRFirmware.h"
/* Internal ABI only. Bytes are bounded views into the resident, immutable
 * module owner's data, never a command payload. No flash or TA transport. */
enum { PDXR_AF=1,PDXR_DW=2 };
typedef struct { const uint8_t *bytes; size_t length; } PdxRView;
typedef struct { uint16_t lo,hi; } PdxRRange;
typedef struct {
    unsigned sensor;
    PdxRView factory,center,gyro;
    PdxRView q12; /* ten approved register bytes, no fallback */
    unsigned servo; /* expected mode from the owner, never inferred */
    PdxRRange limits[2]; /* owner-qualified X,Y or zoom,focus */
    uint32_t zoom,focus; /* resolved for current optics by module owner */
    void *ctx;
    /* Confirm the bound module in this power epoch. Read-only. On 888
     * supply the four bytes read through Sony's SPI calibration aperture
     * at 40cc. On 650 confirm the DSP/servo and tracking prerequisites for this
     * power epoch. Never access a secondary bus. Fail if not prepared. */
    int (*attest)(void*,unsigned,uint8_t revision[4]);
} PdxRCal;
typedef struct { uint16_t chip,module,calib,fw; } PdxRLgit;
static inline unsigned pdxRBe16(const uint8_t *p){
    return ((unsigned)p[0]<<8)|p[1];
}
static inline uint32_t pdxRBe(const uint8_t *p){
    return (pdxRBe16(p)<<16)|pdxRBe16(p+2);
}
static inline uint32_t pdxRLe(const uint8_t *p){
    return (uint32_t)p[0]|((uint32_t)p[1]<<8)|((uint32_t)p[2]<<16)|((uint32_t)p[3]<<24);
}
static inline int pdxRNonblank(const uint8_t *p,unsigned n){
    unsigned nz=0,nf=0;
    for(unsigned j=0;j<n;j++){nz|=p[j];nf|=255u-p[j];}
    return nz&&nf;
}
/* ResourceMgr::readAndParseCalibrationData... @15d514,15f5d8.
 * Both loops use cmn w10, #0x1d and b.hi from a counter of -0x6c.
 * Offsets here are relative to the raw region, not CalibrationDataItem. */
static inline unsigned pdxRSum(const uint8_t *p,unsigned n,int skip){
    unsigned s=0;
    for(unsigned j=0;j<n;j++)if(!skip||j<0x50||j>=0x6c)s+=p[j];
    return s&65535u;
}
static inline int pdxRFactory(unsigned id,PdxRView v){
    const uint8_t *d=v.bytes;
    const unsigned n=id==888?0x5650:id==650?0x5000:0;
    if(!d||!n||v.length!=n)return -PDX_CAM_EPERM;
    const char *name=kPdxCamModules[id==888?0:1].module_name;
    for(unsigned j=0;j<8;j++)if(d[j]!=(uint8_t)name[j])return -PDX_CAM_EPERM;
    if(pdxRBe16(d+0x50)!=pdxRSum(d,id==888?0x1500:0x1700,1))return -PDX_CAM_EPERM;
    if(id==888){
        if(!pdxRNonblank(d+0x1500,0x6f)||pdxRBe16(d+0x1575)!=pdxRSum(d+0x1500,0x6f,0))
            return -PDX_CAM_EPERM;
    }else{
        /* @15f73c,15f864,15f96c,15fa70,15fb98,15fcc0,15fdd0 */
        static const uint16_t checks[][3]={
            {0x206c,0x5b0,0x2050},{0x3580,16,0x36a0},{0x3590,16,0x36a2},
            {0x35a0,40,0x36a4},{0x35f0,40,0x36a8},
            {0x3640,48,0x36ac},{0x3670,48,0x36ae}};
        for(unsigned j=0;j<REAR_N(checks);j++){
            const uint16_t *r=checks[j];
            if(!pdxRNonblank(d+r[0],r[1])||pdxRBe16(d+r[2])!=pdxRSum(d+r[0],r[1],0))
                return -PDX_CAM_EPERM;
        }
    }
    return 0;
}
/* Parsed +1a is raw BE16 +16 (@168988). Reject 0xffff even though it
 * appears in the manufacturer table. No default or version upgrades. */
static inline uint32_t pdxRBuTarget(unsigned key){
    if(!key||key>=65535)return 0;
    for(unsigned j=0;j<REAR_N(pdxRBuRows);j++)
        if(key==pdxRBuRows[j].key)return pdxRBuRows[j].version;
    return 0;
}
/* AF updater actually tests only target > running. Require both table
 * keys and exact revision as an additional local restriction. */
static inline int pdxRLgitMatch(unsigned role,PdxRLgit v){
    if((role!=PDXR_AF&&role!=PDXR_DW)||v.chip!=0x9841)return -PDX_CAM_EPERM;
    const PdxRFwRow *rows=role==PDXR_AF?pdxRAfRows:pdxROisRows;
    unsigned n=role==PDXR_AF?REAR_N(pdxRAfRows):REAR_N(pdxROisRows);
    for(unsigned j=0;j<n;j++)if(v.module==rows[j].key&&v.calib==rows[j].cal&&v.fw==rows[j].version)return 0;
    return -PDX_CAM_EPERM;
}
/* @165bf8..165e70, raw starts at sp+8. Store only proven BE pairs
 * in the parsed 0x4c-byte layout. Gaps remain zero, never sent to HW. */
static inline int pdxRDwDecode(PdxRView raw,uint8_t *parsed,size_t length){
    if(!parsed||length!=0x4c||raw.length!=0x300||!raw.bytes)return -PDX_CAM_EPERM;
    static const uint16_t source[]={0x103,0x203,0x100,0x200,0x110,0x210,
        0x111,0x211,0x70,0xb0,0x71,0xb1,0x72,0xb2,0x7b,0xbb,
        0x184,0x284,0x31,0x11d,0,0x9a,0xda,0x112,0x212};
    uint8_t tmp[0x4c]={0};
    for(unsigned j=0;j<REAR_N(source);j++){
        if(!source[j])continue;
        tmp[4+j*2]=raw.bytes[source[j]+1];
        tmp[5+j*2]=raw.bytes[source[j]];
    }
    /* 165dec/df8/e10 combines two noncontiguous bytes. */
    tmp[0x2c]=raw.bytes[0x21e];tmp[0x2d]=raw.bytes[0x11d];
    tmp[0x44]=raw.bytes[0x186];tmp[0x45]=raw.bytes[0x185];
    tmp[0x46]=raw.bytes[0x286];tmp[0x47]=raw.bytes[0x285];
    for(unsigned j=0;j<sizeof(tmp);j++)parsed[j]=tmp[j];
    return 0;
}
/* Pure offline DW9841 model. No bus callback or live endpoint. The
 * Sony abstraction reads 300 hex bytes from register 7000 as words. */
typedef struct { unsigned next; int fault; uint8_t payload[8]; } PdxRDwPlan;
typedef struct { uint8_t addr7,wire[6]; uint16_t delayUs; } PdxRDwPacket;
static inline int pdxRDwBegin(PdxRDwPlan *q,PdxRLgit v,PdxRView center){
    if(!q)return -PDX_CAM_EPERM;
    memset(q,0,sizeof(*q));q->fault=-PDX_CAM_EPERM;
    if(pdxRLgitMatch(PDXR_DW,v)||center.length!=16||!center.bytes||
       !pdxRNonblank(center.bytes+8,4)||!pdxRNonblank(center.bytes+12,4))return q->fault;
    for(unsigned i=0;i<8;i++)q->payload[i]=center.bytes[8+i];
    q->fault=0;q->next=1;return 0;
}
static inline int pdxRDwNext(PdxRDwPlan *q,PdxRDwPacket *p){
    if(!p||!q||q->fault||(q->next!=1&&q->next!=3))return -PDX_CAM_EPERM;
    unsigned j=q->next/2;
    p->addr7=0x72;p->wire[0]=0xfb;p->wire[1]=(uint8_t)(0x10+j);
    for(unsigned i=0;i<4;i++)p->wire[i+2]=q->payload[4*j+i];
    p->delayUs=200;q->next++;return 0;
}
static inline int pdxRDwAck(PdxRDwPlan *q,int rc){
    if(!q||q->fault||(q->next!=2&&q->next!=4))return -PDX_CAM_EPERM;
    if(rc){q->fault=rc;return rc;}
    q->next++;return 0;
}
static inline int pdxRWithin(PdxRRange r,uint32_t v){
    return r.hi>r.lo&&(r.lo||r.hi<65535)&&v>=r.lo&&v<=r.hi;
}
static inline int pdxRCanAct(unsigned sensor,unsigned act,const PdxRCal *c){
    if(!act)return 0;
    /* sony_camera.ko @ef44/ef64 needs a DT subdevice. No physical
     * binding is proved. No flags, callbacks or owner can enable DW. */
    if(act!=PDXR_AF||!c||c->sensor!=sensor||!c->attest||pdxRFactory(sensor,c->factory))
        return -PDX_CAM_EPERM;
    if(sensor==888){
        if(!pdxRBuTarget(pdxRBe16(c->factory.bytes+0x16))||
           !c->center.bytes||c->center.length!=16||!c->gyro.bytes||c->gyro.length!=6||
           !pdxRNonblank(c->gyro.bytes,4))return -PDX_CAM_EPERM;
        for(unsigned j=0;j<2;j++){
            const uint8_t *p=c->center.bytes+4*j;
            if(!pdxRNonblank(p,4)||!pdxRWithin(c->limits[j],pdxRBe(p)/100))return -PDX_CAM_EPERM;
        }
    }else if(sensor!=650||!c->q12.bytes||c->q12.length!=10||(c->servo!=1&&c->servo!=2)||
             !pdxRWithin(c->limits[0],c->zoom)||!pdxRWithin(c->limits[1],c->focus))
        return -PDX_CAM_EPERM;
    return 0;
}
static inline int pdxRLiveBinding(PdxR *b,const PdxRCal *c){
    uint8_t revision[4]={0};
    int rc=c->attest(c->ctx,b->p->sensor,revision);
    if(rc)return rc;
    if(pdxRCanAct(b->p->sensor,b->act,c))return -PDX_CAM_EPERM;
    if(c->sensor==888){
        uint32_t want=pdxRBuTarget(pdxRBe16(c->factory.bytes+0x16));
        return want&&pdxRLe(revision)==want?0:-PDX_CAM_EPERM;
    }
    if(c->sensor!=650||b->p->m->cci_bus||b->p->m->cci_master)return -PDX_CAM_EPERM;
    /* @162c30,162cfc,162e24,162f24. Two-byte data and register address. */
    static const uint16_t regs[]={0x7000,0x700d,0x700e,0x7001};
    uint16_t got[4]={0};
    for(unsigned j=0;j<4;j++){
        rc=pdx_cci_read_reg16_u16_be(&b->h->cci,0,0x1c,regs[j],got+j);
        if(b->io_error)return b->io_error;
        if(rc)return rc;
        if(!j&&got[0]!=0x9841)return -PDX_CAM_EPERM;
    }
    PdxRLgit v={got[0],got[1],got[2],got[3]};
    return pdxRLgitMatch(PDXR_AF,v);
}
