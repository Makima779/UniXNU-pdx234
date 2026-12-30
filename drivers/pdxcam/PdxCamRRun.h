#pragma once
#include "PdxCamRBus.h"
#include "PdxCamRLink.h"
#include "PdxCamRVcm.h"
/* cam_cci_data_queue, little-endian FIFO bytes. BE16 address then BE data. */
static inline int pdxRActWrite(PdxR *b,unsigned reg,uint32_t v,unsigned n){
    unsigned wide=b->p->sensor==888;
    int init=0;
#if PDXR_WITH_888
    if(wide){
        for(unsigned i=0;i<25;i++){
            const uint32_t *t=imx888OisAfInit[i];
            if((t[0]==2||t[0]==3)&&t[0]==n+1&&t[2]==reg&&t[3]==v)init=1;
        }
        if(n==1&&((reg==0x61d4&&v==1)||((reg==0x6026||reg==0x6027)&&!v)||(reg==0x6020&&v==3)))init=1;
        if((reg==0x609c&&n==1&&v<=1)||(reg==0x609d&&n==2&&v<=65535))init=1;
    }
#endif
    if(!(b->act&PDXR_AF)||!(wide?(init||((reg==0x6180&&n==4&&v==0x42000000)||
       ((reg==0x6160||reg==0x6162)&&n==2))):((reg==0x70c0||reg==0x70c1)&&n==2)))return -PDX_CAM_EPERM;
    uint32_t cmd[2]={9u|((n+2u)<<4)|((reg>>8)<<8)|((reg&255u)<<16),0};
    for(unsigned i=0;i<n;i++)cmd[(3+i)/4]|=((v>>((n-1-i)*8))&255u)<<(((3+i)%4)*8);
    return pdxRPacket(b,wide?0x3e:0x1c,cmd,n==1?1:2);
}
#if PDXR_WITH_888
/* processCmdTable @11adb8. 116d1c reads 6024, 11a9ec consumes bytes 0..3. */
static inline int pdxRBuWait(PdxR *b){
    for(unsigned j=0;j<500;j++){
        uint8_t v=0;
        int rc=pdx_cci_read16(&b->h->cci,1,0x3e,0x6024,&v,1);
        if(b->io_error)return b->io_error;
        if(rc)return rc;
        if(v==1)return 0;
        if(v==255)return -PDX_CAM_EIO;
        pdx_hw_delay(b->h,2000);
    }
    return -PDX_CAM_ETIMEDOUT;
}
static inline int pdxRBuInit(PdxR *b,const PdxRCal *c){
    for(unsigned i=0;i<25;i++){
        const uint32_t *t=imx888OisAfInit[i];
        int rc=0;
        if(t[0]==5){
            rc=pdxRBuWait(b);
        }else if(t[0]==7){
            for(unsigned j=0;!rc&&j<2;j++){
                rc=pdxRActWrite(b,0x609c,j,1);
                if(!rc)rc=pdxRActWrite(b,0x609d,256u*c->gyro.bytes[j*2]+c->gyro.bytes[j*2+1],2);
            }
        }else if(t[0]==2||t[0]==3)rc=pdxRActWrite(b,t[2],t[3],t[0]-1);
        else return -PDX_CAM_EPERM;
        if(rc)return rc;
    }
    return 0;
}
#endif
static inline int pdxRCenterBound(PdxR *b,const PdxRCal *c){
    if(!b->actBound||b->act!=PDXR_AF)return -PDX_CAM_EPERM;
    int rc=0;
    if(b->p->sensor==888){
#if PDXR_WITH_888
        rc=pdxRBuInit(b,c);
        if(rc)return rc;
#else
        return -PDX_CAM_EPERM;
#endif
        /* BU24532 @11771c..74c,1179c0..117c98. Firmware and the 25-op
         * manufacturer initialization must have completed for this power epoch. */
        rc=pdxRActWrite(b,0x6180,0x42000000,4);
        if(!rc)rc=pdxRActWrite(b,0x6160,pdxRBe(c->center.bytes)/100,2);
        if(!rc)rc=pdxRActWrite(b,0x6162,pdxRBe(c->center.bytes+4)/100,2);
#if PDXR_WITH_888
        /* 117d38 -> 117a7c -> checkDriverStatus PLT 1bdd40 -> 117d60. */
        if(!rc)rc=pdxRActWrite(b,0x61d4,1,1);
        if(!rc)rc=pdxRActWrite(b,0x6026,0,1);
        if(!rc)rc=pdxRActWrite(b,0x6027,0,1);
        if(!rc)rc=pdxRActWrite(b,0x6020,3,1);
        if(!rc)rc=pdxRBuWait(b);
        if(!rc)rc=pdxRActWrite(b,0x6020,1,1);
#endif
        return rc;
    }
    /* Camino @10da34..c8. DACs already adjusted by owner. */
    rc=pdxRVcmCalibrate(b,c);
    for(unsigned j=0;!rc&&j<2&&(b->act&PDXR_AF);j++){
        rc=pdxRActWrite(b,0x70c0+j,j?c->focus:c->zoom,2);
        pdx_hw_delay(b->h,200);
    }
    return rc;
}
static inline int pdxRCenter(PdxR *b,const PdxRCal *c){
    b->actBound=0;
    int rc=pdxRCanAct(b->p->sensor,b->act,c);
    if(rc||!b->act)return rc;
    if(!b->h->cci_open||!b->reset||b->h->chip_id!=b->p->m->chip_id_expected)return -PDX_CAM_EPERM;
    rc=pdxRLiveBinding(b,c);
    if(rc)return rc;
    b->actBound=1;
    rc=pdxRCenterBound(b,c);
    b->actBound=0;
    return rc;
}
#if PDXR_WITH_888
#include "PdxCamRQsc.h"
#endif
/* c24, PdxCamRExpo.h. The read-back is reported, not judged; a failed read ends the attempt. */
static inline int pdxRExpoSend(PdxR *b){
    PdxCamHw *h=b->h;
    const PdxCamModuleDesc *m=b->p->m;
    PdxRExpo e;
    PdxRearReg r[PDXR_X_REGS];
    int rc=b->still||b->bars||b->variant?-PDX_CAM_EPERM:pdxRExpoMake(b->p->sensor,b->expo,&e);
    const int n=rc?rc:pdxRExpoRegs(&e,r);
    if(n<0)return n;
    for(int i=0;i<n;){
        uint32_t w[8];
        unsigned k=0;
        for(;k<8&&i<n;k++,i++)w[k]=PDX_CCI_CMD_WRITE|(3u<<4)|((uint32_t)(r[i].addr>>8)<<8)|((uint32_t)(r[i].addr&255u)<<16)|((uint32_t)r[i].value<<24);
        rc=pdxRPacket(b,m->i2c_addr_7bit,w,k);
        if(rc)return rc;
        b->acked+=k;
    }
    unsigned bad=0;
    PDX_HW_LOG(h,"expo step=%u lines=%u frame=%u gain=%x",b->expo,e.lines,e.fll,e.x);
    for(int i=1;i<n-1;i++){
        uint16_t v=0;
        rc=pdx_cci_read_reg16_u16_be(&h->cci,m->cci_master,m->i2c_addr_7bit,r[i].addr,&v);
        if(b->io_error)rc=b->io_error;
        if(rc){PDX_HW_LOG(h," read %x rc=%d\n",r[i].addr,rc);return rc;}
        if((v>>8)!=r[i].value){bad++;PDX_HW_LOG(h," %x:%x!=%x",r[i].addr,v>>8,r[i].value);}
    }
    PDX_HW_LOG(h," read=%d differ=%u\n",n-2,bad);
    return 0;
}
#include "PdxCamRLive.h"
static inline int pdxRUp(PdxR *b,const PdxRCal *cal){
    PdxRAe ae=pdxRAeStart();
    if(b->live&&b->h->main60)ae.lines=3u*PDXR_AE_60;
    PdxCamHw *h=b->h;
    const PdxRProfile *p=b->p;
    const PdxCamModuleDesc *m=p->m;
    b->prepared=1;
    PDX_HW_STEP(h,"gate",p->gate);
    int rc=pdxRGateSetup(b);
    PDX_HW_STEP(h,"reset-low",rc);
    if(!rc)rc=pdx_hw_set_gpio(h,m->reset_gpio,0);
    pdx_hw_delay(h,5000);
    for(unsigned n=0;!rc&&n<p->n;n++){
        PDX_HW_STEP(h,p->power[n].resource,1);
        b->rails=n+1; /* also unwind a failed write whose effect is ambiguous */
        rc=pdxRRail(b,n,1);
        if(!rc)pdx_hw_delay(h,p->power[n].on_us);
    }
    if(rc||b->level<PDXR_CLK)return rc;
    PDX_HW_STEP(h,"titan",1);
    rc=pdx_hw_titan_path(h,1);
    PDX_HW_STEP(h,"mclk",rc);
    if(!rc)rc=pdxRClock(b,0,1);
    if(!rc)pdx_hw_delay(h,p->power[p->n].on_us);
    if(!rc&&b->level>=PDXR_ID){
        PDX_HW_STEP(h,"reset",1);
        b->reset=1;
        rc=pdx_hw_set_gpio(h,m->reset_gpio,1);
        pdx_hw_delay(h,p->power[p->n+1].on_us);
    }
    PDX_HW_STEP(h,"cci",rc);
    if(!rc&&b->level>=PDXR_CCI)rc=pdxRCci(b);
    if(!rc&&b->level>=PDXR_ID){
        PDX_HW_STEP(h,"id",0);
        pdx_hw_delay(h,10000);
        rc=pdx_cci_read_reg16_u16_be(&h->cci,m->cci_master,m->i2c_addr_7bit,m->chip_id_reg,&h->chip_id);
        if(b->io_error)rc=b->io_error;
        if(!rc&&h->chip_id!=m->chip_id_expected)rc=-PDX_CAM_ENODEV;
    }
    if(!rc&&b->act)rc=pdxRCenter(b,cal);
#if PDXR_WITH_888
    if(!rc&&(b->variant==PDXR_V_CAL||b->variant==PDXR_V_INSPECT))rc=pdxRCalRead(b);
#endif
    if(!rc&&b->level>=PDXR_MODE){
        const unsigned mode=b->still?REAR_STILL:REAR_PREVIEW;
        PDX_HW_STEP(h,"global",0);
        rc=pdxRTable(b,REAR_GLOBAL);
#if PDXR_WITH_888
        const unsigned full=b->variant==PDXR_V_FULL;
        if(!rc&&(full||b->variant==PDXR_V_AUX)){PDX_HW_STEP(h,"aux",0);rc=pdxRAux(b);}
        if(!rc&&full){PDX_HW_STEP(h,"lrc",0);rc=pdxRLrc(b);}
        if(!rc&&(full||b->variant==PDXR_V_QSC)){PDX_HW_STEP(h,"qsc",0);rc=pdxRQsc(b);}
#endif
        PDX_HW_STEP(h,"mode",rc);
        if(!rc)rc=pdxRTable(b,mode);
#if PDXR_WITH_888
        if(!rc)rc=pdxRVariant(b);
#endif
        if(!rc&&b->expo){PDX_HW_STEP(h,"expo",b->expo);rc=pdxRExpoSend(b);}
        if(!rc&&b->live)rc=pdxRLiveExpo(b,&ae);
        if(!rc)rc=pdxRTable(b,b->bars?REAR_BARS:REAR_NORMAL);
        PDX_HW_STEP(h,"verify",rc);
        if(!rc&&!b->live)rc=pdxRVerify(b,mode);   /* from level 5 on, so a wrong table shows before the receiver is involved */
    }
    PDX_HW_STEP(h,"link",rc);
    if(!rc&&b->level>=PDXR_LINK)rc=pdxRLink(b);
    if(!rc&&b->level==PDXR_FRAME){
        PDX_HW_STEP(h,"start",0);
        h->st.sensor_on=1;
        rc=pdxRTable(b,REAR_START);
        PDX_HW_STEP(h,".wait",rc);
        if(!rc)rc=b->live?pdxRLiveFrames(b,&ae):pdxRWait(b);
        PDX_HW_STEP(h,".waited",rc);
    }
    return rc;
}
#include "PdxCamRDown.h"
/* One owner per camera service, shared across both CCI0 masters. */
typedef struct {
    PdxR current;
    unsigned passed[2],next[2];
    unsigned variant,expo;     /* c23, c24: of the next command only */
    unsigned calBytes,calGood; /* read in full; and its sums are right */
    uint8_t cal[0x2dd0];
#if PDXR_WITH_888
    unsigned inspected; // successful stored-version, tail and both module checks this boot
    uint8_t audit[0x5650+0x1700]; /* private RAM, never passed to RCAL or live */
#endif
} PdxRSession;
static inline int pdxRCommand(PdxRSession *s,PdxCamHw *h,unsigned sensor,unsigned flags,
                              unsigned level,unsigned still,unsigned bars,unsigned act,const PdxRCal *cal){
    const PdxRProfile *p=pdxRFind(sensor);
    const unsigned variant=s?s->variant:0,expo=s?s->expo:0;
    if(s)s->variant=s->expo=0;
#if PDXR_WITH_888
    if(s&&(variant==PDXR_V_INSPECT||variant==PDXR_V_CAL))s->inspected=0;
#endif
    if(!s||!h||!p||level>7||still>1||bars>1||(act&&level!=PDXR_ID))return -PDX_CAM_EINVAL;
    if(flags!=(sensor==888?(unsigned)REAR_ALLOW_GPIO72:0u))return -PDX_CAM_EPERM;
    if(expo&&(expo>=PDXR_X_END||variant||act||bars||still||level<PDXR_MODE))return -PDX_CAM_EINVAL;
#if PDXR_WITH_888
    if(variant&&(sensor!=888||variant>=PDXR_V_END||act||bars||
       ((variant==PDXR_V_CAL||variant==PDXR_V_INSPECT)?level!=PDXR_ID||still:!still||level<PDXR_MODE)))return -PDX_CAM_EINVAL;
    if(variant==PDXR_V_INSPECT&&(!s->calGood||s->calBytes!=PDXR_CAL_BYTES||
       pdxRCalCheck(s->cal)||expo))return -PDX_CAM_EAGAIN;
    if((variant==PDXR_V_QSC||variant==PDXR_V_FULL)&&!s->calGood)return -PDX_CAM_EAGAIN;
#else
    if(variant)return -PDX_CAM_EINVAL;
#endif
    PdxR *b=&s->current;
    if(b->h&&b->h!=h)return -PDX_CAM_EBUSY;
    if(!level){
        if(b->prepared){
            if(b->p!=p)return -PDX_CAM_EBUSY;
            int rc=pdxRDown(b);
            if(!rc&&!b->prepared&&pdx_cam_hw_all_off(h)&&!h->st.streams_on)b->cleanup=0;
            if(rc)return rc;
        }
        b->frame=NULL;
        return pdx_cam_hw_all_off(h)&&!h->st.streams_on?b->cleanup:-PDX_CAM_EBUSY;
    }
    if(b->prepared||b->cleanup||!pdx_cam_hw_all_off(h)||h->st.streams_on)return -PDX_CAM_EBUSY;
    unsigned idx=p->m->id,shift=4+3*still;
    unsigned need=level<=4?(1u<<(level-1))-1u:15u|(((1u<<(level-5))-1u)<<shift);
    if(act)need|=8;
    const unsigned sm=PDX_CAM_PASS_SMRO|PDX_CAM_PASS_SMBANK|PDX_CAM_PASS_SMSTEP;
    const PdxCamHwOps *o=&h->ops;
    if(!o->rd||!o->wr||!o->cmd_db||!o->vrm_vote||!o->rpmh_peek||!o->log||!o->delay_us||
       !o->gcc_update||!o->bcm_vote||!o->arc_raise||!o->arc_voted||!o->spmi_find||!o->spmi_rd||
       !o->spmi_wr||!o->rail_state||!o->i2c_open||!o->i2c_close||!o->i2c_rd||!o->i2c_wr)return -PDX_CAM_EINVAL;
    if(level==7&&(!o->mem||!o->mem_pa||!o->mem_sync||!o->smmu_lock||!o->smmu_rd||!o->smmu_wr))return -PDX_CAM_EINVAL;
    memset(b,0,sizeof(*b));
    b->p=p;b->h=h;b->flags=flags;b->level=level;b->still=still;b->bars=bars;b->act=act;b->variant=variant;b->expo=expo;b->cal=s->cal;
    b->power_errors=h->power.undo_error_count;
    b->link.rate=p->rate[still];b->link.settle=3400000000ull;
    b->slot=(still||h->quad)?0:s->next[idx];
    int rc=pdxRCanAct(sensor,act,cal);
    if(!rc)rc=pdxRCheck(b);
    if(rc)return rc;
    if(!(h->passed[PDX_CAM_MOD_IMX563_BACK_UWIDE]&PDX_CAM_HW_PASS_RO)||
       (s->passed[idx]&need)!=need||!(h->passed[idx]&PDX_CAM_HW_PASS_RO_CAMCC)||
       (level==7&&(h->passed[PDX_CAM_MOD_IMX663_FRONT]&sm)!=sm))return -PDX_CAM_EAGAIN;
    if(level>=6&&(rc=pdx_phy_rails_on(h)))return rc;
    if(level==7){
        uint8_t *t=NULL;
        rc=pdxRMem(b,&t);
        if(rc)return rc;
    }
    memset(&h->st,0,sizeof(h->st));h->chip_id=0;
#if PDXR_WITH_888
    if(variant==PDXR_V_INSPECT){b->prior=s->cal;b->cal=s->audit;}
    if(variant==PDXR_V_CAL){s->calBytes=s->calGood=0;memset(s->cal,0,sizeof(s->cal));}
#endif
    rc=pdxRUp(b,cal);
    if(h->st.phy_on&&b->clocks==15){
        for(unsigned j=0;j<20;j++){
            uint32_t status=0,clear=0;
            int e=rearPhyStatus(j,&status,&clear);
            if(!e)e=o->rd(o->ctx,p->m->csiphy_phys+status,b->phy_status+j);
            if(e){pdx_st_keep(&rc,e);break;}
            b->phy_words=j+1;
        }
    }
#ifdef PDX_LENS_PARK
    if(h->live)pdx_st_keep(&rc,PDX_LENS_PARK()); /* c46: the telephoto live session had no such call */
#endif
    b->cleanup=pdxRDown(b);
    PDX_HW_STEP(h,"check",b->cleanup);
    if(!rc)rc=b->cleanup;
#if PDXR_WITH_888
    if(variant==PDXR_V_CAL||variant==PDXR_V_INSPECT){
        if(!rc&&(b->prepared||b->calBound||!pdx_cam_hw_all_off(h)||h->st.streams_on))rc=-PDX_CAM_EIO;
        if(!rc&&variant==PDXR_V_CAL&&b->calRead!=PDXR_CAL_BYTES)rc=-PDX_CAM_EIO;
        /* Publish the cache only after confirmed teardown. An inspection
         * failure always requires a fresh c24 capture, even after OFF. */
        if(!rc&&variant==PDXR_V_INSPECT)s->inspected=1;
        if(rc){s->calGood=s->calBytes=0;}
        else if(variant==PDXR_V_CAL){s->calBytes=b->calRead;s->calGood=1;}
        PDX_HW_LOG(h,"cal-final v=%u rc=%d down=%d valid=%u\n",variant,rc,b->cleanup,s->calGood);
    }
#endif
    if(!h->quad&&!b->cleanup&&level==7&&h->st.root){  /* c18: a failed frame is still counted, for RDUMP */
        const int c=pdxRCheckFrame(b);
        if(!rc)rc=c;
        if(!rc){
            h->st.frame_valid=1;
            s->next[idx]=still?0:(b->slot+1)%3;
        }
    }
    /* c22: only a frame of the scene counts. With the bars the IMX563 sends about 4 lines at full size (c21); what these two do is not known. */
    const unsigned counts=!variant&&!expo&&!(level==7&&bars);  /* c23: nor does a comparison, c24: nor a chosen exposure */
    if(rc){b->frame=NULL;if(counts)s->passed[idx]&=need;}
    else if(counts)s->passed[idx]|=1u<<(level<=4?level-1:shift+level-5);
    b->fault=rc;
    return rc;
}
/* c25: the main camera's preview for the camera app, until live->stop says so. As pdx_cam_live_run: the levels that change something were passed
 * on this phone with the same writes (c22 to c24) and each step still checks its own result, so only the read-only ones have to have been seen
 * in this boot. GPIO72 is the camera's own supply and goes up with it (confirmed by the owner of the phone, runs/nm-cam-c22). Returns the first
 * error; the camera is off when it does, or b->prepared stays set and nothing starts again (pdxRBusy). */
static inline int pdxRLiveRun(PdxRSession *s,PdxCamHw *h,const PdxCamLiveOps *live,unsigned flags){
    if(flags!=REAR_ALLOW_GPIO72)return -PDX_CAM_EPERM;
    const PdxRProfile *p=pdxRFind(888);
    if(!s||!h||!p||!live||!live->stop||!live->ready||!live->pick)return -PDX_CAM_EINVAL;
    PdxR *b=&s->current;
    const PdxCamHwOps *o=&h->ops;
    if((b->h&&b->h!=h)||b->prepared||b->cleanup||!pdx_cam_hw_all_off(h)||h->st.streams_on)return -PDX_CAM_EBUSY;
    if(!o->mem||!o->mem_pa||!o->mem_sync||!o->smmu_lock||!o->smmu_rd||!o->smmu_wr||!o->now_us)return -PDX_CAM_EINVAL;
    const unsigned sm=PDX_CAM_PASS_SMRO|PDX_CAM_PASS_SMBANK;
    uint32_t *front=h->passed+PDX_CAM_MOD_IMX663_FRONT;
    int rc=0;
    if(!(h->passed[PDX_CAM_MOD_IMX563_BACK_UWIDE]&PDX_CAM_HW_PASS_RO))rc=pdx_cam_hw_ro(h);
    if(!rc&&!(h->passed[p->m->id]&PDX_CAM_HW_PASS_RO_CAMCC))rc=pdx_cam_hw_bus(h);      /* two clocks on, reads, off again: the BUS command */
    if(!rc&&!(*front&PDX_CAM_PASS_SMRO))rc=pdx_cam_stream_ro(h);
    if(!rc&&!(*front&PDX_CAM_PASS_SMBANK))rc=pdx_cam_stream_bank(h,-1);
    if(!rc&&((*front&sm)!=sm||!(h->passed[p->m->id]&PDX_CAM_HW_PASS_RO_CAMCC)||!(h->passed[PDX_CAM_MOD_IMX563_BACK_UWIDE]&PDX_CAM_HW_PASS_RO)))rc=-PDX_CAM_EAGAIN;
    if(rc||live->stop(live->ctx))return rc;
    memset(b,0,sizeof(*b));
    b->p=p;b->h=h;b->flags=flags;b->level=PDXR_FRAME;b->cal=s->cal;b->live=live;
    b->power_errors=h->power.undo_error_count;
    b->link.rate=p->rate[0];b->link.settle=3400000000ull;
    uint8_t *t=NULL;
    rc=pdxRCheck(b);
    if(!rc)rc=pdx_phy_rails_on(h);
    if(!rc)rc=pdxRMem(b,&t);
    if(rc){b->live=NULL;b->frame=NULL;return rc;}
    memset(&h->st,0,sizeof(h->st));h->chip_id=0;
    rc=pdxRUp(b,NULL);
    if(rc)PDX_HW_LOG(h,"rear live rc=%d acked=%u rails=%u clocks=%x nack=%u\n",rc,b->acked,b->rails,b->clocks,h->cci.nack_count);
#ifdef PDX_LENS_PARK
    pdx_st_keep(&rc,PDX_LENS_PARK());
#endif
    int down=pdxRDown(b);
    if(down)PDX_HW_LOG(h,"rear down rc=%d\n",down);
    if(b->prepared&&pdxRDown(b))h->st.stuck=1;          /* once more; what is off already is skipped */
    if(!rc)rc=down;
    if(!b->prepared&&h->st.root&&!h->st.attached){      /* the guards behind the three buffers */
        const PdxRLayout d=pdxRLayout(p,0);
        h->st.guard_ok=1;
        for(unsigned n=0;n<PDXR_LIVE_SLOTS;n++){
            h->ops.mem_sync(h->ops.ctx,PDX_CAM_MEM_FRAME,n*d.alloc+d.bytes,d.alloc-d.bytes);
            if(!pdx_all_canary(b->frame+n*d.alloc+d.bytes,d.alloc-d.bytes))h->st.guard_ok=0;
        }
        if(!h->st.guard_ok&&!rc)rc=-PDX_CAM_EIO;
    }
    PDX_HW_LOG(h,"rear off rc=%d all_off=%d guard=%u stuck=%u\n",rc,pdx_cam_hw_all_off(h),h->st.guard_ok,h->st.stuck);
    b->live=NULL;
    if(rc)b->frame=NULL; // invalid for diagnostic readback
    return rc;
}
